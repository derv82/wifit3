"""verify_pcap for MT76x2U (MT7612U).

Drives the driver's real _bringup(), then set_channel(), _inject_frame() and the cal_work /
mac_work / stat_work steps where the wire shows them, over one cursor via mt76_verify_replay.py,
and reports coverage plus every named waiver. CHECK D rebuilds each captured TX frame with
tx.assemble_tx_frame and diffs the descriptor and endpoint against the wire.

Usage: uv run python scripts/chips/mt76x2u/verify_pcap.py [<pcap>]
"""
from __future__ import annotations

import asyncio
import logging
import struct
import sys
import time
from collections import Counter
from collections.abc import Awaitable, Callable
from pathlib import Path
from unittest.mock import Mock

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO / "scripts" / "porting"))

import mt76_verify_replay as E
import mt76usb_pcap_replay as rp

from wifit3.chips.mt76x2u import SUPPORTED_IDS
from wifit3.chips.mt76x2u import driver as mt_driver
from wifit3.chips.mt76x2u import tx as mt_tx
from wifit3.chips.mt76x2u.constants import (
    FIF_CONTROL,
    FIF_FCSFAIL,
    FIF_PLCPFAIL,
    FIF_PSPOLL,
    MT_BBP_CORE_R34,
    MT_CH_BUSY,
    MT_RX_FILTR_CFG,
    MT_RX_FILTR_CFG_ACK,
    MT_TX_AGG_CNT,
    MT_TX_STAT_FIFO_EXT,
    MT_TXOP_CTRL_CFG,
)
from wifit3.chips.mt76x2u.driver import MT76x2UDriver
from wifit3.chips.mt76x2u.eeprom import read_power_info, read_rate_power
from wifit3.chips.mt76x2u.mac import mt76x02_configure_filter, mt76x02_mac_work
from wifit3.chips.mt76x2u.mcu import CMD_CALIBRATION_OP, MCU_CAL_TSSI_COMP
from wifit3.chips.mt76x2u.phy import phy_set_txpower
from wifit3.errors import BringUpError

DEFAULT_CAP = "driver_captures/captures_mt76x2u_5g-injection/capture-1.pcap"

# mt76x02 MCU CMD_SWITCH_CHANNEL_OP (the channel rides in payload[0]). [SRC] mt76x02_mcu.h:36
_CMD_SWITCH_CHANNEL_OP = 30
_TXWI_LEN = 20
_TXINFO_LEN = 4
# The captured 0e8d:7612's bulk endpoints, in descriptor order (mt76u_set_endpoints, usb.c:293).
_CAPTURED_IN_EP = [0x84, 0x85]
_CAPTURED_OUT_EP = [0x08, 0x04, 0x05, 0x06, 0x07, 0x09]
# The captured card's SuperSpeed ep0: bMaxPacketSize0 = 9, so usb->data_len = 512 (usb.c:1083).
_CAPTURED_DATA_LEN = 1 << 9
# chan->max_reg_power (dBm) the capture machine's regdomain gave the 2.4 GHz channels.
_CAPTURED_MAX_REG_POWER_2G = 20
_FC_NAME = {0xc0: "deauth", 0xa0: "disassoc", 0xb0: "auth", 0x40: "probe_req",
            0x50: "probe_resp", 0x48: "null", 0x88: "qos_null", 0x80: "beacon"}


def _txpower_writes(driver: MT76x2UDriver, ch: int, txpower_conf: int) -> list[tuple[int, int, int]]:
    """(addr, mask, masked value) of each register write phy_set_txpower makes on channel ch."""
    transport = Mock()
    phy_set_txpower(
        transport,
        rate_power=read_rate_power(driver.eeprom, band_2g=ch < 36),
        power_info=read_power_info(driver.eeprom, ch, band_2g=ch < 36, tssi_enabled=driver._tssi_enabled),
        txpower_conf=txpower_conf,
    )
    rmws = [(c.args[0], c.args[1], c.args[2] & c.args[1]) for c in transport.rmw32.call_args_list]
    writes = [(c.args[0], 0xFFFFFFFF, c.args[1] & 0xFFFFFFFF) for c in transport.write32.call_args_list]
    return rmws + writes


def _txpower_regulatory_substituted(driver: MT76x2UDriver, tuned_channels: list[int],
                                    port: E.PortCall, op: E.Op) -> bool:
    if port.is_bulk or port.is_in or len(port.payload) != 4:
        return False
    if op.cls != "ctrl" or op.is_in or op.breq != port.breq or op.addr != port.addr or len(op.data) != 4:
        return False
    # set_channel updates current_channel only once the tune is done.
    if tuned_channels:
        ch = tuned_channels[-1]
    else:
        ch = driver.current_channel
    if ch >= 36:
        return False
    port_conf = driver._txpower_conf
    regulatory_conf = min(_CAPTURED_MAX_REG_POWER_2G * 2 - 6, port_conf)
    port_val = int.from_bytes(port.payload, "little")
    wire_val = int.from_bytes(op.data, "little")
    port_writes = _txpower_writes(driver, ch, port_conf)
    regulatory_writes = _txpower_writes(driver, ch, regulatory_conf)
    for (addr, mask, port_field), (_, _, regulatory_field) in zip(port_writes, regulatory_writes):
        if (addr == port.addr and port_val & mask == port_field and wire_val & mask == regulatory_field
                and port_val & ~mask == wire_val & ~mask):
            return True
    return False


# One mt76x02_mac_work tick: update_survey, the 16 TX_AGG_CNT, then check_mac_err's read of 0x10f4.
# [SRC] mt76x02_mac.c:1032, :1193-1194, :1053
_MAC_WORK_READS = (MT_CH_BUSY, *[MT_TX_AGG_CNT(i) for i in range(16)], 0x10f4)


def _in_mac_work_tick(ops: list[E.Op], idx: int) -> bool:
    n = len(_MAC_WORK_READS)
    for start in range(max(0, idx - n + 1), idx + 1):
        window = ops[start:start + n]
        if len(window) == n and all(_is_read(op, addr) for op, addr in zip(window, _MAC_WORK_READS)):
            return True
    return False


_TXWI_ACK_CTL_OFF = 4 + 4        # DMA info + mt76x02_txwi.ack_ctl [SRC] mt76x02_mac.h:135-138
_ADDR1_OFF = 4 + 20 + 4          # DMA info + TXWI + frame_control/duration
_TXWI_ACK_CTL_REQ = 1 << 0       # [SRC] mt76x02_mac.h:118


def _injector_noack(port: E.PortCall, op: E.Op) -> bool:
    if op.cls != "bulk" or op.ep != port.ep or len(op.data) != len(port.payload):
        return False
    if len(op.data) < _ADDR1_OFF + 6 or op.data[_ADDR1_OFF] & 0x01:
        return False
    port_ack = port.payload[_TXWI_ACK_CTL_OFF]
    wire_ack = op.data[_TXWI_ACK_CTL_OFF]
    if not port_ack & _TXWI_ACK_CTL_REQ or wire_ack & _TXWI_ACK_CTL_REQ:
        return False
    if port_ack & ~_TXWI_ACK_CTL_REQ != wire_ack & ~_TXWI_ACK_CTL_REQ:
        return False
    rest = slice(_TXWI_ACK_CTL_OFF + 1, None)
    return port.payload[:_TXWI_ACK_CTL_OFF] == op.data[:_TXWI_ACK_CTL_OFF] and port.payload[rest] == op.data[rest]


def waivers(ops: list[E.Op], drivers: list[MT76x2UDriver], tuned_channels: list[int]) -> E.WaiverSet:
    return E.WaiverSet(
        E.Waiver(
            "USB enumeration",
            "standard-type control requests usbcore issues while enumerating; mt76x2u sends "
            "only vendor and class requests (usb.c __mt76u_vendor_request, usb_mcu.c).",
            match=lambda op: op.cls == "ctrl" and op.reqtype == "standard",
        ),
        E.RX_FILTER_ACK_BIT_KEPT_SET,
        E.Waiver(
            "TX power: EEPROM cap, no regulatory limit",
            "mt76x2_init_txpower (mt76x2/init.c:200) caps chan->max_power at the regdomain's "
            "max_reg_power; wifit3 has no regdomain, so phy.channel_txpower_conf uses only the EEPROM cap.",
            sub=lambda port, op: _txpower_regulatory_substituted(drivers[0], tuned_channels, port, op),
        ),
        E.Waiver(
            "mac_work ticks during bring-up",
            "mt76x2u_start queues mac_work (mt76x2/usb_main.c:18); it ticks on a timer until mac80211's "
            "first config tunes the channel. _bringup cancels it before its tune (mac80211.c:1073).",
            # _cal_task is set at the end of _bringup; later ticks replay through mt76x02_mac_work.
            match=lambda op: bool(drivers) and drivers[0]._cal_task is None and _in_mac_work_tick(ops, op.idx),
        ),
        E.Waiver(
            "TXWI ACK of an injector NOACK frame",
            'wont-fix.md "No per-frame no-ACK". The injector frame has IEEE80211_TX_CTL_NO_ACK, so the C '
            "leaves MT_TXWI_ACK_CTL_REQ clear (mt76x02_mac.c:409-410); the port requests an ACK for a "
            "unicast addr1. Accepted only as that bit.",
            sub=_injector_noack,
        ),
    )


class _IdleRxDrainer:
    """A reader thread would take the EP 0x85 MCU responses the cursor serves."""

    def __init__(self, *args, **kwargs):
        pass

    async def start(self) -> None:
        pass

    async def stop(self) -> None:
        pass


def _txinfo_cmd_type(frame: bytes) -> int:
    if len(frame) < 4:
        return -1
    return (struct.unpack_from("<I", frame, 0)[0] >> 20) & 0x7F


def _is_read(op: E.Op | None, addr: int) -> bool:
    return op is not None and op.cls == "ctrl" and op.is_in and op.addr == addr


def _is_mcu_command(op: E.Op, cmd: int) -> bool:
    return (op.cls == "bulk" and op.ep == rp.EP_MCU_OUT and len(op.data) > _TXINFO_LEN
            and _txinfo_cmd_type(op.data) == cmd)


def _is_write(op: E.Op, addr: int) -> bool:
    return op.cls == "ctrl" and not op.is_in and op.addr == addr and len(op.data) == 4


# The total_flags bits mt76x02_configure_filter maps onto MT_RX_FILTR_CFG (MT76_FILTER).
_CONFIGURE_FILTER_FLAGS = (FIF_FCSFAIL, FIF_PLCPFAIL, FIF_CONTROL, FIF_PSPOLL)


def _configure_filter_flags(rxfilter: int, wire_value: int) -> int | None:
    """The FIF_* flags for which mt76x02_configure_filter turns rxfilter into wire_value, ACK bit aside."""
    for combination in range(1 << len(_CONFIGURE_FILTER_FLAGS)):
        flags = 0
        for i, flag in enumerate(_CONFIGURE_FILTER_FLAGS):
            if combination >> i & 1:
                flags |= flag
        if mt76x02_configure_filter(Mock(), rxfilter, flags) == wire_value | MT_RX_FILTR_CFG_ACK:
            return flags
    return None


def _peek_channel(ops: list[E.Op], start: int) -> int | None:
    """The channel in the first CMD_SWITCH_CHANNEL_OP payload at or after ops[start]."""
    for op in ops[start:]:
        if _is_mcu_command(op, _CMD_SWITCH_CHANNEL_OP):
            return op.data[_TXINFO_LEN]
    return None


async def _on_device(driver: MT76x2UDriver, dev: E.ReplayDevice,
                     call: Callable[[], Awaitable[object]]) -> object:
    driver.transport.dev = dev
    return await call()


async def _drive(walk: E.Walk, drivers: list[MT76x2UDriver], tuned_channels: list[int]) -> None:
    """The driver's _bringup(), then the driver call that emits each later burst, in the capture's order."""
    async def bringup(dev):
        try:
            driver = MT76x2UDriver(dev, SUPPORTED_IDS[0])
            drivers.append(driver)
            driver.transport.in_ep = _CAPTURED_IN_EP    # set_endpoints runs in connect(), not _bringup()
            driver.transport.out_ep = _CAPTURED_OUT_EP
            driver.transport.data_len = _CAPTURED_DATA_LEN
            return await driver._bringup()
        except BringUpError as e:
            if isinstance(e.__cause__, E.Divergence):
                raise e.__cause__
            raise
    await walk.run_async(bringup, "bringup")

    driver = drivers[0]
    # mac_work and cal_work run below where the wire shows their first op, not on a timer.
    driver._mac_work_task.cancel()
    driver._cal_task.cancel()
    await asyncio.gather(driver._mac_work_task, driver._cal_task, return_exceptions=True)
    while True:
        op = walk.peek_matchable()
        if op is None:
            return
        next_op = walk.ops[op.idx + 1] if op.idx + 1 < len(walk.ops) else None
        if _is_read(op, MT_CH_BUSY) and _is_read(next_op, MT_TXOP_CTRL_CFG):
            # mt76_set_channel: mt76_update_survey, then mt76x2_mac_stop's first rmw.
            channel = _peek_channel(walk.ops, op.idx)
            if channel is None:
                return
            tuned_channels.append(channel)
            await walk.run_async(
                lambda dev, ch=channel: _on_device(driver, dev, lambda: driver.set_channel(ch)),
                "set_channel")
        elif _is_read(op, MT_CH_BUSY) and _is_read(next_op, MT_TX_AGG_CNT(0)):
            await walk.run_async(
                lambda dev: _on_device(driver, dev, lambda: mt76x02_mac_work(driver.transport)),
                "mt76x02_mac_work")
        elif (_is_read(op, MT_BBP_CORE_R34)
              or (_is_mcu_command(op, CMD_CALIBRATION_OP)
                  and struct.unpack_from("<I", op.data, _TXINFO_LEN)[0] == MCU_CAL_TSSI_COMP)):
            # mt76x2u_phy_calibrate opens in mt76x2_phy_tssi_compensate on a TSSI card.
            await walk.run_async(
                lambda dev: _on_device(driver, dev, driver._mt76x2u_phy_calibrate),
                "mt76x2u_phy_calibrate")
        elif _is_write(op, MT_RX_FILTR_CFG):
            # mac80211 ieee80211_configure_filter -> mt76x02_configure_filter.
            flags = _configure_filter_flags(driver.rxfilter, int.from_bytes(op.data, "little"))
            if flags is None:
                return

            async def configure_filter(total_flags: int = flags) -> int:
                return mt76x02_configure_filter(driver.transport, driver.rxfilter, total_flags)
            driver.rxfilter = await walk.run_async(
                lambda dev: _on_device(driver, dev, configure_filter), "mt76x02_configure_filter")
        elif _is_read(op, MT_TX_STAT_FIFO_EXT):
            await walk.run_async(
                lambda dev: _on_device(driver, dev, driver._mt76u_tx_status_data),
                "mt76u_tx_status_data")
        elif op.cls == "bulk" and op.ep in _CAPTURED_OUT_EP[1:]:
            frame = _tx_frame(op.data)
            if frame is None:
                return
            await walk.run_async(
                lambda dev: _on_device(driver, dev, lambda: driver._inject_frame(frame)),
                "_inject_frame")
            # stat_work runs where the wire shows its MT_TX_STAT_FIFO_EXT read.
            driver._stat_work.cancel()
        else:
            return


# ---------------------------------------------------------------------------
# CHECK D — TX descriptor accuracy (both bands).
# ---------------------------------------------------------------------------

def _kernel_hdrlen(fc0: int, fc1: int) -> int:
    """ieee80211_hdrlen, the KERNEL-correct version (used to recover the original frame
    from the wire). Differs from rx.ieee80211_hdrlen, which returns 10 for ALL control
    frames — wrong for RTS/PS-Poll (16). [SRC] linux ieee80211_hdrlen()."""
    ftype = (fc0 & 0x0C) >> 2
    subtype = (fc0 & 0xF0) >> 4
    if ftype == 1:                         # control
        if subtype in (0x8, 0x9, 0xa, 0xb):   # BACK_REQ/BACK/PS-Poll/RTS
            return 16
        return 10                          # CTS / ACK / CF-End(-Ack)
    base = 24
    if (fc1 & 0x03) == 0x03:
        base = 30
    if ftype == 2 and (subtype & 0x08):    # QoS data
        base += 2
    return base


def _extract_802_11(wire: bytes, frame_len: int) -> bytes:
    """Recover the original 802.11 frame from a TX bulk-OUT transfer, undoing the
    optional 2-byte mt76_insert_hdr_pad between MAC header and body (using the
    KERNEL-correct hdrlen so the recovery is right even for frame types the driver
    mis-sizes)."""
    body = wire[_TXINFO_LEN + _TXWI_LEN:]
    if len(body) < 2:
        return body[:frame_len]
    hdrlen = _kernel_hdrlen(body[0], body[1])
    if hdrlen % 4 != 0 and len(body) >= hdrlen + 2:
        return body[:hdrlen] + body[hdrlen + 2:hdrlen + 2 + (frame_len - hdrlen)]
    return body[:frame_len]


def _tx_frame(wire: bytes) -> bytes | None:
    """The 802.11 frame a TX bulk-OUT carries, or None if it is too short to hold one."""
    if len(wire) < _TXINFO_LEN + _TXWI_LEN + 2:
        return None
    frame_len = struct.unpack_from("<H", wire, _TXINFO_LEN + 6)[0]
    if frame_len < 10 or _TXINFO_LEN + _TXWI_LEN + frame_len > len(wire):
        return None
    return _extract_802_11(wire, frame_len)


def check_tx(data: dict, driver: MT76x2UDriver) -> str:
    """STRICT: rebuild every wire TX frame via the driver's real inject builder
    (tx.assemble_tx_frame + the endpoint tx.select_out_ep picks) and
    assert both bytes AND endpoint match. No frame type is excluded; a tally of exact
    / byte-divergent / endpoint-divergent is printed and any divergence fails."""
    ops = data["host_ops"]
    seen_fw = False
    current_channel = None
    txs = []   # (ep, wire, frame_802_11, ack, band_5ghz)
    for o in ops:
        if o["kind"] != "bulk":
            continue
        ep, wire = o["ep"], o["data"]
        if ep == rp.EP_MCU_OUT:
            if _txinfo_cmd_type(wire) == _CMD_SWITCH_CHANNEL_OP and len(wire) >= 5:
                current_channel = wire[4]
            seen_fw = True       # MCU traffic only flows once FW is up
            continue
        if not (seen_fw and ep in _CAPTURED_OUT_EP):
            continue
        frame = _tx_frame(wire)
        if frame is None:
            continue
        ack = bool(wire[_TXINFO_LEN + 4] & 0x01)
        band_5ghz = (current_channel or 0) >= 36
        txs.append((ep, wire, frame, ack, band_5ghz))

    print("CHECK D - TX descriptor (mt76x02 TXINFO + TXWI)")
    if not txs:
        print("  [UNVERIFIED] no post-boot 802.11 TX in this capture (stopped before aireplay)")
        return "skip"

    exact = byte_div = ep_div = 0
    by_kind = Counter()
    first_byte = first_ep = None
    for ep, wire, frame, ack, band_5ghz in txs:
        by_kind[_FC_NAME.get(frame[0] & 0xFC, f"0x{frame[0]:02x}")] += 1
        rate = mt_tx._TXWI_RATE_OFDM_6MBPS if band_5ghz else mt_tx._TXWI_RATE_CCK_1MBPS
        built = bytes(mt_tx.assemble_tx_frame(frame, ack, rate, driver.asic_rev, driver.chainmask))
        wire = bytes(wire)
        built_ep = _CAPTURED_OUT_EP[mt_tx.select_out_ep(frame)]
        if ep != built_ep:
            ep_div += 1
            if first_ep is None:
                first_ep = (f"fc0=0x{frame[0]:02x} wire ep=0x{ep:02x}, "
                            f"wifit3 inject_frame would send on EP 0x{built_ep:02x}")
            continue
        if built == wire:
            exact += 1
            continue
        byte_div += 1
        if first_byte is None:
            n = min(len(built), len(wire))
            d = next((i for i in range(n) if built[i] != wire[i]), n)
            first_byte = (f"band={'5GHz' if band_5ghz else '2.4GHz'} ep=0x{ep:02x} "
                          f"fc0=0x{frame[0]:02x} byte {d}: built "
                          f"{built[d:d+4].hex() if d < len(built) else '-'} vs wire "
                          f"{wire[d:d+4].hex() if d < len(wire) else '-'} "
                          f"(len {len(built)} vs {len(wire)})")
    print(f"  {len(txs)} TX frames: {dict(by_kind)}")
    print(f"  exact byte+endpoint match: {exact}; byte-divergent: {byte_div}; "
          f"endpoint-divergent: {ep_div}")
    if byte_div:
        print(f"  [FAIL] first byte divergence: {first_byte}")
    if ep_div:
        print(f"  [FAIL] first endpoint divergence: {first_ep}")
    if byte_div or ep_div:
        return "fail"
    print(f"  [PASS] all {exact} TX frames rebuilt byte-for-byte (descriptor + endpoint)")
    return "pass"


def run(cap: str | None = None) -> int:
    """Dispatcher entry. 0 = full green, 1 = divergence/failure, 2 = clean but waived."""
    logging.getLogger("wifit3").setLevel(logging.CRITICAL)
    _real_sleep, time.sleep = time.sleep, lambda *a, **k: None
    _real_asleep = asyncio.sleep

    async def _fast_sleep(delay, *a, **k):
        return await _real_asleep(0)
    asyncio.sleep = _fast_sleep
    try:
        return _run(cap)
    finally:
        time.sleep = _real_sleep
        asyncio.sleep = _real_asleep


def _run(cap: str | None) -> int:
    cap = cap or DEFAULT_CAP
    path = cap if Path(cap).is_absolute() else str(REPO / cap)
    if not Path(path).exists():
        print(f"FAIL: no such capture {path}")
        return 1
    pkts = E.parse_pcapng(path)
    dev = E.busiest_vendor_devnum(pkts)
    if dev is None:
        print(f"FAIL: no vendor-control device found in {path}")
        return 1
    capture = E.extract(E.drop_rx_stream(pkts), dev)
    drivers: list[MT76x2UDriver] = []
    tuned_channels: list[int] = []
    walk = E.Walk(capture, waivers=waivers(capture.ops, drivers, tuned_channels), continue_responses=True)
    mt_driver.RxDrainer = _IdleRxDrainer
    try:
        asyncio.run(_drive(walk, drivers, tuned_channels))
    except E.Divergence:
        pass
    except Exception as e:  # noqa: BLE001
        print(f"\n[harness] bring-up raised {type(e).__name__}: {e}")
    boot_rc = walk.report(f"mt76x2u verify · {Path(path).name}")
    print()
    tx_verdict = check_tx(rp.extract(pkts, rp.detect_card(pkts)), drivers[0])

    if boot_rc == 1 or tx_verdict == "fail":
        print("\n[FAIL] see localized divergence(s) above")
        return 1
    if boot_rc == 2 or tx_verdict == "skip":
        print("\n[INCOMPLETE] not a full pass (waivers, or no TX in this capture)")
        return 2
    print("\n[PASS] all checks green")
    return 0


def main() -> int:
    return run(sys.argv[1] if len(sys.argv) > 1 else None)


if __name__ == "__main__":
    raise SystemExit(main())
