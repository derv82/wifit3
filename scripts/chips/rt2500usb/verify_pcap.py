"""Replay the rt2500usb driver against captures of the Linux rt2500usb driver on an RT2570 card.

One ReplayDevice cursor; each main.log step drives the driver entry point it implies:
plug-in or modprobe -> a new RT2500USBDriver.connect() minus the USB claim; ``iw set channel N``
-> mac80211's two tunes, set_channel(1) + set_channel(N); each captured bulk-OUT URB of a step ->
inject_frame() of its 802.11 frame, byte-diffed; rmmod -> close(). Exit 0 only if every op
matched or was absorbed by a named waiver.

    uv run python scripts/chips/rt2500usb/verify_pcap.py <capture dir | capture-N.pcap>
"""
from __future__ import annotations

import asyncio
import bisect
import logging
import re
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO / "scripts" / "porting"))

import rt2x00_pcap_replay as rp
from pcap_slicer import parse_log
from wifit3.chips.rt2500usb import chan as chan_module
from wifit3.chips.rt2500usb import driver as driver_module
from wifit3.chips.rt2500usb.constants import (
    MAC_CSR1,
    MAC_CSR20,
    MAC_CSR21,
    MAX_TXPOWER,
    PHY_CSR9,
    PHY_CSR9_RF_VALUE,
    RF3_TXPOWER,
    TXD_DESC_SIZE,
    TXD_W0_ACK,
    TXD_W0_DATABYTE_COUNT,
    TXD_W0_RETRY_LIMIT,
    TXRX_CSR2,
    USB_MULTI_READ,
    USB_MULTI_WRITE,
)
from wifit3.chips.rt2500usb.driver import RT2500USBDriver
from wifit3.chips.rt2500usb.transport import get_field16, set_field16

PLUG_IN = "<hardware_plugin_and_initialization>"
MODPROBE = re.compile(r"\bmodprobe\b")
SET_CHANNEL = re.compile(r"\biw dev \S+ set channel (\d+)$")
RMMOD = re.compile(r"\brmmod\b")
# Steps whose kernel work connect() already does (ifup + monitor entry) or that only TX.
NO_DRIVER_CALL = re.compile(r"\bip link set \S+ (down|up)$|\biw dev \S+ set type monitor$"
                            r"|\bairmon-ng start\b|\baireplay-ng\b")

# mac80211 dflt_chandef: first channel of the first band (mac80211 main.c:1248-1269).
MAC80211_DEFAULT_CHANNEL = 1
CONNECT_TUNE_WAIVER = (
    "connect() ends tuned to channel 1",
    "wont-fix.md. The kernel's ifup tunes nothing (hw.conf.chandef is already dflt_chandef, "
    "mac80211 main.c:1269); its first tune is the first iw set channel's release to "
    "dflt_chandef (main.c:126-150). connect()'s channel-1 tune is byte-diffed against that "
    "tune, so that step drives set_channel(N) only.")
INJECTOR_NOACK_WAIVER = (
    "TXD ACK of an injector NOACK frame",
    "wont-fix.md \"No per-frame no-ACK\". The injector's radiotap TX_FLAGS NOACK sets "
    "IEEE80211_TX_CTL_NO_ACK (mac80211 tx.c:2157-2158), so the C leaves ENTRY_TXD_ACK clear "
    "(rt2x00queue.c:406-407) and writes TXD_W0_ACK 0 (rt2500usb.c:1070-1071); the port sets ACK "
    "for a unicast addr1. Accepted only as that bit: wire ACK 0, port ACK 1, unicast addr1.")
LED_WAIVER = (
    "rt2x00leds LED register read-modify-write",
    "wont-fix.md \"LED lights on TX only, off otherwise. No timer-driven blink.\" The C's LED "
    "class ops brightness_set / blink_set read-modify-write MAC_CSR20 / MAC_CSR21 "
    "(rt2500usb.c:265-295); wifit3 writes MAC_CSR20 only from its own led_enable. Absorbed as "
    "a MAC_CSR20 or MAC_CSR21 read then a write of the same register.")
WARM_CHECK_WAIVER = (
    "is_chip_warm MAC_CSR1 read",
    "wifit3 keeps its warm reattach (a decided deviation). The C has no warm check: probe_hw "
    "(rt2500usb.c:1765-1767) goes straight to cold init. The capture is a cold plug-in, so the "
    "MAC_CSR1 read inside mac.is_chip_warm is answered HOST_READY clear, with no wire op.")
SEQNO_WAIVER = (
    "sequence number of an injector NOSEQNO frame",
    "wont-fix.md \"inject_frame stamps the sequence number\". The injector's radiotap TX_FLAGS "
    "NOSEQNO sets IEEE80211_TX_CTRL_NO_SEQNO (mac80211 tx.c:2159-2160), so mac80211 sets no "
    "ASSIGN_SEQ (tx.c:844) and rt2x00queue leaves the injector's seq_ctrl (rt2x00queue.c:207-223); "
    "the port stamps its software seqno. Accepted only as frame bytes 22-23 with the same fragment "
    "number.")
RETRY_LIMIT_WAIVER = (
    "TXD retry limit 0 vs the radiotap rate path's 0xF",
    "wifit3 keeps 0 (a decided deviation; at 6, WEP ARP replay fell from ~100 to ~15-20 IVs/s). "
    "The capture's injector sends a radiotap rate, so mac80211 sets rates[0].count = "
    "min(retries + 1, max_rate_tries 0) = 0 (tx.c:2298-2299) and rt2x00queue's count - 1 "
    "(rt2x00queue.c:424) lands as 0xF in TXD_W0_RETRY_LIMIT (rt2500usb.c:1067). Accepted only as "
    "that field: wire 0xF, port 0.")
INJECT_RX_DISABLE_WAIVER = (
    "TXRX_CSR2 DISABLE_RX set and cleared around each inject",
    "wifit3 keeps it (a decided deviation): without it, TX on Windows/WinUSB drops from 743 to 189 "
    "frames/s and FakeAP hears 6 of 50 probe requests. The C's TX path touches no RX queue "
    "(rt2x00mac.c:89-159, rt2x00queue.c:614-716). Absorbed as the TXRX_CSR2 reads and writes of "
    "mac.stop_queue_rx / start_queue_rx inside _do_inject, answered with no wire op.")
# conf->power_level the capture machine's regdomain gave the 2.4 GHz channels.
CAPTURED_POWER_LEVEL = 20
REGDOMAIN_TXPOWER_WAIVER = (
    "RF3 TX power from the regdomain cap",
    "wont-fix.md \"No regulatory domain: TX power takes the EEPROM/EFUSE cap only\". mac80211 caps "
    "conf->power_level at the regdomain's limit and rt2x00lib_config passes it to config_channel / "
    "config_txpower (rt2x00config.c:254, rt2500usb.c:660-663); wifit3 has no regdomain and passes the "
    "channel's max_power, MAX_TXPOWER (rt2500usb.c:1731). Accepted only as the PHY_CSR9 write of an "
    "rf_write(3): port = that word with TXPOWER_TO_DEV(31), wire = the same word with TXPOWER_TO_DEV(20).")


def _phy_csr9(rf3: int, txpower: int) -> bytes:
    """The PHY_CSR9 write rf_write(3) makes for ``rf3`` with ``txpower`` in RF3_TXPOWER."""
    word = set_field16(rf3, RF3_TXPOWER, chan_module.TXPOWER_TO_DEV(txpower))
    return set_field16(0, PHY_CSR9_RF_VALUE, word & 0xFFFF).to_bytes(2, "little")


def _absorb_led_op(ops: list[dict], i: int) -> tuple[str, int] | None:
    if i + 1 >= len(ops):
        return None
    read, write = ops[i], ops[i + 1]
    if (read["dir"] == "IN" and read["breq"] == USB_MULTI_READ and read["addr"] in (MAC_CSR20, MAC_CSR21)
            and write["dir"] == "OUT" and write["breq"] == USB_MULTI_WRITE and write["addr"] == read["addr"]):
        return LED_WAIVER[0], 2
    return None


def captured_mpdu(urb: dict) -> bytes:
    """The 802.11 frame in a captured rt2500usb TX URB: TXD_W0_DATABYTE_COUNT bytes after the TXD."""
    word0 = int.from_bytes(urb["data"][0:4], "little")
    return urb["data"][TXD_DESC_SIZE:TXD_DESC_SIZE + get_field16(word0, TXD_W0_DATABYTE_COUNT)]


class RT2500USBReplayDevice(rp.ReplayDevice):
    """Clears the port's TXD_W0_ACK where INJECTOR_NOACK_WAIVER applies and sets
    RETRY_LIMIT_WAIVER's field and SEQNO_WAIVER's seq_ctrl, then byte-diffs; answers
    WARM_CHECK_WAIVER's read and INJECT_RX_DISABLE_WAIVER's TXRX_CSR2 ops with no wire op;
    substitutes REGDOMAIN_TXPOWER_WAIVER's PHY_CSR9 write."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.injector_noack_waived = 0
        self.retry_limit_waived = 0
        self.seqno_waived = 0
        self.in_is_chip_warm = False
        self.warm_check_waived = 0
        self.rf3_word: int | None = None
        self.regdomain_txpower_waived = 0
        self.in_do_inject = False
        self.inject_rx_disable_waived = 0

    def ctrl_transfer(self, bmRequestType, bRequest, wValue, wIndex, data_or_wLength, timeout=None):
        if self.in_do_inject and self.divergence is None and wIndex == TXRX_CSR2:
            self.inject_rx_disable_waived += 1
            if bmRequestType & 0x80:
                return bytes(data_or_wLength)
            return len(data_or_wLength)
        if (self.rf3_word is not None and self.divergence is None and not bmRequestType & 0x80
                and wIndex == PHY_CSR9):
            if self.i < len(self.ops) and self.ops[self.i]["addr"] != PHY_CSR9:
                self.drain()
            op = self.ops[self.i] if self.i < len(self.ops) else None
            if (op is not None and op["dir"] == "OUT" and op["addr"] == PHY_CSR9
                    and bytes(data_or_wLength) == _phy_csr9(self.rf3_word, MAX_TXPOWER)
                    and op["data"] == _phy_csr9(self.rf3_word, CAPTURED_POWER_LEVEL)):
                data_or_wLength = op["data"]
                self.regdomain_txpower_waived += 1
        if (self.in_is_chip_warm and self.divergence is None and bmRequestType & 0x80
                and bRequest == USB_MULTI_READ and wIndex == MAC_CSR1):
            self.warm_check_waived += 1
            return bytes(data_or_wLength)           # MAC_CSR1_HOST_READY clear: is_chip_warm() is False
        return super().ctrl_transfer(bmRequestType, bRequest, wValue, wIndex, data_or_wLength, timeout)

    def write(self, endpoint, data, timeout=None):
        payload = bytes(data)
        if self.divergence is None and self.tx_i < len(self.tx_urbs):
            urb = self.tx_urbs[self.tx_i]
            port_w0 = int.from_bytes(payload[0:4], "little")
            wire_w0 = int.from_bytes(urb["data"][0:4], "little")
            addr1 = captured_mpdu(urb)[4:10]
            if (port_w0 & TXD_W0_ACK and not wire_w0 & TXD_W0_ACK
                    and len(addr1) == 6 and not addr1[0] & 0x01):
                payload = (port_w0 & ~TXD_W0_ACK).to_bytes(4, "little") + payload[4:]
                self.injector_noack_waived += 1
                port_w0 &= ~TXD_W0_ACK
            if (get_field16(port_w0, TXD_W0_RETRY_LIMIT) == 0
                    and get_field16(wire_w0, TXD_W0_RETRY_LIMIT) == 0xF):
                port_w0 = set_field16(port_w0, TXD_W0_RETRY_LIMIT, 0xF)
                payload = port_w0.to_bytes(4, "little") + payload[4:]
                self.retry_limit_waived += 1
            seq_at = TXD_DESC_SIZE + 22
            wire_seq = urb["data"][seq_at:seq_at + 2]
            port_seq = payload[seq_at:seq_at + 2]
            if (len(wire_seq) == 2 and len(port_seq) == 2 and wire_seq != port_seq
                    and wire_seq[0] & 0x0F == port_seq[0] & 0x0F):
                payload = payload[:seq_at] + wire_seq + payload[seq_at + 2:]
                self.seqno_waived += 1
        return super().write(endpoint, payload, timeout)


class Walk:
    def __init__(self, dev: RT2500USBReplayDevice):
        self.dev = dev
        self.driver: RT2500USBDriver | None = None
        self.steps_done = 0
        self.monitor_channel = MAC80211_DEFAULT_CHANNEL
        self.connect_tune_unclaimed = False
        self.connect_tune_waived = 0
        self.rejected: list[int] = []


async def _run_step(w: Walk, cmd: str, urbs: list[dict]) -> None:
    """Drive the driver call ``cmd`` implies, then inject the step's TX URBs."""
    tune = SET_CHANNEL.search(cmd)
    if cmd == PLUG_IN or MODPROBE.search(cmd):
        w.driver = RT2500USBDriver(w.dev)
        w.driver._claim = lambda: None
        await w.driver.connect()
        w.monitor_channel = MAC80211_DEFAULT_CHANNEL
        w.connect_tune_unclaimed = True
    elif tune:
        ch = int(tune.group(1))
        if ch not in w.driver.SUPPORTED_CHANNELS:
            w.rejected.append(ch)                   # unregistered channel: iw fails, no tune
        elif ch != w.monitor_channel:               # cfg.c:1068-1070 skips an identical chandef
            if w.connect_tune_unclaimed:
                w.connect_tune_unclaimed = False
                w.connect_tune_waived += 1
            else:
                await w.driver.set_channel(MAC80211_DEFAULT_CHANNEL)
            await w.driver.set_channel(ch)
            w.monitor_channel = ch
    elif RMMOD.search(cmd):
        await w.driver.close()
    elif not NO_DRIVER_CALL.search(cmd):
        raise LookupError(f"no driver call for main.log step: {cmd}")
    for urb in urbs:
        await w.driver.inject_frame(captured_mpdu(urb))


async def _walk(w: Walk, steps: list[dict], urbs_per_step: list[list[dict]]) -> None:
    for step, urbs in zip(steps, urbs_per_step):
        await _run_step(w, step["cmd"], urbs)
        if w.dev.divergence is not None:            # raised inside the driver and swallowed there
            raise w.dev.divergence
        w.steps_done += 1


def _verify(pcap: Path) -> tuple[int, str]:
    log_dir = pcap.parent / f"{pcap.stem}_logs"
    if not (log_dir / "main.log").is_file():
        return 1, f"{pcap.name}: FAIL, no {log_dir / 'main.log'}"
    card = rp.find_card_device(pcap)
    audit_ok = rp.audit_coverage(pcap, card)
    ops = rp.extract_ops(pcap, card)
    tx_urbs = rp.extract_bulk_out(pcap, card)
    steps = parse_log(str(log_dir / "main.log"))
    nums, epochs = rp.frame_epochs(pcap)
    starts = [nums[min(bisect.bisect_left(epochs, s["epoch"]), len(nums) - 1)] for s in steps]
    ends = starts[1:] + [nums[-1] + 1]
    urbs_per_step = [[u for u in tx_urbs if a <= u["frame"] < b] for a, b in zip(starts, ends)]
    print(f"{pcap.name}: card dev{card}, {len(ops)} control ops, {len(tx_urbs)} bulk-OUT URBs, "
          f"{len(steps)} main.log steps")

    endpoints = rp.interface_endpoints(pcap, card)
    dev = RT2500USBReplayDevice(ops, absorb=_absorb_led_op, tx_urbs=tx_urbs)
    dev.get_active_configuration = lambda: {(0, 0): endpoints}
    w = Walk(dev)
    real_rx_reader = driver_module.RxReaderThread
    driver_module.RxReaderThread = rp.RxReaderStub
    real_is_chip_warm = driver_module.is_chip_warm

    def is_chip_warm(t) -> bool:
        dev.in_is_chip_warm = True
        try:
            return real_is_chip_warm(t)
        finally:
            dev.in_is_chip_warm = False

    driver_module.is_chip_warm = is_chip_warm
    real_do_inject = RT2500USBDriver._do_inject

    def do_inject(self, frame_bytes: bytes) -> None:
        dev.in_do_inject = True
        try:
            real_do_inject(self, frame_bytes)
        finally:
            dev.in_do_inject = False

    RT2500USBDriver._do_inject = do_inject
    real_rf_write = chan_module.rf_write

    def rf_write(t, word: int, value: int) -> None:
        dev.rf3_word = value if word == 3 else None
        try:
            real_rf_write(t, word, value)
        finally:
            dev.rf3_word = None

    chan_module.rf_write = rf_write
    error = None
    try:
        asyncio.run(_walk(w, steps, urbs_per_step))
    except rp.Divergence:
        pass
    except Exception as e:  # noqa: BLE001 -- a port exception ends the walk; reported below
        error = e
    finally:
        driver_module.RxReaderThread = real_rx_reader
        driver_module.is_chip_warm = real_is_chip_warm
        RT2500USBDriver._do_inject = real_do_inject
        chan_module.rf_write = real_rf_write

    complete = (error is None and dev.divergence is None and dev.i == len(ops)
                and dev.tx_i == len(tx_urbs))
    if not complete:
        k = w.steps_done
        print(f"\nFIRST DIVERGENCE at op {dev.i}, TX URB {dev.tx_i}, driving step {k + 1}/{len(steps)} "
              f"'{steps[k]['cmd'] if k < len(steps) else 'after the last step'}'")
        if dev.divergence is not None:
            print(f"  {dev.divergence}")
        elif error is not None:
            print(f"  {type(error).__name__}: {error}")
        else:
            print("  capture ops the driver did not emit")
        if dev.i < len(ops):
            print(f"  capture op: {rp.ReplayDevice._fmt(ops[dev.i])}")
    print(f"iw channels rejected: {w.rejected or 'none'}")
    print("waivers:")
    print(f"  {CONNECT_TUNE_WAIVER[0]}: {w.connect_tune_waived}. {CONNECT_TUNE_WAIVER[1]}")
    print(f"  {INJECTOR_NOACK_WAIVER[0]}: {dev.injector_noack_waived} TX URBs. {INJECTOR_NOACK_WAIVER[1]}")
    print(f"  {RETRY_LIMIT_WAIVER[0]}: {dev.retry_limit_waived} TX URBs. {RETRY_LIMIT_WAIVER[1]}")
    print(f"  {SEQNO_WAIVER[0]}: {dev.seqno_waived} TX URBs. {SEQNO_WAIVER[1]}")
    print(f"  {LED_WAIVER[0]}: {dev.waived_hits[LED_WAIVER[0]]} hits, {dev.waived_ops[LED_WAIVER[0]]} ops. "
          f"{LED_WAIVER[1]}")
    print(f"  {WARM_CHECK_WAIVER[0]}: {dev.warm_check_waived}. {WARM_CHECK_WAIVER[1]}")
    print(f"  {REGDOMAIN_TXPOWER_WAIVER[0]}: {dev.regdomain_txpower_waived}. {REGDOMAIN_TXPOWER_WAIVER[1]}")
    print(f"  {INJECT_RX_DISABLE_WAIVER[0]}: {dev.inject_rx_disable_waived} ops. {INJECT_RX_DISABLE_WAIVER[1]}")
    past = f"step {w.steps_done} '{steps[w.steps_done - 1]['cmd']}'" if w.steps_done else "no step"
    verdict = "PASS" if complete and audit_ok else "FAIL"
    if not audit_ok:
        verdict += " (coverage audit found a blind spot)"
    return (0 if verdict == "PASS" else 1,
            f"{pcap.name}: reached op {dev.i} of {len(ops)}, TX URB {dev.tx_i} of {len(tx_urbs)}, "
            f"past {past}; {verdict}")


def run(cap: str | None) -> int:
    if cap is None:
        print(__doc__)
        return 2
    logging.getLogger("wifit3").setLevel(logging.CRITICAL)
    path = Path(cap)
    pcaps = sorted(path.glob("capture-*.pcap")) if path.is_dir() else [path]
    if not pcaps or not all(p.is_file() for p in pcaps):
        print(f"FAIL: no captures at {path}")
        return 1
    real_sleep, time.sleep = time.sleep, lambda *a, **k: None
    try:
        results = [_verify(p) for p in pcaps]
    finally:
        time.sleep = real_sleep
    print()
    for _, summary in results:
        print(summary)
    return max(code for code, _ in results)


def main() -> int:
    return run(sys.argv[1] if len(sys.argv) > 1 else None)


if __name__ == "__main__":
    raise SystemExit(main())
