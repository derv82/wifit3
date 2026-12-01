"""verify_pcap for MT76x0U (MT7610U).

Drives the driver's real _bringup() over one cursor via mt76_verify_replay.py and reports
coverage plus every named waiver. CHECK D rebuilds each captured TX frame with
tx.build_inject_packet and diffs the descriptor and endpoint against the wire.

Usage: uv run python scripts/chips/mt76x0u/verify_pcap.py [<pcap>]
"""
from __future__ import annotations

import asyncio
import logging
import struct
import sys
import time
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO / "scripts" / "porting"))

import mt76_verify_replay as E
import mt76usb_pcap_replay as rp

from wifit3.chips.mt76x0u import SUPPORTED_IDS
from wifit3.chips.mt76x0u import rx as mt_rx
from wifit3.chips.mt76x0u import tx as mt_tx
from wifit3.chips.mt76x0u.constants import MT_EP_OUT_AC_VO
from wifit3.chips.mt76x0u.driver import FW_FILE_FALLBACK, FW_FILE_PRIMARY, MT76x0UDriver
from wifit3.errors import BringUpError

DEFAULT_CAP = "driver_captures/captures_mt76x0u_2/capture-1.pcap"

_TXWI_LEN = 20
_DMA_INFO_LEN = 4
# The captured 0e8d:7610's high-speed ep0: bMaxPacketSize0 = 64, so usb->data_len = 64 (usb.c:1083).
_CAPTURED_DATA_LEN = 64
# The captured 0e8d:7610's bulk endpoints, in descriptor order (mt76u_set_endpoints, usb.c:293).
_CAPTURED_IN_EP = [0x84, 0x85]
_CAPTURED_OUT_EP = [0x08, 0x04, 0x05, 0x06, 0x07, 0x09]
_FC_NAME = {0xc0: "deauth", 0xa0: "disassoc", 0xb0: "auth", 0x40: "probe_req",
            0x50: "probe_resp", 0x48: "null", 0x88: "qos_null", 0x80: "beacon"}


def waivers() -> E.WaiverSet:
    return E.WaiverSet(
        E.Waiver(
            "USB enumeration",
            "standard-type control requests usbcore issues while enumerating; mt76x0u sends "
            "only vendor and class requests (usb.c __mt76u_vendor_request, usb_mcu.c).",
            match=lambda op: op.cls == "ctrl" and op.reqtype == "standard",
        ),
        E.FAILED_VENDOR_REQUEST_RESENT,
        E.RX_FILTER_ACK_BIT_KEPT_SET,
    )


class _IdleRxDrainer:
    """A reader thread would take the EP 0x85 MCU responses the cursor serves."""

    def __init__(self, *args, **kwargs):
        pass

    async def start(self) -> None:
        pass

    async def stop(self) -> None:
        pass


class _DriverWithoutCalTimer(MT76x0UDriver):
    """cal_work runs where the wire shows its first tick (op #1537, past the walk), not on a timer."""

    async def _periodic_calibrate(self) -> None:
        pass


def _fw_file() -> Path:
    return FW_FILE_PRIMARY if FW_FILE_PRIMARY.exists() else FW_FILE_FALLBACK


async def _run_bringup(walk: E.Walk) -> None:
    async def go(dev):
        try:
            driver = _DriverWithoutCalTimer(dev, SUPPORTED_IDS[0])
            driver.transport.data_len = _CAPTURED_DATA_LEN   # claim runs in connect(), not _bringup()
            driver.transport.in_ep = _CAPTURED_IN_EP    # set_endpoints runs in connect(), not _bringup()
            driver.transport.out_ep = _CAPTURED_OUT_EP
            return await driver._bringup(_fw_file())
        except BringUpError as e:
            if isinstance(e.__cause__, E.Divergence):
                raise e.__cause__
            raise
    await walk.run_async(go, "bringup")


# ---------------------------------------------------------------------------
# CHECK D — TX descriptor accuracy (2.4 GHz inject only).
# ---------------------------------------------------------------------------

def check_tx(data: dict) -> str:
    seen_fw = False
    txs = []   # (ep, wire, frame, ack)
    for o in data["host_ops"]:
        if o["kind"] != "bulk":
            continue
        ep, wire = o["ep"], o["data"]
        if ep == rp.EP_MCU_OUT:
            seen_fw = True       # MCU/FW traffic precedes any inject
            continue
        if not (seen_fw and ep in (0x07, 0x04)):
            continue
        if len(wire) < _DMA_INFO_LEN + _TXWI_LEN + 2:
            continue
        txwi = wire[_DMA_INFO_LEN:_DMA_INFO_LEN + _TXWI_LEN]
        frame_len = struct.unpack_from("<H", txwi, 6)[0]
        ack = bool(txwi[4] & 0x01)
        if frame_len < 10 or _DMA_INFO_LEN + _TXWI_LEN + frame_len > len(wire):
            continue
        frame = wire[_DMA_INFO_LEN + _TXWI_LEN:_DMA_INFO_LEN + _TXWI_LEN + frame_len]
        txs.append((ep, wire, frame, ack))

    print("CHECK D - TX descriptor (mt76x02 DMA-info + TXWI, 2.4 GHz)")
    if not txs:
        print("  [UNVERIFIED] no post-boot 802.11 TX in this capture (stopped before aireplay)")
        return "skip"

    # STRICT: rebuild every wire TX frame via the driver's real build_inject_packet +
    # the out_ep[MT_EP_OUT_AC_VO] inject_80211_frame always uses; assert bytes AND endpoint.
    # No frame type and no byte (incl. the TXWI rate field) is excused.
    exact = byte_div = ep_div = 0
    by_kind = Counter()
    first_byte = first_ep = None
    for ep, wire, frame, ack in txs:
        by_kind[_FC_NAME.get(frame[0] & 0xFC, f"0x{frame[0]:02x}")] += 1
        # _inject_frame's rate for the capture's 2.4 GHz injection channel.
        built = bytes(mt_tx.build_inject_packet(frame, request_ack=ack, wcid=0xFF,
                                                rate=mt_tx.TXWI_RATE_CCK_1MBPS))
        wire = bytes(wire)
        if ep != _CAPTURED_OUT_EP[MT_EP_OUT_AC_VO]:
            ep_div += 1
            if first_ep is None:
                first_ep = (f"fc0=0x{frame[0]:02x} wire ep=0x{ep:02x}, wifit3 "
                            f"inject_80211_frame would send on EP 0x{_CAPTURED_OUT_EP[MT_EP_OUT_AC_VO]:02x}")
            continue
        if built == wire:
            exact += 1
            continue
        byte_div += 1
        if first_byte is None:
            n = min(len(built), len(wire))
            d = next((i for i in range(n) if built[i] != wire[i]), n)
            first_byte = (f"ep=0x{ep:02x} fc0=0x{frame[0]:02x} byte {d}: built "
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
    walk = E.Walk(capture, waivers=waivers(), continue_responses=True)
    mt_rx.RxDrainer = _IdleRxDrainer
    try:
        asyncio.run(_run_bringup(walk))
    except E.Divergence:
        pass
    except Exception as e:  # noqa: BLE001
        print(f"\n[harness] bring-up raised {type(e).__name__}: {e}")
    boot_rc = walk.report(f"mt76x0u verify · {Path(path).name}")
    print()
    tx_verdict = check_tx(rp.extract(pkts, rp.detect_card(pkts)))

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
