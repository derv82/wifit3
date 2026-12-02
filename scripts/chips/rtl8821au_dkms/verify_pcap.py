"""Verify the RTL8821AU port against its cold-boot captures.

One forward cursor over the card's vendor control ops and bulk-OUT URBs, in capture order. Drives
the driver's real _bringup(), set_channel() and inject_frame(); reads return the card's recorded
values, writes must match byte-for-byte. Ops the driver does not emit are waived by name and
counted against the match; the first op the port does not reproduce is the divergence.

    uv run python scripts/porting/verify_pcap.py rtl8821au_dkms [capture-1|2|3|path/to/capture.pcap] [--verbose]
"""
from __future__ import annotations

import asyncio
import logging
import sys
import time
from array import array
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import usb.core

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "scripts" / "porting"))

import rtw88_pcap_replay as rp  # noqa: E402

from wifit3.chips.rtl8821au_dkms import SUPPORTED_IDS  # noqa: E402
from wifit3.chips.rtl8821au_dkms.driver import Rtl8821auDkmsDriver  # noqa: E402
from wifit3.chips.rtl8821au_dkms.rx import iter_frames  # noqa: E402
from wifit3.dot11.parser import WlanFrameParser  # noqa: E402

CAP_DIR = REPO / "driver_captures" / "captures_rtl8821au"
DEFAULT_CAPTURE = "capture-1"

REG_LEDCFG2 = 0x004E            # hal_com_reg.h:75
REG_GPIO_PIN_CTRL_2 = 0x0060    # hal_com_reg.h:81
REG_TXDMA_STATUS = 0x0210       # hal_com_reg.h:175; the dynamic-check watchdog's first read
REG_CCK_CHECK = 0x0454          # hal_com_reg.h:271; phy_SwBand8812's band-marker read opens every tune
REG_RF_A_LSSI = 0x0C90          # path-A RF write port: (rf_reg << 20) | data
RF_CHNLBW = 0x18
TXDESC_SIZE = 40
BULK_IN_EP = 0x84
UNIT_SCAN_LIMIT = 2000          # ops scanned ahead for a tune's channel write (a band switch reloads the AGC table)


@dataclass
class Waiver:
    name: str
    why: str
    frames: list[int] = field(default_factory=list)


def _is_read(op: dict, addr: int) -> bool:
    return op["dir"] == "IN" and op["wval"] == addr


def _is_async_opener(op: dict) -> bool:
    return _is_read(op, REG_TXDMA_STATUS) or _is_read(op, REG_LEDCFG2) or _is_read(op, REG_GPIO_PIN_CTRL_2)


def _is_unit_opener(op: dict) -> bool:
    return op["dir"] == "BULK" or _is_read(op, REG_CCK_CHECK) or _is_async_opener(op)


WATCHDOG = Waiver(
    "vendor dynamic-check watchdog",
    "rtw_dynamic_chk_wk (sreset checks + phydm_watchdog) every 2 s; the port's dig.watchdog_tick is "
    "a reduced DIG and runs on its own clock, so the vendor's ticks are not reproduced")
LED = Waiver(
    "vendor SW LED",
    "the vendor blinks the link LED from a timer (REG_LEDCFG2 / REG_GPIO_PIN_CTRL_2); the port "
    "drives the LED only around TX")


class ReplayCursor:
    """A usb.core.Device stand-in over the capture's op stream. Before each driver op, an async
    unit (watchdog, LED) the wire has queued at the cursor is waived; then the op must match."""

    def __init__(self, ops: list[dict]):
        self.ops = ops
        self.i = 0
        self.matched = 0
        self.waivers = [WATCHDOG, LED]

    def next_unit_op(self) -> Optional[int]:
        return self.i if self.i < len(self.ops) else None

    def waive_async_unit(self) -> None:
        """Skip the watchdog or LED unit opening at the cursor. A watchdog runs to the next tune,
        bulk-OUT or watchdog (an LED blink landing inside it is skipped with it); an LED blink is
        its own LEDCFG2/GPIO ops."""
        op = self.ops[self.i]
        if _is_read(op, REG_TXDMA_STATUS):
            waiver = WATCHDOG
        else:
            waiver = LED
        waiver.frames.append(op["frame"])
        self.i += 1
        while self.i < len(self.ops):
            op = self.ops[self.i]
            if op["dir"] == "BULK" or _is_read(op, REG_CCK_CHECK) or _is_read(op, REG_TXDMA_STATUS):
                return
            if waiver is LED and op["wval"] not in (REG_LEDCFG2, REG_GPIO_PIN_CTRL_2):
                return
            waiver.frames.append(op["frame"])
            self.i += 1

    def _next(self, port_addr: Optional[int]) -> dict:
        while self.i < len(self.ops) and _is_async_opener(self.ops[self.i]) \
                and self.ops[self.i]["wval"] != port_addr:
            self.waive_async_unit()
        if self.i >= len(self.ops):
            raise rp.Divergence(f"op#{self.i}: port issued an op past the end of the capture")
        op = self.ops[self.i]
        self.i += 1
        return op

    def ctrl_transfer(self, bmRequestType: int, bRequest: int, wValue: int, wIndex: int,
                      data_or_wLength, timeout: Optional[int] = None):
        op = self._next(wValue)
        is_in = bool(bmRequestType & 0x80)
        want = f"{'IN' if is_in else 'OUT'} 0x{wValue:04x}"
        if op["dir"] == "BULK" or op["dir"] != ("IN" if is_in else "OUT") \
                or op["breq"] != bRequest or op["wval"] != wValue or op["widx"] != wIndex:
            raise rp.Divergence(f"op#{self.i - 1}: port issued {want}, capture has {rp.ReplayDevice._fmt(op)}")
        if is_in:
            if op["width"] != data_or_wLength:
                raise rp.Divergence(f"op#{self.i - 1}: port reads {data_or_wLength}B, capture has "
                                    f"{rp.ReplayDevice._fmt(op)}")
            self.matched += 1
            return op["data"]
        payload = bytes(data_or_wLength) if data_or_wLength else b""
        if payload != op["data"]:
            raise rp.Divergence(f"op#{self.i - 1}: port wrote 0x{wValue:04x}={payload.hex()}, capture has "
                                f"{rp.ReplayDevice._fmt(op)}")
        self.matched += 1
        return len(payload)

    def write(self, endpoint: int, data, timeout: Optional[int] = None) -> int:
        op = self._next(None)
        payload = bytes(data)
        if op["dir"] != "BULK" or payload != op["data"]:
            raise rp.Divergence(f"op#{self.i - 1}: port sent bulk-OUT {len(payload)}B {payload[:24].hex()}, "
                                f"capture has {rp.ReplayDevice._fmt(op)} {op['data'][:24].hex()}")
        self.matched += 1
        return len(payload)

    def read(self, endpoint: int, size: int, timeout: Optional[int] = None) -> array:
        """Bulk-IN is not replayed through the reader (validate_rx decodes it); idle like a quiet channel."""
        time.sleep(0.01)
        raise usb.core.USBError("replay bulk-IN idle (timeout)", errno=110)

    def stack_trace(self, center: int, span: int = 8) -> str:
        lines = []
        for j in range(max(0, center - span), min(len(self.ops), center + span + 1)):
            mark = ">>>" if j == center else "   "
            lines.append(f"  {mark} op#{j:<6} {rp.ReplayDevice._fmt(self.ops[j])}")
        return "\n".join(lines)


def peek_hop_channel(ops: list[dict], start: int) -> Optional[int]:
    """The channel a tune targets is a runtime input: the low byte of its last path-A RF 0x18 write.
    A band switch re-reads REG_CCK_CHECK to set its band bit; that read-modify-write is not a new tune."""
    channel = None
    for k in range(start + 1, min(len(ops), start + UNIT_SCAN_LIMIT)):
        op = ops[k]
        band_bit_write = k + 1 < len(ops) and ops[k + 1]["dir"] == "OUT" and ops[k + 1]["wval"] == REG_CCK_CHECK
        if _is_unit_opener(op) and not band_bit_write:
            break
        if op["dir"] == "OUT" and op["wval"] == REG_RF_A_LSSI and len(op["data"]) == 4:
            value = int.from_bytes(op["data"], "little")
            if (value >> 20) & 0xFF == RF_CHNLBW:
                channel = value & 0xFF
    return channel


async def drive(driver: Rtl8821auDkmsDriver, cursor: ReplayCursor, counts: Counter) -> None:
    """_bringup(), then each later unit at the cursor: a tune is set_channel(), a bulk-OUT URB is
    inject_frame(), the watchdog and LED are waived. Stops at the first unit it cannot place."""
    await driver._bringup()
    while True:
        j = cursor.next_unit_op()
        if j is None:
            return
        op = cursor.ops[j]
        if _is_read(op, REG_CCK_CHECK):
            channel = peek_hop_channel(cursor.ops, j)
            if channel is None:
                return
            await driver.set_channel(channel)
            counts["set_channel"] += 1
        elif op["dir"] == "BULK":
            await driver.inject_frame(op["data"][TXDESC_SIZE:])
            counts["inject_frame"] += 1
        elif _is_async_opener(op):
            cursor.waive_async_unit()
        else:
            return


def validate_rx(bufs: list[bytes]) -> str:
    frames = parsed = beacons = 0
    bssids = set()
    for buf in bufs:
        for frame, rssi in iter_frames(buf):
            frames += 1
            packet = WlanFrameParser.parse_80211_frame(frame, rssi)
            if packet is not None:
                parsed += 1
                if packet.type == "beacon":
                    beacons += 1
                    bssids.add(packet.bssid)
    return (f"RX decode: {len(bufs)} bulk-IN buffers -> {frames} frames, {parsed} parsed, "
            f"{beacons} beacons from {len(bssids)} BSSIDs")


def run(cap: Optional[str] = None, verbose: bool = False) -> int:
    logging.getLogger("wifit3").setLevel(logging.CRITICAL)
    if cap is not None and Path(cap).is_file():
        pcap = Path(cap)
    else:
        pcap = CAP_DIR / f"{Path(cap or DEFAULT_CAPTURE).stem}.pcap"
    if not pcap.exists():
        print(f"FAIL: no such capture {pcap}")
        return 1
    dev = rp.find_card_device(pcap)
    ops = rp.merge_ops_by_frame(rp.extract_ctrl_ops(pcap, dev), rp.extract_bulk_out_ops(pcap, dev))
    print(f"verify_pcap rtl8821au_dkms {pcap.name} (dev {dev}): {len(ops)} driver ops")

    cursor = ReplayCursor(ops)
    driver = Rtl8821auDkmsDriver.from_usb_device(cursor, SUPPORTED_IDS[0])
    driver.transport._in_ep = BULK_IN_EP      # skips the PyUSB descriptor walk; no wire bytes
    driver.enable_dig = False                 # its 2 s clock is not the capture's; the vendor's ticks are waived
    counts: Counter = Counter()
    diverged: Optional[rp.Divergence] = None

    async def drive_and_stop() -> None:
        try:
            await drive(driver, cursor, counts)
        finally:
            if driver._reader is not None:
                await driver._reader.stop()
    try:
        asyncio.run(drive_and_stop())
    except rp.Divergence as e:
        diverged = e

    waived = sum(len(w.frames) for w in cursor.waivers)
    pct = 100.0 * cursor.matched / len(ops)
    print(f"byte-matched: {cursor.matched}/{len(ops)} = {pct:.2f}%  "
          f"(set_channel x{counts['set_channel']}, inject_frame x{counts['inject_frame']})")
    for waiver in cursor.waivers:
        if waiver.frames:
            print(f"  waived {len(waiver.frames)} ops: {waiver.name} [f{waiver.frames[0]}-f{waiver.frames[-1]}]"
                  f" -- {waiver.why}")
    print(validate_rx(rp.extract_bulk_in_ops(pcap, dev)))

    if diverged is not None:
        print(f"FAIL: {diverged}")
        if verbose:
            print(cursor.stack_trace(cursor.i - 1))
        return 1
    if cursor.i < len(ops):
        print(f"INCOMPLETE: next unplaced op#{cursor.i} = {rp.ReplayDevice._fmt(ops[cursor.i])}")
        if verbose:
            print(cursor.stack_trace(cursor.i))
        return 1
    print(f"PASS: {pct:.2f}% byte-matched, {waived} ops waived (above)")
    return 0


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    return run(args[0] if args else None, verbose="--verbose" in sys.argv)


if __name__ == "__main__":
    raise SystemExit(main())
