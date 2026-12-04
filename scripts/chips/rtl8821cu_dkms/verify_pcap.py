"""Verify the RTL8821CU port against its captures: drives connect(), set_channel(), inject_frame() and the
watchdog tick over one cursor; the first op the port does not reproduce is the divergence.

    uv run python scripts/porting/verify_pcap.py rtl8821cu_dkms [capture-N | path/to/capture-N.pcap] [--verbose]
"""
from __future__ import annotations

import asyncio
import bisect
import enum
import logging
import re
import subprocess
import sys
import threading
from array import array
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Optional
from unittest import mock

import usb.core
import usb.util

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "scripts" / "porting"))

import rtw88_pcap_replay as rp
from pcap_slicer import parse_log

from wifit3.chips.rtl8821cu_dkms import led, mac, rf, tx, watchdog
from wifit3.chips.rtl8821cu_dkms.constants import REG_PAGE_SWITCH_CONFIRM
from wifit3.chips.rtl8821cu_dkms.driver import Rtl8821cuDkmsDriver
from wifit3.chips.rtl8821cu_dkms.firmware import REG_TXDMA_STATUS
from wifit3.chips.rtl8821cu_dkms.rx import iter_frames
from wifit3.chips.rtl8821cu_dkms.transport import Rtl8821cuTransport
from wifit3.dot11.parser import WlanFrameParser

CAP_DIR = REPO / "driver_captures" / "captures_rtl8821cu_bt_off"
DEFAULT_CAPTURE = "capture-1"

REG_LEDCFG2 = 0x004E            # hal_com_reg.h:75
LED_OFF_BIT = 1 << 3            # pinmux_wl_led_sw_ctrl_88xx, halmac_gpio_88xx.c:74 (active low)
RF_CHNLBW = 0x18
READ_RF_CHNLBW = 0x2800 + (RF_CHNLBW << 2)   # phydm_hal_api8821c.c:546; a same-band tune's first read
RTS_DATA_RTY_LMT_MASK = 0x3F << 18           # TX desc dword 0x10, halmac_tx_desc_nic.h:578-579
BULK_IN_EP = 0x84               # every capture: the bulk-IN of the WiFi (class 0xFF) interface
RX_IDLE_S = 0.01

class WaiverKind(enum.Enum):
    SKIP = "skip"                   # wire op the port never emits
    SUBSTITUTE = "substitute"       # the port's deliberate value


@dataclass(frozen=True)
class Waiver:
    name: str
    kind: WaiverKind
    why: str


LED_BLINK = Waiver(
    "SW LED blink", WaiverKind.SKIP,
    "BlinkTimerCallback -> SwLedBlink1 toggles REG_LEDCFG2 bit 3 (hal_usb_led.c:1846, 112-135); wifit3 runs "
    "no LED timer. Signature: read 0x4E, mirror, write read^BIT3, mirror")
INJECT_RETRY_LIMIT = Waiver(
    "inject retry limit", WaiverKind.SUBSTITUTE,
    "rtw_monitor_xmit_entry sets retry_ctrl=_FALSE (rtw_xmit.c:4989) -> RTS_DATA_RTY_LMT 0 "
    "(rtl8821c_ops.c:3216-3220); wifit3 injects with RETRY_COUNT 6 (driver.py:282, tx.py:94). Accepted only "
    "when the capture's URB is the port's with RTS_DATA_RTY_LMT 0 and the checksum refilled")
ACK_FILTER = Waiver(
    "ACK filter at monitor entry", WaiverKind.SUBSTITUTE,
    "hw_var_set_opmode writes RXFLTMAP1=0xFFFF (rtl8821c_ops.c:917-919); wifit3 keeps ACKs out of RX until "
    "_enable_rx_acks (mac.py set_opmode_monitor). Accepted only when the capture's RXFLTMAP1 write is the "
    "port's with BIT_CTRLFLT13EN set")
WAIVERS = (LED_BLINK, INJECT_RETRY_LIMIT, ACK_FILTER)


def _is_read(op: dict, addr: int) -> bool:
    return op["dir"] == "IN" and op["wval"] == addr


def _led_blink_length(ops: list[dict], i: int) -> int:
    if i + 4 > len(ops):
        return 0
    read, read_mirror, write, write_mirror = ops[i:i + 4]
    if not _is_read(read, REG_LEDCFG2):
        return 0
    toggled = bytes([read["data"][0] ^ LED_OFF_BIT])
    expected = (("OUT", REG_PAGE_SWITCH_CONFIRM, read["data"]), ("OUT", REG_LEDCFG2, toggled),
                ("OUT", REG_PAGE_SWITCH_CONFIRM, toggled))
    for op, (direction, addr, data) in zip((read_mirror, write, write_mirror), expected):
        if op["dir"] != direction or op["wval"] != addr or op["data"] != data:
            return 0
    return 4


def _with_retry_limit_zero(urb: bytes) -> bytes:
    desc = bytearray(urb)
    dword = int.from_bytes(desc[0x10:0x14], "little") & ~RTS_DATA_RTY_LMT_MASK
    desc[0x10:0x14] = dword.to_bytes(4, "little")
    tx.fill_checksum(desc)
    return bytes(desc)


def bringup_op_indices(pcap: Path, ops: list[dict]) -> list[int]:
    """First op index of each main.log step that loads the driver: the plug-in marker or a modprobe."""
    frame_numbers, epochs = rp.frame_epochs(pcap)
    op_frames = [op["frame"] for op in ops]
    indices = []
    for phase in parse_log(str(pcap.parent / f"{pcap.stem}_logs" / "main.log")):
        cmd = phase["cmd"]
        if cmd == "<hardware_plugin_and_initialization>" or re.search(r"\bmodprobe\b", cmd):
            k = bisect.bisect_left(epochs, phase["epoch"])
            if k < len(frame_numbers):
                indices.append(bisect.bisect_left(op_frames, frame_numbers[k]))
    return indices


def captured_configuration(pcap: Path, dev: int) -> tuple[list[SimpleNamespace], int]:
    """The card's GET_DESCRIPTOR(CONFIGURATION) response as PyUSB-shaped interfaces, and the link speed its bulk
    wMaxPacketSize implies (64 full, 512 high, 1024 super: USB 2.0 5.8.3, USB 3.2 9.6.6)."""
    fields = ("usb.bInterfaceClass", "usb.bNumEndpoints", "usb.bEndpointAddress", "usb.bmAttributes",
              "usb.wMaxPacketSize")
    out = subprocess.run(["tshark", "-r", str(pcap), "-Y", f"usb.device_address=={dev} && usb.bNumEndpoints",
                          "-T", "fields", *(arg for field in fields for arg in ("-e", field))],
                         capture_output=True, text=True, check=True).stdout.splitlines()[0]
    classes, counts, addresses, attributes, sizes = ([int(v, 0) for v in column.split(",")]
                                                     for column in out.split("	"))
    endpoints = [SimpleNamespace(bEndpointAddress=a, bmAttributes=m) for a, m in zip(addresses, attributes)]
    starts = [sum(counts[:i]) for i in range(len(counts))]
    interfaces = [SimpleNamespace(bInterfaceClass=c, endpoints=lambda e=tuple(endpoints[k:k + n]): e)
                  for c, k, n in zip(classes, starts, counts)]
    bulk_size = next(size for size, m in zip(sizes, attributes) if m & 0x03 == usb.util.ENDPOINT_TYPE_BULK)
    return interfaces, {64: usb.util.SPEED_FULL, 512: usb.util.SPEED_HIGH, 1024: usb.util.SPEED_SUPER}[bulk_size]


class ReplayCursor:
    """A usb.core.Device stand-in over the capture's op stream. Reads return the card's recorded values,
    writes and bulk-OUTs must match byte-for-byte; the first divergence is latched and re-raised."""

    def __init__(self, ops: list[dict], configuration: list[SimpleNamespace], speed: int):
        self.ops = ops
        self.configuration = configuration
        self.speed = speed
        self.i = 0
        self.matched = 0
        self.waived: dict[Waiver, list[int]] = {waiver: [] for waiver in WAIVERS}
        self.divergence: Optional[rp.Divergence] = None
        self.in_inject = False
        self.driver_transport: Optional[Rtl8821cuTransport] = None
        self.rx_idle = threading.Event()

    def diverge(self, message: str) -> rp.Divergence:
        self.divergence = rp.Divergence(message)
        return self.divergence

    def waive(self, waiver: Waiver, span: int) -> None:
        self.waived[waiver].extend(op["frame"] for op in self.ops[self.i:self.i + span])
        self.i += span

    def absorb(self, direction: Optional[str], addr: Optional[int]) -> None:
        """Waives async kernel ops at the cursor while they are not the port's next op (direction, addr)."""
        while self.i < len(self.ops):
            op = self.ops[self.i]
            if op["dir"] == direction and (direction == "BULK" or op["wval"] == addr):
                return
            span = _led_blink_length(self.ops, self.i)
            if not span:
                return
            self.waive(LED_BLINK, span)

    def op_matches(self, is_in: bool, bRequest: int, wValue: int, wIndex: int, data_or_wLength) -> bool:
        if self.i >= len(self.ops):
            return False
        op = self.ops[self.i]
        if op["dir"] != ("IN" if is_in else "OUT") or op["breq"] != bRequest or op["wval"] != wValue \
                or op["widx"] != wIndex:
            return False
        if is_in:
            return op["width"] == data_or_wLength
        return op["data"] == bytes(data_or_wLength)

    def ctrl_transfer(self, bmRequestType: int, bRequest: int, wValue: int, wIndex: int,
                      data_or_wLength, timeout: Optional[int] = None):
        if self.divergence is not None:
            raise self.divergence
        is_in = bool(bmRequestType & 0x80)
        self.absorb("IN" if is_in else "OUT", wValue)
        matched = self.op_matches(is_in, bRequest, wValue, wIndex, data_or_wLength)
        if not matched and not is_in and wValue == mac.REG_RXFLTMAP1 and self.i < len(self.ops):
            port = int.from_bytes(bytes(data_or_wLength), "little")
            op = self.ops[self.i]
            if op["dir"] == "OUT" and op["wval"] == wValue and len(op["data"]) == len(bytes(data_or_wLength))                     and int.from_bytes(op["data"], "little") == port | mac.BIT_CTRLFLT13EN:
                self.waived[ACK_FILTER].append(op["frame"])
                self.i += 1
                return len(op["data"])
        if not matched:
            if is_in:
                want = f"IN 0x{wValue:04x}/{data_or_wLength}"
            else:
                payload = bytes(data_or_wLength)
                want = f"OUT 0x{wValue:04x}/{len(payload)}=0x{int.from_bytes(payload, 'little'):0{len(payload) * 2}x}"
            capture_op = rp.ReplayDevice._fmt(self.ops[self.i]) if self.i < len(self.ops) else "<end>"
            raise self.diverge(f"op#{self.i}: port issued {want}, capture has {capture_op}")
        op = self.ops[self.i]
        self.i += 1
        self.matched += 1
        return op["data"] if is_in else len(op["data"])

    def write(self, endpoint: int, data, timeout: Optional[int] = None) -> int:
        if self.divergence is not None:
            raise self.divergence
        payload = bytes(data)
        self.absorb("BULK", None)
        if self.i >= len(self.ops) or self.ops[self.i]["dir"] != "BULK":
            capture_op = rp.ReplayDevice._fmt(self.ops[self.i]) if self.i < len(self.ops) else "<end>"
            raise self.diverge(f"op#{self.i}: port sent bulk-OUT {len(payload)}B, capture has {capture_op}")
        op = self.ops[self.i]
        if op["endpoint"] != endpoint:
            raise self.diverge(f"op#{self.i}: port sent bulk-OUT on ep 0x{endpoint:02x}, capture has ep "
                               f"0x{op['endpoint']:02x} @f{op['frame']}")
        if payload == op["data"]:
            self.matched += 1
        elif self.in_inject and op["data"] == _with_retry_limit_zero(payload):
            self.waived[INJECT_RETRY_LIMIT].append(op["frame"])
        else:
            n = min(len(payload), len(op["data"]))
            diff = next((j for j in range(n) if payload[j] != op["data"][j]), n)
            raise self.diverge(f"op#{self.i}: bulk-OUT differs at byte {diff} (len port={len(payload)} "
                               f"cap={len(op['data'])}) @f{op['frame']}")
        self.i += 1
        return len(payload)

    def get_active_configuration(self) -> list[SimpleNamespace]:
        return self.configuration

    def read(self, endpoint: int, size: int, timeout: Optional[int] = None) -> array:
        """Bulk-IN is not replayed through the reader (validate_rx decodes it); idle like a quiet channel."""
        self.rx_idle.wait(RX_IDLE_S)
        raise usb.core.USBError("replay bulk-IN idle (timeout)", errno=110)

    def stack_trace(self, center: int, span: int = 8) -> str:
        lines = []
        for j in range(max(0, center - span), min(len(self.ops), center + span + 1)):
            mark = ">>>" if j == center else "   "
            lines.append(f"  {mark} op#{j:<6} {rp.ReplayDevice._fmt(self.ops[j])}")
        return "\n".join(lines)


class ReplayDriver(Rtl8821cuDkmsDriver):
    """The driver over the replay cursor, minus host-side USB setup and the watchdog timer."""

    def __init__(self, cursor: ReplayCursor):
        super().__init__(cursor)
        self.transport._in_ep = BULK_IN_EP      # skips the PyUSB descriptor walk; no wire bytes
        cursor.driver_transport = self.transport

    def _claim(self) -> None:
        """set_configuration / claim_interface are host-side; no vendor op."""

    async def _watchdog_loop(self) -> None:
        """Off its timer: drive() runs watchdog.tick where the capture shows the tick's R 0x210."""


def peek_channel(ops: list[dict], start: int) -> Optional[int]:
    """The channel a tune targets: the low byte of its first path-A RF 0x18 write, before the next tick or
    bulk-OUT."""
    for k in range(start, len(ops)):
        op = ops[k]
        if op["dir"] == "BULK" or _is_read(op, REG_TXDMA_STATUS):
            return None
        if op["dir"] == "OUT" and op["wval"] == rf.REG_LSSI_WRITE_A and len(op["data"]) == 4:
            value = int.from_bytes(op["data"], "little")
            if (value >> 20) & 0xFF == RF_CHNLBW:
                return value & 0xFF
    return None


async def drive(cursor: ReplayCursor, bringup_indices: list[int], counts: Counter) -> None:
    """connect() on a new driver at the driver-load step; then a tune at the cursor is set_channel(), an
    R 0x210 the watchdog tick, a bulk-OUT URB inject_frame(). Stops at the first op it cannot place."""
    ops = cursor.ops
    driver: Optional[ReplayDriver] = None
    k = 0
    try:
        while True:
            if k < len(bringup_indices) and bringup_indices[k] <= cursor.i:
                k += 1
                driver = ReplayDriver(cursor)
                await driver.connect()
                counts["connect"] += 1
                continue
            j = cursor.i
            cursor.absorb(None, None)
            if cursor.i != j:
                continue
            if j >= len(ops) or driver is None:
                return
            op = ops[j]
            if _is_read(op, REG_TXDMA_STATUS):
                watchdog.tick(driver.transport, driver._wd_state)
                counts["tick"] += 1
            elif _is_read(op, READ_RF_CHNLBW) or _is_read(op, led.REG_LED_CFG):
                channel = peek_channel(ops, j)
                if channel is None:
                    return
                await driver.set_channel(channel)
                counts["set_channel"] += 1
            elif op["dir"] == "BULK":
                cursor.in_inject = True
                await driver.inject_frame(op["data"][tx.TXDESC_SIZE:])
                cursor.in_inject = False
                counts["inject_frame"] += 1
            else:
                return
    finally:
        if driver is not None and driver._reader is not None:
            await driver._reader.stop()


def validate_rx(bufs: list[bytes], transport: Rtl8821cuTransport) -> str:
    frames = parsed = beacons = 0
    bssids = set()
    for buf in bufs:
        for frame, rssi in iter_frames(buf, transport.cck_new_agc, transport.cck_agc_report_type):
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
    main_log = pcap.parent / f"{pcap.stem}_logs" / "main.log"
    if not pcap.exists() or not main_log.exists():
        print(f"FAIL: missing {pcap} or {main_log}")
        return 1
    dev = rp.find_card_device(pcap)
    rp.audit_coverage(pcap, dev)
    ops = rp.merge_ops_by_frame(rp.extract_ctrl_ops(pcap, dev), rp.extract_bulk_out_ops(pcap, dev))
    bringup_indices = bringup_op_indices(pcap, ops)
    print(f"verify_pcap rtl8821cu_dkms {pcap.name} (dev {dev}): {len(ops)} driver ops, connect at "
          + ", ".join(f"op#{j}" for j in bringup_indices))

    cursor = ReplayCursor(ops, *captured_configuration(pcap, dev))
    counts: Counter = Counter()
    with mock.patch("time.sleep", return_value=None):
        try:
            asyncio.run(drive(cursor, bringup_indices, counts))
        except rp.Divergence:
            pass                            # latched in cursor.divergence

    pct = 100.0 * cursor.matched / len(ops)
    print(f"byte-matched: {cursor.matched}/{len(ops)} = {pct:.2f}%  (connect x{counts['connect']}, set_channel "
          f"x{counts['set_channel']}, inject_frame x{counts['inject_frame']}, tick x{counts['tick']})")
    for waiver, frames in cursor.waived.items():
        if frames:
            print(f"  waived {len(frames)} ops: {waiver.name} ({waiver.kind.value}) [f{frames[0]}-f{frames[-1]}] "
                  f"-- {waiver.why}")
    if cursor.driver_transport is not None:
        print(validate_rx(rp.extract_bulk_in_ops(pcap, dev), cursor.driver_transport))

    if cursor.divergence is not None:
        print(f"FAIL: {cursor.divergence}")
        if verbose:
            print(cursor.stack_trace(cursor.i))
        return 1
    if cursor.i < len(ops):
        print(f"INCOMPLETE: next unplaced op#{cursor.i} = {rp.ReplayDevice._fmt(ops[cursor.i])}")
        if verbose:
            print(cursor.stack_trace(cursor.i))
        return 1
    print(f"PASS: {pct:.2f}% byte-matched")
    return 0


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    return run(args[0] if args else None, verbose="--verbose" in sys.argv)


if __name__ == "__main__":
    raise SystemExit(main())
