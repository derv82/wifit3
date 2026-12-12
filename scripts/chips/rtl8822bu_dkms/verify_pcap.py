"""Verify the rtl8822bu_dkms port against its captures: drives connect(), set_channel(), inject_frame(), the
watchdog tick and close() over one cursor; the first op the port does not reproduce is the divergence.

    uv run python scripts/porting/verify_pcap.py rtl8822bu_dkms [path/to/capture-N.pcap]
    uv run python scripts/chips/rtl8822bu_dkms/verify_pcap.py [path/to/capture-N.pcap]
"""
from __future__ import annotations

import asyncio
import bisect
import logging
import re
import subprocess
import sys
import threading
from array import array
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Optional
from unittest import mock

import usb.core
import usb.util

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO / "scripts" / "porting"))

import rtw88_pcap_replay as rp
from pcap_slicer import parse_log

from wifit3.chips.rtl8822bu_dkms import rx
from wifit3.chips.rtl8822bu_dkms.chan import RF_0x18
from wifit3.chips.rtl8822bu_dkms.constants import (
    BIT_CTRLFLT13EN, BIT_DIS_TSF_UDT, PACKET_OFFSET_SZ, REG_BCN_CTRL, REG_LED_CFG, REG_MSR, REG_PAGE_SWITCH_CONFIRM,
    REG_RXFLTMAP1, REG_TXDMA_STATUS, TX_DESC_SIZE_88XX,
)
from wifit3.chips.rtl8822bu_dkms.driver import Rtl8822buDkmsDriver, rtw_dynamic_chk_wk_hdl
from wifit3.dot11.parser import WlanFrameParser

DEFAULT_CAP = REPO / "driver_captures" / "no-airmon" / "rtl8822bu_dkms-t4u-bt-off" / "capture-1.pcap"

# A tune's first op: switch_band / switch_channel read RF 0x18 path A (direct BB read, sipi.py:16, 38).
READ_RF_0x18_A = 0x2800 + (RF_0x18 << 2)
# The watchdog tick's first op: xmit_status_check reads REG_TXDMA_STATUS (rtl8822b_ops.c:852, rtw_cmd.c:3000).
TICK_FIRST_READ = REG_TXDMA_STATUS
RX_IDLE_S = 0.01

PLUGIN_STEP = "<hardware_plugin_and_initialization>"
MODPROBE_STEP = re.compile(r"\bmodprobe\b")
RMMOD_STEP = re.compile(r"\brmmod\b")
SET_CHANNEL_STEP = re.compile(r"\bset channel (\d+)\b")

_HW_STATE_STATION_ = 0x02                   # rtw_mlme_ext.h:46
LED_OFF_BIT = 1 << 3                        # pinmux_wl_led_sw_ctrl_88xx: off sets BIT(3) (halmac_gpio_88xx.c:80-81)


@dataclass(frozen=True)
class Waiver:
    name: str
    kind: str
    why: str
    frames: list[int] = field(default_factory=list, compare=False, hash=False)


STA_OPMODE = Waiver(
    "STA opmode at hal init", "skip",
    "rtw_hal_init_opmode (hal_intf.c:622, 493-517) -> setopmode_hdl -> hw_var_set_opmode(_HW_STATE_STATION_) "
    "(rtl8822b_ops.c:1268-1321) -> set_opmode_port0's rtw_iface_disable_tsf_update and Set_MSR(STATION) "
    "(rtl8822b_ops.c:1021-1023, hal_com.c:3383-3393 -> 3320-3347); the port runs the rest "
    "(mac.set_opmode_port0). wont-fix.md: \"No station mode\"; the BCN_CTRL write and the monitor entry's "
    "Set_MSR(NOLINK) overwrite both.")
ACK_FILTER = Waiver(
    "ACK filter at monitor entry", "substitute",
    "set_opmode_monitor writes RXFLTMAP1=0xFFFF (rtl8822b_ops.c:1000); wont-fix.md: \"ACK frames stay out of RX "
    "until _enable_rx_acks\" (mac.enable_monitor). Accepted only when the capture's RXFLTMAP1 write is the port's "
    "with BIT_CTRLFLT13EN set")
LED_NO_LINK_BLINK = Waiver(
    "SW LED no-link blink", "skip",
    "_netdev_open's rtw_led_control(LED_CTL_NO_LINK) (os_intfs.c:4063) arms SwLed0's BlinkTimer for "
    "LED_BLINK_NO_LINK_INTERVAL_ALPHA (hal_usb_led.c:3208); with rtw_led_ctrl=0 BlinkHandler forces RTW_LED_OFF and "
    "LED_UNKNOWN (hal_usb_led.c:1750-1760), so SwLedBlink9's SwLedOff (hal_usb_led.c:917-921) runs once and the "
    "timer is not re-armed. wont-fix.md: \"No timer-driven blink\". Signature: R 0x4E, mirror, W 0x4E read|BIT3, mirror")
TX_LED = Waiver(
    "TX LED", "pass",
    "wont-fix.md: \"LED lights on TX only\": the port's swledon/swledoff after inject_frame (driver._blink_tx_led); "
    "rtw_monitor_xmit_entry lights no LED (rtw_xmit.c:4871-4952). A port 0x4E op that is not the cursor op passes "
    "with its mirror, without consuming one; a read returns the capture's last 0x4E value, a write may change only BIT3")


def _fmt(op: dict) -> str:
    if op.get("dir") == "BULK":
        return f"BULK[{len(op['data'])}B]"
    d = op.get("data", b"")
    val = f"=0x{int.from_bytes(d, 'little'):0{max(len(d) * 2, 2)}x}" if d else ""
    return f"{op['dir']} 0x{op['wval']:04x}/{op['width']}{val}"


def _is_read(op: dict, addr: int) -> bool:
    return op["dir"] == "IN" and op["wval"] == addr


def _sta_opmode_length(ops: list[dict], i: int) -> int:
    """Span of STA_OPMODE's ops at ops[i], their values recomputed from the C; 0 if ops[i] doesn't start it."""
    if i >= len(ops) or not _is_read(ops[i], REG_BCN_CTRL):
        return 0
    bcn_ctrl = ops[i]["data"][0]
    expected = [("IN", REG_BCN_CTRL, None)]
    if not bcn_ctrl & BIT_DIS_TSF_UDT:
        expected.append(("OUT", REG_BCN_CTRL, lambda r: r | BIT_DIS_TSF_UDT))
    expected += [
        ("IN", REG_MSR, None),
        ("OUT", REG_MSR, lambda r: (r & 0xFC) | _HW_STATE_STATION_),
    ]
    if i + len(expected) > len(ops):
        return 0
    read = 0
    for op, (direction, addr, write_value) in zip(ops[i:], expected):
        if op["dir"] != direction or op["wval"] != addr or op["width"] != 1:
            return 0
        if direction == "IN":
            read = op["data"][0]
        elif op["data"][0] != write_value(read):
            return 0
    return len(expected)


def _led_no_link_blink_length(ops: list[dict], i: int) -> int:
    """Span of LED_NO_LINK_BLINK's ops at ops[i], the write recomputed from the C; 0 if ops[i] doesn't start it."""
    if i + 4 > len(ops) or not _is_read(ops[i], REG_LED_CFG + 2) or ops[i]["width"] != 1:
        return 0
    read = ops[i]["data"]
    off = bytes([read[0] | LED_OFF_BIT])
    expected = (("OUT", REG_PAGE_SWITCH_CONFIRM, read), ("OUT", REG_LED_CFG + 2, off),
                ("OUT", REG_PAGE_SWITCH_CONFIRM, off))
    for op, (direction, addr, data) in zip(ops[i + 1:], expected):
        if op["dir"] != direction or op["wval"] != addr or op["data"] != data:
            return 0
    return 4


def captured_configuration(pcap: Path, dev: int) -> tuple[list[SimpleNamespace], int]:
    """The card's GET_DESCRIPTOR(CONFIGURATION) response as PyUSB-shaped interfaces, and the link speed its bulk
    wMaxPacketSize implies (64 full, 512 high, 1024 super: USB 2.0 5.8.3, USB 3.2 9.6.6)."""
    fields = ("usb.bInterfaceClass", "usb.bNumEndpoints", "usb.bEndpointAddress", "usb.bmAttributes",
              "usb.wMaxPacketSize")
    out = subprocess.run(["tshark", "-r", str(pcap), "-Y", f"usb.device_address=={dev} && usb.bNumEndpoints",
                          "-T", "fields", *(arg for field in fields for arg in ("-e", field))],
                         capture_output=True, text=True, check=True).stdout.splitlines()[0]
    classes, counts, addresses, attributes, sizes = ([int(v, 0) for v in column.split(",")]
                                                     for column in out.split("\t"))
    endpoints = [SimpleNamespace(bEndpointAddress=a, bmAttributes=m) for a, m in zip(addresses, attributes)]
    starts = [sum(counts[:i]) for i in range(len(counts))]
    interfaces = [SimpleNamespace(bInterfaceClass=c, endpoints=lambda e=tuple(endpoints[k:k + n]): e)
                  for c, k, n in zip(classes, starts, counts)]
    bulk_size = next(size for size, m in zip(sizes, attributes) if m & 0x03 == usb.util.ENDPOINT_TYPE_BULK)
    return interfaces, {64: usb.util.SPEED_FULL, 512: usb.util.SPEED_HIGH, 1024: usb.util.SPEED_SUPER}[bulk_size]


class ReplayCursor(rp.ReplayDevice):
    """ReplayDevice plus the captured descriptors and a bulk-OUT endpoint check; bulk-IN idles (the RX reader is
    stubbed out)."""

    def __init__(self, ops: list[dict], configuration: list[SimpleNamespace], speed: int):
        super().__init__(ops)
        self.configuration = configuration
        self.speed = speed
        self.rx_idle = threading.Event()
        self.tx_led_mirror_pending = False

    def get_active_configuration(self) -> list[SimpleNamespace]:
        return self.configuration

    def ctrl_transfer(self, bmRequestType, bRequest, wValue, wIndex, data_or_wLength, timeout=None):
        """Skips STA_OPMODE or LED_NO_LINK_BLINK at the cursor when it is not the port's next op; accepts
        ACK_FILTER's write; passes TX_LED's ops."""
        is_in = bool(bmRequestType & 0x80)
        if self._diverged is None and self.i < len(self.ops):
            op = self.ops[self.i]
            is_port_op = op["dir"] == ("IN" if is_in else "OUT") and op["wval"] == wValue
            for waiver, length in ((STA_OPMODE, _sta_opmode_length), (LED_NO_LINK_BLINK, _led_no_link_blink_length)):
                span = 0 if is_port_op else length(self.ops, self.i)
                waiver.frames.extend(o["frame"] for o in self.ops[self.i:self.i + span])
                self.i += span
        if self._diverged is None and (self.tx_led_mirror_pending or wValue == REG_LED_CFG + 2):
            passed = self.tx_led_op(is_in, wValue, data_or_wLength)
            if passed is not None:
                return passed
        if self._diverged is None and self.i < len(self.ops) and not is_in and wValue == REG_RXFLTMAP1:
            op = self.ops[self.i]
            port = bytes(data_or_wLength)
            if (op["dir"] == "OUT" and op["wval"] == wValue and op["data"] != port and len(op["data"]) == len(port)
                    and int.from_bytes(op["data"], "little") == int.from_bytes(port, "little") | BIT_CTRLFLT13EN):
                ACK_FILTER.frames.append(op["frame"])
                self.i += 1
                return len(port)
        return super().ctrl_transfer(bmRequestType, bRequest, wValue, wIndex, data_or_wLength, timeout)

    def tx_led_op(self, is_in: bool, wValue: int, data_or_wLength) -> Optional[bytes | int]:
        """TX_LED: the port's 0x4E op and its mirror when the cursor op is not it; None to replay it."""
        op = self.ops[self.i] if self.i < len(self.ops) else None
        frame = op["frame"] if op is not None else self.ops[-1]["frame"]
        if self.tx_led_mirror_pending:
            if is_in or wValue != REG_PAGE_SWITCH_CONFIRM:
                self._diverge(f"op#{self.i}: port's TX LED op not followed by its 0x{REG_PAGE_SWITCH_CONFIRM:04x} "
                              f"mirror @f{frame}")
            self.tx_led_mirror_pending = False
            TX_LED.frames.append(frame)
            return len(bytes(data_or_wLength))
        if op is not None and op["dir"] == ("IN" if is_in else "OUT") and op["wval"] == wValue:
            return None
        last = next((o["data"] for o in reversed(self.ops[:self.i])
                     if o["dir"] != "BULK" and o["wval"] == wValue and o["width"] == 1), bytes(1))
        if not is_in and bytes(data_or_wLength)[0] & ~LED_OFF_BIT != last[0] & ~LED_OFF_BIT:
            self._diverge(f"op#{self.i}: port's TX LED write 0x{bytes(data_or_wLength)[0]:02x} changes more than "
                          f"BIT3 of 0x{last[0]:02x} @f{frame}")
        self.tx_led_mirror_pending = True
        TX_LED.frames.append(frame)
        return last if is_in else len(bytes(data_or_wLength))

    def write(self, endpoint, data, timeout=None):
        if self._diverged is None and self.i < len(self.ops):
            op = self.ops[self.i]
            if op.get("dir") == "BULK" and op["endpoint"] != endpoint:
                self._diverge(f"op#{self.i}: port sent bulk-OUT on ep 0x{endpoint:02x}, capture has ep "
                              f"0x{op['endpoint']:02x} @f{op['frame']}")
        return super().write(endpoint, data, timeout)

    def read(self, endpoint, size_or_buffer, timeout=None) -> array:
        self.rx_idle.wait(RX_IDLE_S)
        raise usb.core.USBError("replay bulk-IN idle (timeout)", errno=110)


class ReplayDriver(Rtl8822buDkmsDriver):
    """The driver over the replay cursor, minus host-side USB setup and the watchdog timer."""

    def _claim(self) -> None:
        """set_configuration / claim_interface are host-side; no vendor op."""

    async def _watchdog_loop(self) -> None:
        """Off its timer: drive() runs rtw_dynamic_chk_wk_hdl where the capture shows the tick's first read."""


def step_op_indices(pcap: Path, ops: list[dict]) -> list[tuple[int, str]]:
    """(first op index, command) of each main.log step, in log order."""
    frame_numbers, epochs = rp.frame_epochs(pcap)
    op_frames = [op["frame"] for op in ops]
    steps = []
    for phase in parse_log(str(pcap.parent / f"{pcap.stem}_logs" / "main.log")):
        k = bisect.bisect_left(epochs, phase["epoch"])
        if k < len(frame_numbers):
            steps.append((bisect.bisect_left(op_frames, frame_numbers[k]), phase["cmd"]))
    return steps


async def drive(cursor: ReplayCursor, steps: list[tuple[int, str]], counts: Counter,
                drivers: list[ReplayDriver]) -> None:
    """A plug-in or modprobe step is a new driver + connect(), rmmod is close(), `set channel N` sets the
    channel input. Between steps a tune's first read is set_channel(), the tick's first read is the watchdog
    tick, a bulk-OUT is inject_frame(). Stops at the first op nothing claims."""
    ops = cursor.ops
    driver: Optional[ReplayDriver] = None
    channel: Optional[int] = None
    s = 0
    try:
        while True:
            if s < len(steps) and steps[s][0] <= cursor.i:
                cmd = steps[s][1]
                s += 1
                set_channel = SET_CHANNEL_STEP.search(cmd)
                if set_channel:
                    channel = int(set_channel.group(1))
                elif cmd == PLUGIN_STEP or MODPROBE_STEP.search(cmd):
                    driver = ReplayDriver.from_usb_device(cursor, None)
                    drivers.append(driver)
                    await driver.connect()
                    counts["connect"] += 1
                elif RMMOD_STEP.search(cmd) and driver is not None:
                    await driver.close()
                    driver = None
                    counts["close"] += 1
                continue
            if cursor.i >= len(ops) or driver is None:
                return
            op = ops[cursor.i]
            span = _led_no_link_blink_length(ops, cursor.i)
            if span:
                LED_NO_LINK_BLINK.frames.extend(o["frame"] for o in ops[cursor.i:cursor.i + span])
                cursor.i += span
            elif _is_read(op, TICK_FIRST_READ):
                rtw_dynamic_chk_wk_hdl(driver.transport)
                counts["tick"] += 1
            elif _is_read(op, READ_RF_0x18_A) and channel is not None:
                await driver.set_channel(channel)
                counts["set_channel"] += 1
            elif op["dir"] == "BULK":
                pkt_offset = (int.from_bytes(op["data"][4:8], "little") >> 24) & 0x1F    # PKT_OFFSET word1[24:29]
                await driver.inject_frame(op["data"][TX_DESC_SIZE_88XX + pkt_offset * PACKET_OFFSET_SZ:])
                counts["inject_frame"] += 1
            else:
                return
    finally:
        if driver is not None and driver._reader is not None:
            await driver._reader.stop()


def _decode_rx(t, bufs: list[bytes]) -> tuple[int, int]:
    """The captured bulk-IN through the driver's RX decode with the replayed driver's state: (frames, beacons)."""
    frames_count = 0
    beacons = 0
    for buf in bufs:
        for frame, rssi in rx.iter_frames(t, buf):
            frames_count += 1
            parsed = WlanFrameParser.parse_80211_frame(frame, rssi)
            if parsed is not None and parsed.type == "beacon":
                beacons += 1
    return frames_count, beacons


def run(cap: str | None = None) -> int:
    logging.getLogger("wifit3").setLevel(logging.CRITICAL)
    pcap = Path(cap) if cap else DEFAULT_CAP
    main_log = pcap.parent / f"{pcap.stem}_logs" / "main.log"
    if not pcap.exists() or not main_log.exists():
        print(f"FAIL: missing {pcap} or {main_log}")
        return 1

    dev_addr = rp.find_card_device(pcap)
    rp.audit_coverage(pcap, dev_addr)
    # Merge control + bulk-OUT into one frame-ordered stream so the FW download (vendor
    # register writes interleaved with bulk FW packets) replays against one cursor.
    ctrl = rp.extract_ctrl_ops(pcap, dev_addr)
    bulk_out = rp.extract_bulk_out_ops(pcap, dev_addr)
    bulk_in = rp.extract_bulk_in_ops(pcap, dev_addr)
    ops = rp.merge_ops_by_frame(ctrl, bulk_out)
    steps = step_op_indices(pcap, ops)
    print(f"{pcap.name}: card=dev{dev_addr}, {len(ctrl)} control + {len(bulk_out)} bulk-OUT + {len(bulk_in)} bulk-IN ops")
    print("  first 40 control ops (* = 0x4E0 page-switch mirror):")
    for k, o in enumerate(ops[:40]):
        tag = " *" if o["wval"] == 0x04E0 else ""
        print(f"    [{k:3}] f{o['frame']:<7} {_fmt(o)}{tag}")

    configuration, speed = captured_configuration(pcap, dev_addr)
    cursor = ReplayCursor(ops, configuration, speed)
    counts: Counter = Counter()
    drivers: list[ReplayDriver] = []
    with mock.patch("time.sleep", return_value=None), \
            mock.patch("usb.util.release_interface"), mock.patch("usb.util.dispose_resources"):
        try:
            asyncio.run(drive(cursor, steps, counts, drivers))
        except rp.Divergence:
            pass                            # latched in cursor._diverged

    print(f"\nreproduced {cursor.i}/{len(ops)} ops (connect x{counts['connect']}, set_channel "
          f"x{counts['set_channel']}, inject_frame x{counts['inject_frame']}, tick x{counts['tick']}, "
          f"close x{counts['close']})")
    for waiver in (STA_OPMODE, ACK_FILTER, LED_NO_LINK_BLINK, TX_LED):
        if waiver.frames:
            print(f"  waived {len(waiver.frames)} ops: {waiver.name} ({waiver.kind}) "
                  f"[f{waiver.frames[0]}-f{waiver.frames[-1]}] -- {waiver.why}")
    frames_count, beacons = _decode_rx(drivers[-1].transport, bulk_in)
    print(f"RX decode: {len(bulk_in)} bulk-IN buffers -> {frames_count} frames, {beacons} beacons")
    if cursor._diverged is not None:
        print(f"DIVERGENCE: {cursor._diverged}")
        return 1
    if cursor.i < len(ops):
        print(f"INCOMPLETE: next unclaimed op#{cursor.i} = {rp.ReplayDevice._fmt(ops[cursor.i])}")
        return 1
    print("PASS: full single-cursor reproduction.")
    return 0


def main() -> int:
    return run(sys.argv[1] if len(sys.argv) > 1 else None)


if __name__ == "__main__":
    raise SystemExit(main())
