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

from wifit3.chips.rtl8822bu_dkms import dm_watchdog, rx
from wifit3.chips.rtl8822bu_dkms.chan import RF_0x18
from wifit3.chips.rtl8822bu_dkms.constants import REG_TXDMA_STATUS, TX_DESC_SIZE_88XX
from wifit3.chips.rtl8822bu_dkms.driver import Rtl8822buDkmsDriver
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


def _fmt(op: dict) -> str:
    if op.get("dir") == "BULK":
        return f"BULK[{len(op['data'])}B]"
    d = op.get("data", b"")
    val = f"=0x{int.from_bytes(d, 'little'):0{max(len(d) * 2, 2)}x}" if d else ""
    return f"{op['dir']} 0x{op['wval']:04x}/{op['width']}{val}"


def _is_read(op: dict, addr: int) -> bool:
    return op["dir"] == "IN" and op["wval"] == addr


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

    def get_active_configuration(self) -> list[SimpleNamespace]:
        return self.configuration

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
        """Off its timer: drive() runs phydm_watchdog where the capture shows the tick's first read."""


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


async def drive(cursor: ReplayCursor, steps: list[tuple[int, str]], counts: Counter) -> None:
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
            if _is_read(op, TICK_FIRST_READ):
                dm_watchdog.phydm_watchdog(driver.transport, driver._dig_st)
                counts["tick"] += 1
            elif _is_read(op, READ_RF_0x18_A) and channel is not None:
                await driver.set_channel(channel)
                counts["set_channel"] += 1
            elif op["dir"] == "BULK":
                await driver.inject_frame(op["data"][TX_DESC_SIZE_88XX:])
                counts["inject_frame"] += 1
            else:
                return
    finally:
        if driver is not None and driver._reader is not None:
            await driver._reader.stop()


def _decode_rx(bufs: list[bytes]) -> tuple[int, int]:
    """The captured bulk-IN through the driver's RX decode: (frames, beacons)."""
    frames_count = 0
    beacons = 0
    for buf in bufs:
        for frame, rssi in rx.iter_frames(buf):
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
    with mock.patch("time.sleep", return_value=None), \
            mock.patch("usb.util.release_interface"), mock.patch("usb.util.dispose_resources"):
        try:
            asyncio.run(drive(cursor, steps, counts))
        except rp.Divergence:
            pass                            # latched in cursor._diverged

    print(f"\nreproduced {cursor.i}/{len(ops)} ops (connect x{counts['connect']}, set_channel "
          f"x{counts['set_channel']}, inject_frame x{counts['inject_frame']}, tick x{counts['tick']}, "
          f"close x{counts['close']})")
    frames_count, beacons = _decode_rx(bulk_in)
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
