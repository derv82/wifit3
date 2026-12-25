"""Replays captures of the Linux rtw89_8852au driver (morrownr rtw89 f2ce66e) against the rtl8852au port.

    uv run python scripts/porting/verify_pcap.py rtl8852au [capture-N.pcap]
"""
from __future__ import annotations

import asyncio
import bisect
import errno
import logging
import re
import struct
import sys
import time
import traceback
from array import array
from collections import Counter
from pathlib import Path
from typing import Callable, NamedTuple, NoReturn

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO / "scripts" / "porting"))

import usb.core
import usb.util
import usb_capture
from pcap_slicer import parse_log
from usb_capture import TransferType, UsbOp
from wifit3.chips.rtl8852au import SUPPORTED_IDS, regd
from wifit3.chips.rtl8852au.constants import (
    B_AX_BT_CNT_RST, B_AX_BT_PLT_RST, B_AX_DIS_BTC_CLK_G, R_AX_BTC_CFG, R_AX_BT_PLT, R_AX_BT_STAST_HIGH,
    R_AX_BT_STAST_LOW, R_AX_CSR_MODE,
)
from wifit3.chips.rtl8852au.driver import RTL8852AUDriver
from wifit3.chips.rtl8852au.tables import rtw89_common_led_gpios
from wifit3.chips.rx_reader import RxReaderThread
from wifit3.dot11.packet import Packet
from wifit3.models.device_id import DeviceID

CAPTURE_DIR = REPO / "driver_captures" / "no-airmon" / "rtl8852au-tplink-2357-013f_noled"
DRIVER_DIR = REPO / "src" / "wifit3" / "chips" / "rtl8852au"

RTW89_USB_VENQT = 0x05                      # usb.h:10
RTW89_USB_VENQT_READ = 0xC0                 # usb.h:11
RTW89_USB_VENQT_WRITE = 0x40                # usb.h:12
RTW89_TXWD_BODY0_WD_INFO_EN = 1 << 22       # txrx.h:72
RTW89_TXWD_BODY0_CHANNEL_DMA = 0xF << 16    # txrx.h:74 GENMASK(19, 16)
RTW89_TXWD_BODY2_TXPKT_SIZE = 0x3FFF        # txrx.h:92 GENMASK(13, 0)
RTW89_DMA_H2C = 12                          # core.h:5290
TXWD_BODY_SIZE = 24                         # sizeof(struct rtw89_txwd_body) core.h:1279, rtw8852a.c:2475
TXWD_INFO_SIZE = 24                         # sizeof(struct rtw89_txwd_info) core.h:1310, rtw8852a.c:2476
R_AX_GPIO_EXT_CTRL = 0x0060                 # reg.h, read8 of B_AX_GPIO_IN_9: rtw8852a.c:2498
TRACK_WORK_FIRST_READ = 0x11C10             # rtw8852a_get_thermal, path A (rtw8852a.c), over cr_base 0x10000
LIBUSB_ERROR_TIMEOUT = -7

PLUG_IN = "<hardware_plugin_and_initialization>"
MODPROBE = re.compile(r"\bmodprobe\b")
SET_CHANNEL = re.compile(r"\biw dev \S+ set channel (\d+)$")
RMMOD = re.compile(r"\brmmod\b")
# Kernel steps inside the C's bring-up (ieee80211_open -> rtw89_ops_start): _bringup() covers them.
NO_DRIVER_CALL = re.compile(r"\bip link set \S+ (down|up)$|\biw dev \S+ set type monitor$")

NEW_USB_DEVICE = re.compile(r"usb (\d+)-(\S+): new (.+?) USB device number (\d+)")
USB_DEVICE_FOUND = re.compile(
    r"usb (\d+)-(\S+): New USB device found, idVendor=([0-9a-f]{4}), idProduct=([0-9a-f]{4})")
DMESG_SPEED = {"low-speed": usb.util.SPEED_LOW, "full-speed": usb.util.SPEED_FULL,
               "high-speed": usb.util.SPEED_HIGH, "SuperSpeed": usb.util.SPEED_SUPER}


class Waiver(NamedTuple):
    """A wont-fix.md or decided item: wire ops at the cursor the port never emits, but for TX_LED.
    why: the C file:line and what wifit3 does instead; match(ops, i) -> wire ops it covers at op i."""
    name: str
    why: str
    match: Callable[[list[UsbOp], int], int]


class AsyncSignature(NamedTuple):
    """Async kernel traffic (watchdog, coex) by register-set signature, derived from all captures.
    match(ops, i) -> wire ops of one event at op i."""
    name: str
    match: Callable[[list[UsbOp], int], int]


def _rfkill_get(ops: list[UsbOp], i: int) -> int:
    op = ops[i]
    return int(op.transfer_type == TransferType.CONTROL and op.request_type == RTW89_USB_VENQT_READ
               and op.length == 1 and op.value | op.index << 16 == R_AX_GPIO_EXT_CTRL)


def _btc_rpt_ctrl(ops: list[UsbOp], i: int) -> int:
    """rtw8852a_btc_update_bt_cnt (rtw8852a.c:2083), then rtw89_mac_get_plt_cnt_ax (mac.c:6696), whole. Each write must
    be the C's change of the value read just before it."""
    reads = R_AX_BT_STAST_HIGH, R_AX_BT_STAST_LOW
    changes = ((R_AX_BTC_CFG, 4, B_AX_DIS_BTC_CLK_G, True), (R_AX_CSR_MODE, 4, B_AX_BT_CNT_RST, False),
               (R_AX_CSR_MODE, 4, B_AX_BT_CNT_RST, True), (R_AX_BTC_CFG, 4, B_AX_DIS_BTC_CLK_G, False),
               (R_AX_BT_PLT, 2, B_AX_BT_PLT_RST, True))
    expected: list[tuple[int, int, int, bytes | None]] = [(RTW89_USB_VENQT_READ, addr, 4, None) for addr in reads]
    for addr, length, bit, state in changes:
        if addr == R_AX_BT_PLT:
            expected.append((RTW89_USB_VENQT_READ, addr, 4, None))      # the count
        at = i + len(expected)
        if at >= len(ops):
            return 0
        val = int.from_bytes(ops[at].data[:length], "little")
        val = val | bit if state else val & ~bit
        expected += [(RTW89_USB_VENQT_READ, addr, 4, None),
                     (RTW89_USB_VENQT_WRITE, addr, length, val.to_bytes(length, "little"))]
    wire = ops[i:i + len(expected)]
    if len(wire) < len(expected):
        return 0
    for op, (request_type, addr, length, data) in zip(wire, expected):
        if (op.transfer_type != TransferType.CONTROL or op.request_type != request_type
                or op.value | op.index << 16 != addr or op.length != length or data not in (None, op.data)):
            return 0
    return len(expected)


ONE_TUNE = Waiver(
    "One tune per set_channel", "mac80211 (cfg.c:1082-1083, main.c:287-295) tunes back to channel 1 before every new "
    "monitor channel, wifit3 straight to the new one. _walk runs the extra tune as set_channel(1), so its ops are "
    "compared too and the state it leaves is the C's", lambda ops, i: 0)
NO_DFS_CALIBRATION = Waiver(
    "No calibration on DFS channels", "rtw8852a_rfk.c:3584 _tssi_pre_tx sends packets on every tune, wifit3 calibrates "
    "on no DFS channel. _walk runs the tune with its calibrations, so its ops are compared too and the state it leaves "
    "is the C's", lambda ops, i: 0)
TX_LED = Waiver(
    "LED on TX", "port ops with no wire op. The captured build has no LED code (Makefile:132), wifit3 sets the LED up "
    "as led.c:21 and lights it while it sends (led.c:28). Each write must be led.c's change of the value it read",
    lambda ops, i: 0)
UNPLUGGED = Waiver(
    "No register access at rmmod", "usb.c:614-616: the RX URBs that rmmod kills set RTW89_FLAG_UNPLUGGED, so none of "
    "the C's teardown reaches the wire. _walk sets the port's flag before close(): what close() writes isn't compared",
    lambda ops, i: 0)
WAIVERS: tuple[Waiver, ...] = (
    Waiver("No rfkill", "core.c:7435 rtw89_core_rfkill_get, polled at probe (core.c:7448), by mac80211 "
           "(mac80211.c:2059) and as the last op of track_work (core.c:5601): wifit3 never reads the radio switch",
           _rfkill_get),
    Waiver("No BT-coex", "coex.c:2252-2259, the Bluetooth packet counters that the firmware's BTC control report makes "
           "the C read and reset: wifit3 takes the report map from it and leaves the counters", _btc_rpt_ctrl),
    ONE_TUNE,
    NO_DFS_CALIBRATION,
    TX_LED,
    UNPLUGGED,
)
ASYNC_SIGNATURES: tuple[AsyncSignature, ...] = ()


def _led_changes() -> dict[tuple[int, int], tuple[Callable[[int], int], ...]]:
    """(register, length) of the LED's accesses -> what led.c may do to the value it read."""
    [led] = rtw89_common_led_gpios
    return {
        (led.pinmux.addr, 4): (lambda val: val & ~led.pinmux.mask | led.pinmux.data,),
        (led.mode.addr, 2): (lambda val: val & ~led.mode.data, lambda val: val | led.mode.data),
        (led.out.addr, 1): (lambda val: val & ~led.out.data,),
    }


LED_CHANGES = _led_changes()


class Divergence(Exception):
    pass


class CapturedInterface(list[usb_capture.EndpointDescriptor]):
    """usb.core.Interface stand-in: the card's endpoints from the capture's configuration descriptor."""

    @property
    def bNumEndpoints(self) -> int:
        return len(self)


class ReplayDev:
    """usb.core.Device stand-in over the card's driver ops: reads answered from the capture, writes and
    bulk-OUT compared. The first divergence is latched and re-raised on every later call."""

    def __init__(self, ops: list[UsbOp], step_of_op: list[int], labels: list[str],
                 bulk_in: list[UsbOp], speed: int, interface: CapturedInterface):
        self.ops = ops
        self.step_of_op = step_of_op
        self.labels = labels
        self.bulk_in = bulk_in
        self.speed = speed
        self.interface = interface
        self.i = 0
        self.limit = 0
        self.step = 0
        self.bulk_in_i = 0
        self.claimed: Counter[int] = Counter()
        self.track_work: list[int] = []     # the ops of each tick
        self.waived: Counter[int] = Counter()
        self.waived_by_name: Counter[str] = Counter()
        self.divergence: Divergence | None = None
        self.led_regs = {addr + n: 0 for addr, length in LED_CHANGES for n in range(length)}     # byte -> last value
        self.inject: Callable[[bytes], None] | None = None      # sends a frame while another entry point runs

    def ctrl_transfer(self, bmRequestType, bRequest, wValue=0, wIndex=0, data_or_wLength=None,
                      timeout=None):
        is_in = bool(bmRequestType & 0x80)
        data = b"" if is_in else bytes(data_or_wLength or b"")
        length = int(data_or_wLength) if is_in else len(data)
        setup = struct.pack("<BBHHH", bmRequestType, bRequest, wValue, wIndex, length)
        port_op = UsbOp(frame_number=0, bus=0, device_address=0, endpoint=0x80 if is_in else 0x00,
                        transfer_type=TransferType.CONTROL, setup=setup, data=data, status=0)
        done = self._tx_led_op(port_op) or self._claim(port_op).data
        for n, byte in enumerate(done):
            if wValue + n in self.led_regs and not wIndex:
                self.led_regs[wValue + n] = byte
        return array("B", done) if is_in else length

    def _tx_led_op(self, port_op: UsbOp) -> bytes | None:
        """TX_LED: the data of an LED access that is not the wire op at the cursor, else None."""
        addr = port_op.value | port_op.index << 16
        changes = LED_CHANGES.get((addr, port_op.length))
        if changes is None or self.divergence is not None or (
                self.i < self.limit and _same(port_op, self.ops[self.i])):
            return None
        before = bytes(self.led_regs[addr + n] for n in range(port_op.length))
        if not port_op.is_in and port_op.data not in [
                change(int.from_bytes(before, "little")).to_bytes(port_op.length, "little") for change in changes]:
            self._diverge(f"port {_fmt(port_op)} is no LED write: the register holds {before.hex()}")
        self.waived_by_name[TX_LED.name] += 1
        return before if port_op.is_in else port_op.data

    def write(self, endpoint, data, timeout=None):
        payload = bytes(data)
        self._claim(UsbOp(frame_number=0, bus=0, device_address=0, endpoint=endpoint,
                          transfer_type=TransferType.BULK, setup=None, data=payload, status=0))
        return len(payload)

    def read(self, endpoint, size_or_buffer, timeout=None):
        """The next captured bulk-IN completion that arrived before the wire op at the cursor."""
        if self.divergence is not None:
            raise self.divergence
        before = self.ops[self.i].frame_number if self.i < len(self.ops) else sys.maxsize
        if self.bulk_in_i < len(self.bulk_in) and self.bulk_in[self.bulk_in_i].frame_number < before:
            op = self.bulk_in[self.bulk_in_i]
            if endpoint != op.endpoint:
                self._diverge(f"port read bulk-IN ep 0x{endpoint:02x}, capture has ep 0x{op.endpoint:02x} "
                              f"@f{op.frame_number} in {self.labels[self.step]}")
            self.bulk_in_i += 1
            return array("B", op.data)
        raise usb.core.USBTimeoutError("no captured bulk-IN before the next wire op",
                                       LIBUSB_ERROR_TIMEOUT, errno.ETIMEDOUT)

    def take_bulk_in(self) -> list[bytes]:
        """The captured bulk-IN completions not taken yet that arrived before the wire op at the cursor."""
        first = self.bulk_in_i
        before = self.ops[self.i].frame_number if self.i < len(self.ops) else sys.maxsize
        while self.bulk_in_i < len(self.bulk_in) and self.bulk_in[self.bulk_in_i].frame_number < before:
            self.bulk_in_i += 1
        return [op.data for op in self.bulk_in[first:self.bulk_in_i]]

    def waive_claimed(self, waiver: Waiver, first: int) -> None:
        """Counts the ops claimed in this step, but for the first ones, as waived."""
        n = self.claimed[self.step] - first
        self.claimed[self.step] = first
        self.waived[self.step] += n
        self.waived_by_name[waiver.name] += n

    def absorb(self) -> bool:
        """Absorbs one async event or waived run of wire ops at the cursor; False if none matches."""
        for absorber in (*ASYNC_SIGNATURES, *WAIVERS):
            n = absorber.match(self.ops, self.i)
            if n:
                for j in range(self.i, self.i + n):
                    self.waived[self.step_of_op[j]] += 1
                self.waived_by_name[absorber.name] += n
                self.i += n
                return True
        return False

    def _send_captured_tx(self, port_op: UsbOp) -> bool:
        """TX takes no wiphy lock in the C or the port: a frame can go out between two register accesses."""
        mpdu = _tx_mpdu(self.ops[self.i])
        if mpdu is None or port_op.transfer_type != TransferType.CONTROL or self.inject is None:
            return False
        self.inject(mpdu)
        return True

    def _claim(self, port_op: UsbOp) -> UsbOp:
        if self.divergence is not None:
            raise self.divergence
        while self.i < self.limit and not _same(port_op, self.ops[self.i]) and (
                self.absorb() or self._send_captured_tx(port_op)):
            pass
        if self.i >= self.limit:
            self._diverge(f"port {_fmt(port_op)} past the end of {self.labels[self.step]}")
        wire = self.ops[self.i]
        if not _same(port_op, wire):
            self._diverge(f"port {_fmt(port_op)}, capture has op {self.i} {_fmt(wire)} "
                          f"@f{wire.frame_number} in {self.labels[self.step_of_op[self.i]]}")
        self.claimed[self.step_of_op[self.i]] += 1
        self.i += 1
        return wire

    def _diverge(self, message: str) -> NoReturn:
        self.divergence = Divergence(f"{message}; port call {_driver_frames(traceback.extract_stack())}")
        raise self.divergence


def _same(port: UsbOp, wire: UsbOp) -> bool:
    if port.transfer_type != wire.transfer_type or port.endpoint != wire.endpoint:
        return False
    if port.transfer_type == TransferType.CONTROL and port.setup != wire.setup:
        return False
    return port.is_in or port.data == wire.data


def _fmt(op: UsbOp) -> str:
    if op.transfer_type == TransferType.BULK:
        return f"bulk-OUT ep 0x{op.endpoint:02x} {len(op.data)}B {op.data[:16].hex()}"
    addr = op.value | (op.index << 16)      # usb.c:31-32
    request = "" if op.request == RTW89_USB_VENQT else f" bRequest 0x{op.request:02x}"
    if op.request_type == RTW89_USB_VENQT_READ:
        value = f" -> {op.data.hex()}" if op.data else ""
        return f"read 0x{addr:06x}/{op.length}{request}{value}"
    if op.request_type == RTW89_USB_VENQT_WRITE:
        return f"write 0x{addr:06x}/{op.length} = {op.data.hex()}{request}"
    return (f"control bmRequestType 0x{op.request_type:02x}{request} wValue 0x{op.value:04x} "
            f"wIndex 0x{op.index:04x} wLength {op.length}")


def _driver_frames(frames: list[traceback.FrameSummary]) -> str:
    inside = [f for f in frames if Path(f.filename).resolve().is_relative_to(DRIVER_DIR)]
    return " > ".join(f"{Path(f.filename).name}:{f.lineno} {f.name}" for f in inside[-4:]) or "outside the driver"


def _is_driver_op(op: UsbOp) -> bool:
    """Vendor register requests (usb.c:45, the driver's only control transfer) and bulk-OUT URBs."""
    if op.transfer_type == TransferType.CONTROL:
        return op.request == RTW89_USB_VENQT and op.request_type in (RTW89_USB_VENQT_READ,
                                                                     RTW89_USB_VENQT_WRITE)
    return op.transfer_type == TransferType.BULK and not op.is_in


def _starts_track_work(op: UsbOp) -> bool:
    return (op.transfer_type == TransferType.CONTROL and op.request_type == RTW89_USB_VENQT_READ
            and op.value | op.index << 16 == TRACK_WORK_FIRST_READ)


def _tx_mpdu(op: UsbOp) -> bytes | None:
    """The 802.11 frame of a captured TX URB (a WD whose CHANNEL_DMA isn't H2C), else None."""
    if op.transfer_type != TransferType.BULK or op.is_in or len(op.data) < TXWD_BODY_SIZE:
        return None
    dword0, _dword1, dword2 = struct.unpack_from("<III", op.data)
    if (dword0 & RTW89_TXWD_BODY0_CHANNEL_DMA) >> 16 == RTW89_DMA_H2C:
        return None
    offset = TXWD_BODY_SIZE + (TXWD_INFO_SIZE if dword0 & RTW89_TXWD_BODY0_WD_INFO_EN else 0)
    return op.data[offset:offset + (dword2 & RTW89_TXWD_BODY2_TXPKT_SIZE)]


def _card(driver_log: Path) -> tuple[int, int, str, DeviceID]:
    """Bus, device address, dmesg speed and ID of the first SUPPORTED_IDS device driver.log enumerates."""
    enumerated: dict[str, tuple[str, int]] = {}
    for line in driver_log.read_text(errors="replace").splitlines():
        new = NEW_USB_DEVICE.search(line)
        if new:
            enumerated[f"{new[1]}-{new[2]}"] = (new[3], int(new[4]))
            continue
        found = USB_DEVICE_FOUND.search(line)
        if found is None:
            continue
        vid_pid = (int(found[3], 16), int(found[4], 16))
        device_id = next((d for d in SUPPORTED_IDS if (d.vid, d.pid) == vid_pid), None)
        if device_id is not None:
            speed, address = enumerated[f"{found[1]}-{found[2]}"]
            return int(found[1]), address, speed, device_id
    raise LookupError(f"no rtl8852au device enumerated in {driver_log}")


async def _deliver_rx(dev: ReplayDev, dispatch: Callable[[bytes], None]) -> None:
    """What the RX reader delivers between two entry points, where the C runs its C2H work."""
    for buf in dev.take_bulk_in():
        dispatch(buf)
    await asyncio.sleep(0)


async def _track_work(dev: ReplayDev, driver: RTL8852AUDriver) -> None:
    before = dev.claimed.total()
    await driver._track_work()
    dev.track_work.append(dev.claimed.total() - before)


async def _walk(dev: ReplayDev, steps: list[dict], step_lo: list[int], device_id: DeviceID,
                packets: list[Packet], dispatches: list[Callable[[bytes], None]]) -> None:
    """Drives each main.log step's entry point, then the step's TX URBs through _inject_frame() and its track_work
    ticks through _track_work(), whose timer connect() starts, not _bringup().
    Raises the Divergence where the walk stops: a port op that differs, or an op nothing claims."""
    driving = [k for k, step in enumerate(steps) if not NO_DRIVER_CALL.search(step["cmd"])]
    driver: RTL8852AUDriver | None = None
    loop = asyncio.get_running_loop()
    dev.inject = lambda mpdu: asyncio.run_coroutine_threadsafe(driver._inject_frame(mpdu), loop).result(10)
    for n, k in enumerate(driving):
        cmd = steps[k]["cmd"]
        dev.step = k
        ends = [step_lo[later] for later in driving[n + 1:]] + [len(dev.ops)]
        dev.limit = ends[0]
        channel = SET_CHANNEL.search(cmd)
        untouched = dev.i == step_lo[k]     # else _bringup() ran the first of the step's two tunes
        # Not inside a step: the C holds the wiphy lock over both tunes of a `set channel`.
        if dispatches and untouched:
            await _deliver_rx(dev, dispatches[-1])
            # Work that ran between the step's log line and its first tune.
            while dev.i < dev.limit and _btc_rpt_ctrl(dev.ops, dev.i):
                dev.absorb()
            if dev.i < dev.limit and _starts_track_work(dev.ops[dev.i]):
                await _track_work(dev, driver)
        if cmd == PLUG_IN or MODPROBE.search(cmd):
            driver = RTL8852AUDriver.from_usb_device(dev, device_id)
            driver.rtwdev.parse(dev.interface)
            driver.register_rx_callback(packets.append)
            entry = "_bringup()"
            # Its tune to channel 1 is the first of the two in the next step with ops: see ONE_TUNE.
            dev.limit = next((end for end in ends if end > ends[0]), ends[0])
            await driver._bringup()
            dev.limit = ends[0]
        elif driver is None:
            raise Divergence(f"{dev.labels[k]} comes before any plug-in or modprobe")
        elif channel:
            entry = f"set_channel({channel[1]})"
            # No wire ops but TX: cfg80211 didn't call the driver, the channel was unchanged.
            if any(_tx_mpdu(op) is None for op in dev.ops[dev.i:dev.limit]):
                if untouched:
                    before = dev.claimed[k]
                    await driver.set_channel(1)
                    dev.waive_claimed(ONE_TUNE, before)
                if int(channel[1]) in RTL8852AUDriver.CHANNELS_DFS:
                    before = dev.claimed[k]
                    driver.CHANNELS_DFS = []
                    await driver.set_channel(int(channel[1]))
                    del driver.CHANNELS_DFS
                    dev.waive_claimed(NO_DFS_CALIBRATION, before)
                else:
                    await driver.set_channel(int(channel[1]))
        elif RMMOD.search(cmd):
            entry = "close()"
            driver.rtwdev.unplugged = True      # see UNPLUGGED
            await driver.close()
        else:
            raise Divergence(f"no entry point for {dev.labels[k]}")
        while dev.divergence is None and dev.i < dev.limit:
            await _deliver_rx(dev, dispatches[-1])
            at = dev.i
            mpdu = _tx_mpdu(dev.ops[at])
            if mpdu is not None:
                entry = "_inject_frame()"
                await driver._inject_frame(mpdu)
            elif _starts_track_work(dev.ops[at]):
                entry = "_track_work()"
                await _track_work(dev, driver)
            elif dev.absorb():
                continue
            if dev.i == at and dev.divergence is None:
                op = dev.ops[at]
                dev.divergence = Divergence(f"op {at} {_fmt(op)} @f{op.frame_number} in "
                                            f"{dev.labels[dev.step_of_op[at]]}: nothing claims it after {entry}")
        if dev.divergence is not None:
            raise dev.divergence


def _decode_rx(dispatches: list[Callable[[bytes], None]], bulk_in: list[UsbOp],
               packets: list[Packet]) -> str:
    """Feeds every captured bulk-IN buffer to the dispatch the driver gave its RX reader."""
    if not dispatches:
        return f"RX: the driver started no RX reader; {len(bulk_in)} bulk-IN buffers not decoded"
    packets.clear()
    raised = 0
    for op in bulk_in:
        try:
            dispatches[-1](op.data)
        except Exception:
            raised += 1
    beacons = sum(packet.type == "beacon" for packet in packets)
    return (f"RX: {len(bulk_in)} bulk-IN buffers -> {len(packets)} packets ({beacons} beacons), "
            f"{raised} raised")


async def _replay(dev: ReplayDev, steps: list[dict], step_lo: list[int], device_id: DeviceID,
                  bulk_in: list[UsbOp], dispatches: list[Callable[[bytes], None]]) -> tuple[str | None, str]:
    packets: list[Packet] = []
    stop = None
    try:
        await _walk(dev, steps, step_lo, device_id, packets, dispatches)
    except Divergence as divergence:
        stop = str(divergence)
    except Exception as error:
        stop = str(dev.divergence) if dev.divergence is not None else (
            f"port raised {type(error).__name__}: {error}; at "
            f"{_driver_frames(traceback.extract_tb(error.__traceback__))}; next capture op {dev.i}"
            + (f" {_fmt(dev.ops[dev.i])}" if dev.i < len(dev.ops) else ""))
    dev.limit = dev.i
    return stop, _decode_rx(dispatches, bulk_in, packets)


def _verify(pcap: Path) -> int:
    log_dir = pcap.parent / f"{pcap.stem}_logs"
    records = usb_capture.read_usbmon_records(pcap)
    bus, address, speed, device_id = _card(log_dir / "driver.log")
    card_ops = [op for op in usb_capture.pair_submits_with_completions(records)
                if (op.bus, op.device_address) == (bus, address)]
    ops = [op for op in card_ops if _is_driver_op(op)]
    usbcore_ops = sum(op.transfer_type == TransferType.CONTROL and not _is_driver_op(op) for op in card_ops)
    bulk_in = [op for op in card_ops
               if op.transfer_type == TransferType.BULK and op.is_in and op.status == 0 and op.data]

    # Step boundaries as pcap_slicer draws them: a step starts at the first frame at or after its epoch.
    steps = parse_log(str(log_dir / "main.log"))
    frames = [record.frame_number for record in records]
    epochs = [record.timestamp for record in records]
    starts = [frames[i] if i < len(frames) else frames[-1] + 1
              for i in (bisect.bisect_left(epochs, step["epoch"]) for step in steps)]
    op_frames = [op.frame_number for op in ops]
    step_lo = [bisect.bisect_left(op_frames, start) for start in starts]
    step_of_op = [max(0, bisect.bisect_right(starts, frame) - 1) for frame in op_frames]
    labels = [f"#{k + 1} {step['cmd']}" for k, step in enumerate(steps)]

    [interface] = usb_capture.parse_configuration_descriptor(card_ops, address)
    dev = ReplayDev(ops, step_of_op, labels, bulk_in, DMESG_SPEED[speed.split()[0]],
                    CapturedInterface(interface.endpoints))
    dispatches: list[Callable[[bytes], None]] = []
    real_init, real_start = RxReaderThread.__init__, RxReaderThread.start
    real_sleep, real_asyncio_sleep = time.sleep, asyncio.sleep
    real_dispose = usb.util.dispose_resources

    def record_dispatch(reader, loop, read_once, dispatch, **kwargs):
        real_init(reader, loop, read_once, dispatch, **kwargs)
        dispatches.append(dispatch)

    async def no_sleep(delay, result=None):
        return await real_asyncio_sleep(0, result)

    RxReaderThread.__init__ = record_dispatch
    RxReaderThread.start = lambda reader: None
    time.sleep = lambda seconds: None
    asyncio.sleep = no_sleep
    usb.util.dispose_resources = lambda device: None
    try:
        stop, rx = asyncio.run(_replay(dev, steps, step_lo, device_id, bulk_in, dispatches))
    finally:
        RxReaderThread.__init__, RxReaderThread.start = real_init, real_start
        time.sleep, asyncio.sleep = real_sleep, real_asyncio_sleep
        usb.util.dispose_resources = real_dispose

    print(f"{pcap.name}: card {device_id.vid:04x}:{device_id.pid:04x} bus {bus} device {address} ({speed}); "
          f"{len(ops)} driver ops, {usbcore_ops} usbcore control ops, {len(bulk_in)} bulk-IN buffers, "
          f"{len(steps)} main.log steps")
    totals = Counter(step_of_op)
    print(f"  {'step':<46} {'total':>6} {'claimed':>8} {'waived':>7}")
    for k, label in enumerate(labels):
        print(f"  {label:<46} {totals[k]:>6} {dev.claimed[k]:>8} {dev.waived[k]:>7}")
    for waiver in WAIVERS:
        print(f"  waiver {waiver.name}: {dev.waived_by_name[waiver.name]} ops. {waiver.why}")
    for signature in ASYNC_SIGNATURES:
        print(f"  async {signature.name}: {dev.waived_by_name[signature.name]} ops")
    print(f"  track_work: {len(dev.track_work)} ticks, ops per tick (ticks): "
          + ", ".join(f"{n} ({count})" for n, count in sorted(Counter(dev.track_work).items())))
    print(f"  first divergence: {stop or 'none'}")
    print(f"  {rx}")
    passed = stop is None and dev.i == len(ops)
    print("  PASS" if passed else "  FAIL")
    return 0 if passed else 1


def run(cap: str | None) -> int:
    logging.getLogger("wifit3").setLevel(logging.CRITICAL)
    regd.DEFAULT_COUNTRY = b"00"    # the captures' country (driver.log); wifit3 uses US for a card without one
    pcaps = [Path(cap)] if cap else sorted(CAPTURE_DIR.glob("capture-*.pcap"))
    if not pcaps or not all(pcap.is_file() for pcap in pcaps):
        print(f"FAIL: no capture at {cap or CAPTURE_DIR}")
        return 1
    return max([_verify(pcap) for pcap in pcaps])


def main() -> int:
    return run(sys.argv[1] if len(sys.argv) > 1 else None)


if __name__ == "__main__":
    raise SystemExit(main())
