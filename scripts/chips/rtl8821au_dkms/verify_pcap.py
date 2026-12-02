"""Verify the RTL8821AU port against its captures: drives _bringup(), set_channel(), inject_frame()
and close() over one cursor; the first op the port does not reproduce is the divergence.

    uv run python scripts/porting/verify_pcap.py rtl8821au_dkms [capture-N | path/to/capture-N.pcap] [--verbose]
"""
from __future__ import annotations

import asyncio
import bisect
import enum
import logging
import re
import sys
import time
from array import array
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

import usb.core

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "scripts" / "porting"))

import rtw88_pcap_replay as rp
from pcap_slicer import parse_log

from wifit3.chips.rtl8821au_dkms import dig
from wifit3.chips.rtl8821au_dkms.driver import Rtl8821auDkmsDriver
from wifit3.chips.rtl8821au_dkms.rx import iter_frames
from wifit3.chips.rtl8821au_dkms.transport import RTL8821AUDkmsTransport
from wifit3.dot11.parser import WlanFrameParser

CAP_DIR = REPO / "driver_captures" / "captures_rtl8821au"
DEFAULT_CAPTURE = "capture-1"

REG_LEDCFG2 = 0x004E            # hal_com_reg.h:75
REG_GPIO_PIN_CTRL_2 = 0x0060    # hal_com_reg.h:81
REG_TXDMA_STATUS = 0x0210       # hal_com_reg.h:175; the dynamic-check watchdog's first read
REG_CCK_CHECK = 0x0454          # hal_com_reg.h:271; phy_SwBand8812's band-marker read opens every tune
REG_RF_A_LSSI = 0x0C90          # path-A RF write port: (rf_reg << 20) | data
REG_CR = 0x0100                 # hal_com_reg.h:117
MSR = REG_CR + 2                # hal_com_reg.h:588
REG_FWHW_TXQ_CTRL = 0x0420      # hal_com_reg.h:256
REG_TBTT_PROHIBIT = 0x0540      # hal_com_reg.h:369
REG_BCN_CTRL = 0x0550           # hal_com_reg.h:372
REG_MACID = 0x0610              # hal_com_reg.h:419
REG_INIRTS_RATE_SEL = 0x0480    # hal_com_reg.h:286
REG_DUAL_TSF_RST = 0x0553       # hal_com_reg.h:375
REG_RCR = 0x0608                # hal_com_reg.h:414
REG_BSSID = 0x0618              # hal_com_reg.h:420
REG_CAMCMD = 0x0670             # hal_com_reg.h:480
REG_RXFLTMAP0 = 0x06A0          # hal_com_reg.h:493-495
REG_RXFLTMAP1 = 0x06A2
REG_RXFLTMAP2 = 0x06A4
# hw_var_set_opmode(_HW_STATE_STATION_) on port0, rtl8812a_hal_init.c:3746, 3853-3889
STA_OPMODE_OPS = (
    *(("OUT", REG_MACID + k) for k in range(6)),                       # HW_VAR_MAC_ADDR
    ("IN", REG_BCN_CTRL),                                              # rtw_iface_disable_tsf_update
    ("IN", MSR), ("OUT", MSR),                                         # Set_MSR
    ("IN", REG_FWHW_TXQ_CTRL + 2), ("OUT", REG_FWHW_TXQ_CTRL + 2),     # StopTxBeacon, hal_com.c:15968
    ("OUT", REG_TBTT_PROHIBIT + 1), ("IN", REG_TBTT_PROHIBIT + 2), ("OUT", REG_TBTT_PROHIBIT + 2),
    ("OUT", REG_BCN_CTRL))
RF_CHNLBW = 0x18
TXDESC_SIZE = 40
BULK_IN_EP = 0x84
LED_REGS = frozenset({REG_LEDCFG2, REG_GPIO_PIN_CTRL_2})
# Registers in the R 0x210 ticks of all 6 captures that no tune, TX, airmon-ng stop or rmmod
# touches after the session's first tick (ops grouped into 5 ms bursts).
WATCHDOG_ONLY_REGS = frozenset({
    0x210, 0x280, 0x288, 0x4CF, 0x830, 0x834, 0x8A4, 0x8F8, 0x8FC, 0x990, 0x994, 0x998, 0x99C,
    0x9A0, 0x9A4, 0xA0A, 0xA2C, 0xA5C, 0xB04, 0xB58, 0xC50, 0xF04, 0xF08, 0xF0C, 0xF10, 0xF14,
    0xF18, 0xF1C, 0xF48, 0xF54, 0xFA0, 0xFA4, 0xFA8, 0xFAC, 0xFB0, 0xFB4, 0xFBC, 0xFC0, 0xFC4,
    0xFC8, 0xFCC, 0xFD0})
# Registers of the vendor's monitor->STA switch at airmon-ng stop: leave-BSS resets (RXFLTMAP2, TSF,
# BSSID, RCR, MSR, CAM clear, 0x480), hw_var_set_opmode's monitor-exit restore (rtl8812a_hal_init.c:
# 3718-3734) and STA opmode (STA_OPMODE_OPS), then the vendor LED.
AIRMON_STOP_REGS = frozenset({
    REG_RXFLTMAP0, REG_RXFLTMAP1, REG_RXFLTMAP2, REG_DUAL_TSF_RST, REG_BCN_CTRL, REG_RCR, MSR,
    REG_CAMCMD, REG_INIRTS_RATE_SEL, REG_FWHW_TXQ_CTRL + 2, REG_TBTT_PROHIBIT + 1, REG_TBTT_PROHIBIT + 2,
    *(REG_BSSID + k for k in range(6)), *(REG_MACID + k for k in range(6))}) | LED_REGS
# Tick registers other units also touch: RF access, 0x440, 0x808, 0xC1C (tunes), 0x608 (airmon-ng stop).
WATCHDOG_SHARED_REGS = frozenset({0xC00, 0x8B0, 0xD04, 0xC90, 0x440, 0x808, 0xC1C, 0x608})
WATCHDOG_TICK_REGS = WATCHDOG_ONLY_REGS | WATCHDOG_SHARED_REGS | LED_REGS


def _is_read(op: dict, addr: int) -> bool:
    return op["dir"] == "IN" and op["wval"] == addr


def _run_length(ops: list[dict], i: int, regs: frozenset[int]) -> int:
    """Consecutive control ops from ops[i] whose register is in regs."""
    n = 0
    while i + n < len(ops) and ops[i + n]["dir"] != "BULK" and ops[i + n]["wval"] in regs:
        n += 1
    return n


def _tick_end(ops: list[dict], start: int) -> int:
    """End of the vendor tick opened by the R 0x210 at ops[start]: its run of tick-register ops,
    across the bulk-OUTs and LED ops TX interleaves, up to the next R 0x210."""
    end = k = start + 1
    while k < len(ops):
        op = ops[k]
        if op["dir"] != "BULK" and op["wval"] not in LED_REGS:
            if op["wval"] not in WATCHDOG_TICK_REGS or _is_read(op, REG_TXDMA_STATUS):
                break
            end = k + 1
        k += 1
    return end


def _sta_opmode_length(ops: list[dict], i: int) -> int:
    window = [(op["dir"], op.get("wval")) for op in ops[i:i + len(STA_OPMODE_OPS)]]
    return len(STA_OPMODE_OPS) if window == list(STA_OPMODE_OPS) else 0


@dataclass(frozen=True)
class Waiver:
    name: str
    reason: str
    match: Callable[[list[dict], int], int]


LED = Waiver(
    "vendor SW LED",
    "the vendor blinks the link LED from a timer (REG_LEDCFG2 / REG_GPIO_PIN_CTRL_2), anywhere in "
    "the op stream; waived while the port's next op is not an LED op",
    lambda ops, i: _run_length(ops, i, LED_REGS))
STA_OPMODE = Waiver(
    "STA opmode",
    "rtw_hal_init_opmode on a STA-type iface (the STA->monitor dance), hal_intf.c:494-518; a "
    "monitor-type iface returns at hal_intf.c:514",
    _sta_opmode_length)
AIRMON_STOP = Waiver(
    "airmon-ng stop",
    "the vendor's monitor->STA iface switch + LED (AIRMON_STOP_REGS) after the airmon-ng stop "
    "step; the port has no STA mode, its session runs on to close() at rmmod",
    lambda ops, i: _run_length(ops, i, AIRMON_STOP_REGS))
WAIVERS = (LED, STA_OPMODE, AIRMON_STOP)
TICK_WAIVER = ("vendor tick ops the port's tick skips",
               "each vendor tick (R 0x210 to the end of its tick-register run) must contain the "
               "port's dig.rtw_dynamic_chk_wk_hdl ops in order; the rest are phydm_watchdog parts "
               "the port does not run yet; LED ops and TX URBs inside a tick go to their waivers")
TX_URB_WAIVER = ("aireplay-ng TX URBs",
                 "bulk-OUT consumed and counted, not byte-compared: aireplay-ng picks the "
                 "descriptor; TX is verified by the lab scripts")
PORT_LED_WAIVER = ("port LED ops",
                   "the port's own REG_LEDCFG2 / REG_GPIO_PIN_CTRL_2 ops that are not the cursor "
                   "op pass without consuming one")


class Step(enum.Enum):
    BRINGUP = "new driver, driver._bringup()"
    CLOSE = "driver.close()"
    AIRMON_STOP = "no driver call; arms the AIRMON_STOP waiver"


def session_steps(pcap: Path, ops: list[dict]) -> list[tuple[int, Step]]:
    """(first op index, step) of each main.log phase that opens (plug-in, modprobe) or closes (rmmod)
    a driver session, or leaves monitor mode (airmon-ng stop)."""
    frame_numbers, epochs = rp.frame_epochs(pcap)
    op_frames = [op["frame"] for op in ops]
    steps: list[tuple[int, Step]] = []
    for phase in parse_log(str(pcap.parent / f"{pcap.stem}_logs" / "main.log")):
        cmd = phase["cmd"]
        if cmd == "<hardware_plugin_and_initialization>" or re.search(r"\bmodprobe\b", cmd):
            step = Step.BRINGUP
        elif "airmon-ng stop" in cmd:
            step = Step.AIRMON_STOP
        elif re.search(r"\brmmod\b", cmd):
            step = Step.CLOSE
        else:
            continue
        k = bisect.bisect_left(epochs, phase["epoch"])
        if k < len(frame_numbers):
            steps.append((bisect.bisect_left(op_frames, frame_numbers[k]), step))
    return steps


class ReplayTransport(RTL8821AUDkmsTransport):
    """The port's transport over the replay cursor; close() skips pyusb's host-side dispose."""

    def __init__(self, cursor: ReplayCursor):
        super().__init__(cursor)
        self._in_ep = BULK_IN_EP      # skips the PyUSB descriptor walk; no wire bytes
        self.RtOutPipe = [0x05, 0x06, 0x08, 0x09]  # both captured cards: bulk-IN 0x84, int-IN 0x87
        self.HalUsbSetQueuePipeMapping8812AUsb(2, 4)

    def close(self) -> None:
        pass


class ReplayCursor:
    """A usb.core.Device stand-in over the capture's op stream. Reads return the card's recorded
    values, writes must match byte-for-byte; WAIVERS absorb async ops at the cursor first."""

    def __init__(self, ops: list[dict]):
        self.ops = ops
        self.i = 0
        self.matched = 0
        self.waived: dict[Waiver, list[int]] = {waiver: [] for waiver in WAIVERS}
        self.tx_urbs = 0
        self.port_led_ops = 0
        self.passed_airmon_stop = False
        self.tick: Optional[tuple[int, int]] = None
        self.tick_waived: Counter = Counter()

    def drive_tick(self, driver: Rtl8821auDkmsDriver) -> None:
        """Runs the port's tick against the vendor tick opened by the R 0x210 at the cursor."""
        start = self.i
        end = _tick_end(self.ops, start)
        self.tick = (start, end)
        tx_power = driver._tx_power if driver.current_channel <= 14 else driver._tx_power_5g
        dig.rtw_dynamic_chk_wk_hdl(driver.transport, driver.false_alm_cnt, driver.dm_dig_table,
                                   driver.dm_cckpd_table, driver.adaptivity, driver.dm_ra_table,
                                   driver.rf_table, driver.rf_calibrate_info, driver.current_channel,
                                   tx_power, driver.is_mp_chip)
        for op in self.ops[self.i:end]:
            self.skip_tick_op(op)
        self.tick = None
        self.i = end

    def skip_tick_op(self, op: dict) -> None:
        if op["dir"] == "BULK":
            self.tx_urbs += 1
        elif op["wval"] in LED_REGS:
            self.waived[LED].append(op["frame"])
        else:
            self.tick_waived[op["wval"]] += 1

    def tick_op(self, is_in: bool, bRequest: int, wValue: int, wIndex: int, data_or_wLength):
        """Matches a port tick op against the next vendor tick op equal to it; skipped vendor ops
        are counted by register."""
        payload = b"" if is_in else bytes(data_or_wLength)
        start, end = self.tick
        while self.i < end:
            op = self.ops[self.i]
            self.i += 1
            if op["dir"] == ("IN" if is_in else "OUT") and op["breq"] == bRequest and op["wval"] == wValue \
                    and op["widx"] == wIndex and (op["width"] == data_or_wLength if is_in else op["data"] == payload):
                self.matched += 1
                return op["data"] if is_in else len(payload)
            self.skip_tick_op(op)
        want = f"{'IN' if is_in else 'OUT'} 0x{wValue:04x}" + ("" if is_in else f"={payload.hex()}")
        raise rp.Divergence(f"op#{start}-{end}: port tick issued {want}, not in the rest of the vendor tick")

    def absorb(self, direction: Optional[str], addr: Optional[int]) -> None:
        """Waive async ops at the cursor that the port's next op (direction, addr) does not match;
        at a unit boundary (None, None), stops at a vendor tick's R 0x210."""
        while self.i < len(self.ops):
            op = self.ops[self.i]
            if op["dir"] == direction and (direction == "BULK" or op["wval"] == addr):
                return
            if direction is None and _is_read(op, REG_TXDMA_STATUS):
                return
            span = 0
            for waiver in WAIVERS:
                if waiver is AIRMON_STOP and not self.passed_airmon_stop:
                    continue
                span = waiver.match(self.ops, self.i)
                if span:
                    self.waived[waiver].extend(o["frame"] for o in self.ops[self.i:self.i + span])
                    self.i += span
                    break
            if not span:
                return

    def port_led_op(self, is_in: bool, bRequest: int, wValue: int, wIndex: int, data_or_wLength):
        """Consumes the cursor op if it is this LED op; else passes without consuming, a read
        returning the capture's last value for the register (zeros if none)."""
        payload = b"" if is_in else bytes(data_or_wLength)
        op = self.ops[self.i] if self.i < len(self.ops) else None
        if op is not None and op["dir"] == ("IN" if is_in else "OUT") and op["breq"] == bRequest \
                and op["wval"] == wValue and op["widx"] == wIndex \
                and (op["width"] == data_or_wLength if is_in else op["data"] == payload):
            self.i += 1
            self.matched += 1
            return op["data"] if is_in else len(payload)
        self.port_led_ops += 1
        if not is_in:
            return len(payload)
        for k in range(self.i - 1, -1, -1):
            earlier = self.ops[k]
            if earlier["dir"] != "BULK" and earlier["wval"] == wValue and len(earlier["data"]) == data_or_wLength:
                return earlier["data"]
        return bytes(data_or_wLength)

    def ctrl_transfer(self, bmRequestType: int, bRequest: int, wValue: int, wIndex: int,
                      data_or_wLength, timeout: Optional[int] = None):
        is_in = bool(bmRequestType & 0x80)
        if self.tick is not None:
            return self.tick_op(is_in, bRequest, wValue, wIndex, data_or_wLength)
        if wValue in LED_REGS:
            return self.port_led_op(is_in, bRequest, wValue, wIndex, data_or_wLength)
        self.absorb("IN" if is_in else "OUT", wValue)
        if self.i >= len(self.ops):
            raise rp.Divergence(f"op#{self.i}: port issued an op past the end of the capture")
        op = self.ops[self.i]
        self.i += 1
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
        self.absorb("BULK", None)
        if self.i >= len(self.ops) or self.ops[self.i]["dir"] != "BULK":
            capture_op = rp.ReplayDevice._fmt(self.ops[self.i]) if self.i < len(self.ops) else "<end>"
            raise rp.Divergence(f"op#{self.i}: port sent bulk-OUT {len(data)}B, capture has {capture_op}")
        self.i += 1
        self.tx_urbs += 1
        return len(data)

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


def peek_hop_channel(ops: list[dict], start: int, end: int) -> Optional[int]:
    """The channel a tune targets: the low byte of its last path-A RF 0x18 write before the next
    tune opener (R 0x454 not followed by W 0x454, the band-bit RMW), bulk-OUT or ops[end]."""
    channel = None
    for k in range(start + 1, end):
        op = ops[k]
        if op["dir"] == "BULK":
            break
        band_bit_write = k + 1 < len(ops) and ops[k + 1]["dir"] == "OUT" and ops[k + 1]["wval"] == REG_CCK_CHECK
        if _is_read(op, REG_CCK_CHECK) and not band_bit_write:
            break
        if op["dir"] == "OUT" and op["wval"] == REG_RF_A_LSSI and len(op["data"]) == 4:
            value = int.from_bytes(op["data"], "little")
            if (value >> 20) & 0xFF == RF_CHNLBW:
                channel = value & 0xFF
    return channel


async def drive(cursor: ReplayCursor, steps: list[tuple[int, Step]], counts: Counter) -> None:
    """Runs each session step once the cursor reaches its first op; in a session, a tune at the
    cursor is set_channel() and a bulk-OUT URB inject_frame(). Stops at the first op it cannot place."""
    driver: Optional[Rtl8821auDkmsDriver] = None
    k = 0
    try:
        while True:
            if k < len(steps) and steps[k][0] <= cursor.i:
                step = steps[k][1]
                k += 1
                if step is Step.BRINGUP:
                    driver = Rtl8821auDkmsDriver(ReplayTransport(cursor))
                    driver.enable_dig = False     # its 2 s clock is not the capture's; ticks run at the vendor's R 0x210
                    cursor.passed_airmon_stop = False
                    await driver._bringup()
                    counts["_bringup"] += 1
                elif step is Step.AIRMON_STOP:
                    cursor.passed_airmon_stop = True
                elif driver is not None:
                    cursor.passed_airmon_stop = False
                    await driver.close()
                    driver = None
                    counts["close"] += 1
                continue
            j = cursor.i
            cursor.absorb(None, None)
            if cursor.i != j:
                continue
            if j >= len(cursor.ops) or driver is None:
                return
            op = cursor.ops[j]
            if _is_read(op, REG_TXDMA_STATUS):
                cursor.drive_tick(driver)
                counts["tick"] += 1
            elif _is_read(op, REG_CCK_CHECK):
                channel = peek_hop_channel(cursor.ops, j, steps[k][0] if k < len(steps) else len(cursor.ops))
                if channel is None:
                    return
                await driver.set_channel(channel)
                counts["set_channel"] += 1
            elif op["dir"] == "BULK":
                await driver.inject_frame(op["data"][TXDESC_SIZE:])
                counts["inject_frame"] += 1
            else:
                return
    finally:
        if driver is not None and driver._reader is not None:
            await driver._reader.stop()


def validate_rx(bufs: list[bytes]) -> str:
    frames = parsed = beacons = 0
    bssids = set()
    for buf in bufs:
        for frame, rssi in iter_frames(buf, True):     # both captured cards: SYS_CFG RTL_ID clear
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
    ops = rp.merge_ops_by_frame(rp.extract_ctrl_ops(pcap, dev), rp.extract_bulk_out_ops(pcap, dev))
    steps = session_steps(pcap, ops)
    print(f"verify_pcap rtl8821au_dkms {pcap.name} (dev {dev}): {len(ops)} driver ops, session steps "
          + ", ".join(f"{step.name}@op#{j}" for j, step in steps))

    cursor = ReplayCursor(ops)
    counts: Counter = Counter()
    diverged: Optional[rp.Divergence] = None
    try:
        asyncio.run(drive(cursor, steps, counts))
    except rp.Divergence as e:
        diverged = e

    pct = 100.0 * cursor.matched / len(ops)
    print(f"byte-matched: {cursor.matched}/{len(ops)} = {pct:.2f}%  (_bringup x{counts['_bringup']}, "
          f"set_channel x{counts['set_channel']}, inject_frame x{counts['inject_frame']}, close x{counts['close']}, "
          f"tick x{counts['tick']})")
    for waiver, frames in cursor.waived.items():
        if frames:
            print(f"  waived {len(frames)} ops: {waiver.name} [f{frames[0]}-f{frames[-1]}] -- {waiver.reason}")
    print(f"  waived {sum(cursor.tick_waived.values())} ops: {TICK_WAIVER[0]} -- {TICK_WAIVER[1]}")
    for reg, n in sorted(cursor.tick_waived.items()):
        print(f"    0x{reg:04x} x{n}")
    print(f"  waived {cursor.tx_urbs} ops: {TX_URB_WAIVER[0]} -- {TX_URB_WAIVER[1]}")
    print(f"  passed {cursor.port_led_ops}: {PORT_LED_WAIVER[0]} -- {PORT_LED_WAIVER[1]}")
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
    print(f"PASS: {pct:.2f}% byte-matched")
    return 0


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    return run(args[0] if args else None, verbose="--verbose" in sys.argv)


if __name__ == "__main__":
    raise SystemExit(main())
