"""Replay-diff gate for the rt2870 port (RT2872 + RF2750, 148f:2770) against its rt2800usb capture.

One cursor over the card's vendor control ops. The driver's own ``_bringup()`` and
``set_channel()`` run against a ReplayDevice that answers reads from the capture and diffs every
write; mac80211's asynchronous filter re-applies run the port's ``config_filter``. Every other op
must be consumed by a named, counted waiver, or the walk stops there (the frontier). Then the
captured bulk-OUT URBs are rebuilt by ``tx.rt2x00queue_write_tx_frame`` and the bulk-IN buffers decoded by
``rx.rt2x00lib_rxdone``.

    uv run python scripts/porting/verify_pcap.py rt2870 [capture-1]
"""
from __future__ import annotations

import asyncio
import struct
import sys
import time
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO / "scripts" / "porting"))

import rt2x00_pcap_replay as rp  # noqa: E402
import usb_capture  # noqa: E402

from wifit3.chips.rt2870 import chan, mac, monitor, rx, tx  # noqa: E402
from wifit3.chips.rt2870 import constants as C  # noqa: E402
from wifit3.chips.rt2870 import driver as driver_module  # noqa: E402
from wifit3.chips.rt2870.driver import RT2870Driver  # noqa: E402
from wifit3.chips.rt2870.transport import RT2870Transport  # noqa: E402
from wifit3.dot11.parser import WlanFrameParser  # noqa: E402

CAP_DIR = REPO / "driver_captures" / "captures_rt2800usb"

_TEARDOWN = "airmon-ng stop + rmmod: rt2800usb_disable_radio + MCU sleep/radio-off"
_AIREPLAY_TAIL = "aireplay --test: TX_STA_FIFO polling (TX-status reads of the human-fired TX)"


class _ReplayDev(rp.ReplayDevice):
    bulk_eps: list[int] = []   # the card's bulk endpoints in the capture, set by run()

    def is_kernel_driver_active(self, interface: int) -> bool:
        return False

    def get_active_configuration(self):
        return {(0, 0): [SimpleNamespace(bEndpointAddress=ep, bmAttributes=0x02) for ep in self.bulk_eps]}


class Walk:
    """One cursor over the capture. ``run`` points the driver's transport at a ReplayDevice over
    the remaining ops and runs ``fn``; ``waive`` consumes one op of a named producer."""

    def __init__(self, ops: list[dict]):
        self.ops = ops
        self.i = 0
        self.waived: Counter = Counter()

    def run(self, drv: RT2870Driver, fn, label: str):
        rd = _ReplayDev(self.ops[self.i:])
        drv.transport = RT2870Transport(rd)
        try:
            result = fn()
        except rp.Divergence as e:
            raise rp.Divergence(f"[{label}] op {self.i + rd.i}: {e}") from None
        self.i += rd.i
        return result

    async def arun(self, drv: RT2870Driver, coro_fn, label: str):
        rd = _ReplayDev(self.ops[self.i:])
        drv.transport = RT2870Transport(rd)
        try:
            result = await coro_fn()
        except rp.Divergence as e:
            raise rp.Divergence(f"[{label}] op {self.i + rd.i}: {e}") from None
        self.i += rd.i
        return result

    def peek(self) -> dict | None:
        return self.ops[self.i] if self.i < len(self.ops) else None

    def waive(self, reason: str, n: int = 1) -> None:
        self.waived[reason] += n
        self.i += n


_RF2_MASK = ~(C.RF2_ANTENNA_TX1 | C.RF2_ANTENNA_RX1 | C.RF2_ANTENNA_RX2)
_RF3_MASK = ~(C.RF3_TXPOWER_G | C.RF3_TXPOWER_A_7DBM_BOOST | C.RF3_TXPOWER_A | 0x00000004)
_RF4_MASK = ~(C.RF4_TXPOWER_G | C.RF4_TXPOWER_A_7DBM_BOOST | C.RF4_TXPOWER_A | C.RF4_FREQ_OFFSET
              | C.RF4_HT40)


def _rf_key(rf1: int, rf2: int, rf3: int, rf4: int) -> tuple[int, int, int, int]:
    return rf1, rf2 & _RF2_MASK, rf3 & _RF3_MASK, rf4 & _RF4_MASK


def _peek_channel(ops: list[dict], i: int) -> int | None:
    """The channel a hop targets (airodump/iw's runtime choice): the next config_channel_rf2xxx
    RF_CSR_CFG0 writes rf1..rf4 matched against rf_vals with the per-card bits masked out."""
    words = []
    for o in ops[i:i + 60]:
        if o["dir"] == "OUT" and o["addr"] == C.RF_CSR_CFG0 and o.get("data"):
            words.append(int.from_bytes(o["data"], "little") & C.RF_CSR_CFG0_REG_VALUE_BW)
            if len(words) == 4:
                break
    if len(words) < 4:
        return None
    key = _rf_key(*words)
    matches = [ch for ch, rf in C.rf_vals.items() if _rf_key(*rf) == key]
    if len(matches) != 1:
        raise rp.Divergence(f"rf_vals match {matches} for RF words {[hex(w) for w in words]} at op{i}")
    return matches[0]


def _peek_power_change(ops: list[dict], i: int) -> bool:
    """mac80211 added CONF_CHANGE_POWER to this hop (power_level follows the channel's regulatory
    limit, a runtime input): a second TX_PWR_CFG_0 write before the hop's closing MAC_SYS_CTRL read."""
    writes = 0
    for o in ops[i + 1:i + 400]:
        if o["dir"] == "IN" and o["addr"] == C.MAC_SYS_CTRL:
            break
        if o["dir"] == "OUT" and o["addr"] == C.TX_PWR_CFG_0:
            writes += 1
    return writes == 2


def _is_teardown(ops: list[dict], i: int) -> bool:
    """airmon-ng stop: the RX stop is followed by rt2800_disable_wpdma, not a channel tune."""
    return i + 2 < len(ops) and ops[i + 2]["addr"] == C.WPDMA_GLO_CFG


async def _walk(w: Walk, out: dict) -> dict | None:
    while True:
        drv = RT2870Driver(None)
        out["drv"] = drv
        loop = asyncio.get_running_loop()
        w.run(drv, lambda: drv._bringup(loop), "bringup")
        while w.i < len(w.ops):
            o = w.peek()
            if o["dir"] == "IN" and o["addr"] == C.MAC_SYS_CTRL:
                if _is_teardown(w.ops, w.i):
                    w.run(drv, lambda: mac.stop_queue_rx(drv.transport), "teardown-stop-rx")
                    while w.i < len(w.ops) and w.ops[w.i]["addr"] != C.MAC_CSR0:
                        w.waive(_TEARDOWN)
                    continue
                ch = _peek_channel(w.ops, w.i)
                if ch is not None:
                    if _peek_power_change(w.ops, w.i):
                        drv.power_level = 43 - drv.power_level
                    if ch == drv._channel:   # same channel, new chandef (NO_HT <-> HT20): mac80211 reconfigures it
                        drv._channel = None
                        out["same_ch"] = out.get("same_ch", 0) + 1
                    if ch in drv.SUPPORTED_CHANNELS:
                        await w.arun(drv, lambda ch=ch: drv.set_channel(ch), f"chan{ch}")
                    else:   # an rf_vals row airodump hops but wifit3 never asks for (38, 46, ...)
                        w.run(drv, lambda ch=ch: drv._tune(ch), f"chan{ch} (_tune)")
                        out["off_list"] = out.get("off_list", 0) + 1
                    out.setdefault("tune_at", []).append((w.ops[w.i - 1]["frame"], ch))
                    continue
            if o["dir"] == "IN" and o["addr"] == C.RX_FILTER_CFG:
                w.run(drv, lambda: mac.config_filter(drv.transport, monitor.MONITOR_FILTER,
                                                     monitoring=True), "filter-reapply")
                continue
            if o["addr"] == C.TX_STA_FIFO:
                w.waive(_AIREPLAY_TAIL)
                continue
            break
        frontier = w.peek()
        if frontier is None or not (frontier["dir"] == "IN" and frontier["addr"] == C.MAC_CSR0):
            return frontier
        print(f"  reload at op {w.i} (frame {frontier['frame']}): a new driver instance cold-boots")


# Kernel-bookkeeping TX descriptor fields, masked out of the byte-diff: the USB burst/next-valid
# flags and PACKETID (queue entry indices), and ACK, which mac80211 clears on monitor injection
# and wifit3 sets for unicast so the chip's hardware retry applies.
_TXINFO_KERNEL = C.TXINFO_W0_USB_DMA_TX_BURST | C.TXINFO_W0_USB_DMA_NEXT_VALID | C.TXINFO_W0_SW_USE_LAST_ROUND
_TXWI_W1_KERNEL = C.TXWI_W1_ACK | C.TXWI_W1_PACKETID_QUEUE | C.TXWI_W1_PACKETID_ENTRY


def validate_tx(pcap: Path, dev: int, channel_of_frame) -> tuple[int, int]:
    urbs = rp.extract_bulk_out(pcap, dev)
    bad = 0
    for u in urbs:
        d = u["data"]
        w1 = struct.unpack_from("<I", d, 8)[0]
        mpdu = d[20:20 + C.get_field(w1, C.TXWI_W1_MPDU_TOTAL_BYTE_COUNT)]
        sink = SimpleNamespace(urb=b"")
        sink.write = lambda ep, data, timeout, sink=sink: setattr(sink, "urb", bytes(data))
        tx.rt2x00queue_write_tx_frame(sink, 0, mpdu, bool(mpdu[4] & 1), tx.ieee80211_select_queue_80211(mpdu), 0,
                                      tx.phymode_for(channel_of_frame(u["frame"])))
        ours = bytearray(sink.urb)
        cap = bytearray(d)
        for buf in (ours, cap):
            struct.pack_into("<I", buf, 0, struct.unpack_from("<I", buf, 0)[0] & ~_TXINFO_KERNEL)
            struct.pack_into("<I", buf, 8, struct.unpack_from("<I", buf, 8)[0] & ~_TXWI_W1_KERNEL)
        if ours != cap:
            bad += 1
            if bad <= 3:
                print(f"    TX mismatch @f{u['frame']}: port {bytes(ours[:28]).hex()} != {bytes(cap[:28]).hex()}")
    return len(urbs), bad


def validate_rx(pcap: Path, dev: int, ev, channel_of_frame) -> tuple[int, int, int]:
    rx_urbs = [usb_op for usb_op in usb_capture.pair_submits_with_completions(usb_capture.read_usbmon_records(pcap))
               if usb_op.device_address == dev and usb_op.endpoint == 0x81
               and usb_op.transfer_type == usb_capture.TransferType.BULK and usb_op.data]
    frames = beacons = 0
    t = SimpleNamespace(device_present=True, device_enabled_radio=True)
    for rx_urb in rx_urbs:
        ch = channel_of_frame(rx_urb.frame_number)
        received = rx.rt2x00lib_rxdone(t, rx_urb.data, ev, chan.config_lna_gain(ev, ch), ch <= 14)
        if received is None:
            continue
        mpdu, rxdesc = received
        frames += 1
        if mpdu[0] == 0x80 and WlanFrameParser.parse_80211_frame(mpdu, rxdesc.rssi) is not None:
            beacons += 1
    return len(rx_urbs), frames, beacons


def run(cap: str | None = None) -> int:
    time.sleep = lambda *a, **k: None
    name = Path(cap or "capture-1").stem
    pcap = CAP_DIR / f"{name}.pcap"
    if not pcap.exists():
        print(f"FAIL: no such capture {pcap}")
        return 1

    dev = rp.find_card_device(pcap)
    rp.audit_coverage(pcap, dev)
    full = rp.extract_ops(pcap, dev)
    anchor = next(i for i, o in enumerate(full) if o["dir"] == "IN" and o["addr"] == C.MAC_CSR0)
    ops = full[anchor:]
    csr0 = int.from_bytes(ops[0]["data"], "little")
    print(f"{name}: card=dev{dev}, {len(full)} vendor ops -> walk {len(ops)} "
          f"(silicon=0x{csr0 >> 16:04x} rev=0x{csr0 & 0xFFFF:04x})")

    _ReplayDev.bulk_eps = sorted({record.endpoint for record in usb_capture.read_usbmon_records(pcap)
                                  if record.device_address == dev
                                  and record.transfer_type == usb_capture.TransferType.BULK})
    w = Walk(ops)
    out: dict = {}
    real_rx_reader = driver_module.RxReaderThread
    driver_module.RxReaderThread = rp.RxReaderStub
    try:
        frontier = asyncio.run(_walk(w, out))
    except rp.Divergence as e:
        print(f"\nFAIL (divergence):\n  {e}")
        return 1
    finally:
        driver_module.RxReaderThread = real_rx_reader
    for reason, n in w.waived.most_common():
        print(f"  waived {n:5} ops  — {reason}")
    if frontier is not None:
        print(f"\nFRONTIER: reproduced {w.i} of {len(ops)} ops; first unaccounted op @{w.i} "
              f"= {rp.ReplayDevice._fmt(frontier)} (frame {frontier.get('frame')})")
        return 1
    matched = w.i - sum(w.waived.values())
    print(f"  ops: {len(ops)} total, {matched} matched, {sum(w.waived.values())} waived; "
          f"{len(out.get('tune_at', []))} hops ({out.get('off_list', 0)} off wifit3's channel list, via _tune; {out.get('same_ch', 0)} same-channel chandef re-configs)")

    tunes = out.get("tune_at", [])

    def channel_of_frame(frame: int) -> int:
        ch = 1
        for f, c in tunes:
            if f > frame:
                break
            ch = c
        return ch

    n_tx, bad_tx = validate_tx(pcap, dev, channel_of_frame)
    print(f"  TX: {n_tx - bad_tx}/{n_tx} bulk-OUT URBs rebuilt byte-identical (kernel bookkeeping masked)")
    n_buf, n_frames, n_beacons = validate_rx(pcap, dev, out["drv"]._eeprom, channel_of_frame)
    print(f"  RX: {n_buf} bulk-IN buffers -> {n_frames} frames, {n_beacons} beacons parsed")
    if bad_tx or not n_beacons:
        print("\nFAIL: TX or RX check")
        return 1
    print(f"\nPASS: reproduced {w.i} of {len(ops)} ops — every op matched or explicitly waived.")
    return 0


def main() -> int:
    return run(sys.argv[1] if len(sys.argv) > 1 else None)


if __name__ == "__main__":
    raise SystemExit(main())
