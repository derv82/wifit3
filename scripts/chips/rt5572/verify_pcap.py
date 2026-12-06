"""Replay the rt5572 driver against captures of the Linux rt2800usb driver on an RT5592 card.

One ReplayDevice cursor; each main.log step drives the driver entry point it implies:
plug-in -> RT5572Driver.connect() minus the USB claim; ``iw set channel N`` -> mac80211's
two tunes, set_channel(1) + set_channel(N); each captured bulk-OUT URB of a step ->
_inject_frame() of its 802.11 frame, byte-diffed; rmmod -> close(), where the walk ends
(the driver restart after it is not modelled). Exit 0 only if every op up to there matched
or was absorbed by a named waiver.

    uv run python scripts/chips/rt5572/verify_pcap.py <capture dir | capture-N.pcap>
"""
from __future__ import annotations

import asyncio
import bisect
import logging
import re
import sys
import time
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO / "scripts" / "porting"))

import rt2x00_pcap_replay as rp
from pcap_slicer import parse_log
from wifit3.chips.rt5572 import constants as C
from wifit3.chips.rt5572 import driver as driver_module
from wifit3.chips.rt5572.driver import RT5572Driver

PLUG_IN = "<hardware_plugin_and_initialization>"
SET_CHANNEL = re.compile(r"\biw dev \S+ set channel (\d+)$")
RMMOD = re.compile(r"\brmmod\b")
# Steps whose kernel work connect() already does (ifup + monitor entry) or that only TX.
NO_DRIVER_CALL = re.compile(r"\bip link set \S+ (down|up)$|\biw dev \S+ set type monitor$"
                            r"|\bairmon-ng start\b|\baireplay-ng\b")

# mac80211 dflt_chandef: first channel of the first band (mac80211 main.c:1248-1269).
MAC80211_DEFAULT_CHANNEL = 1
WAIVERS = (rp.TX_STATUS_READ,)
CONNECT_TUNE_WAIVER = (
    "connect() ends tuned to channel 1",
    "wont-fix.md. The kernel's ifup tunes nothing (hw.conf.chandef is already dflt_chandef, "
    "mac80211 main.c:1269); its first tune is the first iw set channel's release to "
    "dflt_chandef (main.c:126-150). connect()'s hop_channel(1) is byte-diffed against that "
    "tune, so that step drives set_channel(N) only.")
INJECTOR_NOACK_WAIVER = (
    "TXWI ACK of an injector NOACK frame",
    "wont-fix.md \"No per-frame no-ACK\". The injector's radiotap TX_FLAGS NOACK sets "
    "IEEE80211_TX_CTL_NO_ACK (mac80211 tx.c:2157-2158), so the C leaves ENTRY_TXD_ACK clear "
    "(rt2x00queue.c:406-407) and writes TXWI_W1_ACK 0 (rt2800lib.c:828-829); the port sets ACK "
    "for a unicast addr1. Accepted only as that bit: wire ACK 0, port ACK 1, unicast addr1.")


def _absorb(ops: list[dict], i: int) -> tuple[str, int] | None:
    for w in WAIVERS:
        n = w.match(ops, i)
        if n:
            return w.name, n
    return None


class _RxReaderStub:
    """The RX reader thread would race the cursor; captured bulk-IN is not served to it."""

    def __init__(self, *args, **kwargs):
        pass

    def start(self) -> None:
        pass

    async def stop(self) -> None:
        pass

    def pause(self) -> bool:
        return False

    def resume(self) -> None:
        pass


def _captured_mpdu(urb: dict) -> bytes:
    """The 802.11 frame in a captured TX URB: TXINFO pkt_len minus the padded MPDU is the TXWI."""
    d = urb["data"]
    pkt_len = int.from_bytes(d[0:4], "little") & C.TXINFO_W0_USB_DMA_TX_PKT_LEN
    mpdu_len = (int.from_bytes(d[8:12], "little") & C.TXWI_W1_MPDU_TOTAL_BYTE_COUNT) >> 16
    start = 4 + pkt_len - ((mpdu_len + 3) & ~3)
    return d[start:start + mpdu_len]


class _ReplayDevice(rp.ReplayDevice):
    """Clears the port's TXWI_W1_ACK where INJECTOR_NOACK_WAIVER applies, then byte-diffs."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.injector_noack_waived = 0

    def write(self, endpoint, data, timeout=None):
        payload = bytes(data)
        if self.divergence is None and self.tx_i < len(self.tx_urbs):
            urb = self.tx_urbs[self.tx_i]
            port_w1 = int.from_bytes(payload[8:12], "little")
            wire_w1 = int.from_bytes(urb["data"][8:12], "little")
            addr1 = _captured_mpdu(urb)[4:10]
            if (port_w1 & C.TXWI_W1_ACK and not wire_w1 & C.TXWI_W1_ACK
                    and len(addr1) == 6 and not addr1[0] & 0x01):
                payload = (payload[:8] + (port_w1 & ~C.TXWI_W1_ACK).to_bytes(4, "little")
                           + payload[12:])
                self.injector_noack_waived += 1
        return super().write(endpoint, payload, timeout)


class Walk:
    def __init__(self, dev: rp.ReplayDevice):
        self.dev = dev
        self.driver: RT5572Driver | None = None
        self.steps_done = 0
        self.monitor_channel = MAC80211_DEFAULT_CHANNEL
        self.connect_tune_unclaimed = False
        self.connect_tune_waived = 0
        self.rejected: list[int] = []


async def _run_step(w: Walk, cmd: str, urbs: list[dict]) -> bool:
    """Drive the driver call ``cmd`` implies, then inject the step's TX URBs. False on rmmod."""
    tune = SET_CHANNEL.search(cmd)
    if cmd == PLUG_IN:
        w.driver = RT5572Driver(w.dev)
        w.driver._claim = lambda: None
        await w.driver.connect()
        w.driver._link_tuner_task.cancel()          # periodic work off its timer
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
        return False
    elif not NO_DRIVER_CALL.search(cmd):
        raise LookupError(f"no driver call for main.log step: {cmd}")
    for urb in urbs:
        await w.driver._inject_frame(_captured_mpdu(urb))
    return True


async def _walk(w: Walk, steps: list[dict], urbs_per_step: list[list[dict]]) -> None:
    for step, urbs in zip(steps, urbs_per_step):
        more = await _run_step(w, step["cmd"], urbs)
        w.dev.drain()
        if w.dev.divergence is not None:            # raised inside the driver and swallowed there
            raise w.dev.divergence
        w.steps_done += 1
        if not more:
            return


def _verify(pcap: Path) -> int:
    log_dir = pcap.parent / f"{pcap.stem}_logs"
    if not (log_dir / "main.log").is_file():
        print(f"FAIL: no {log_dir / 'main.log'}")
        return 1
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

    def step_of(frame: int) -> str:
        k = bisect.bisect_right(starts, frame) - 1
        return f"step {k + 1} '{steps[k]['cmd']}'" if k >= 0 else "before the first step"

    bulk_eps = {int(r[0], 0) for r in rp._tshark(
        pcap, f"usb.device_address=={card} && usb.transfer_type==0x03", ["usb.endpoint_address"])}
    dev = _ReplayDevice(ops, absorb=_absorb, tx_urbs=tx_urbs)
    dev.get_active_configuration = lambda: {(0, 0): [
        SimpleNamespace(bEndpointAddress=ep, bmAttributes=0x02) for ep in sorted(bulk_eps)]}
    w = Walk(dev)
    real_rx_reader = driver_module.RxReaderThread
    driver_module.RxReaderThread = _RxReaderStub
    error = None
    try:
        asyncio.run(_walk(w, steps, urbs_per_step))
    except rp.Divergence:
        pass
    except Exception as e:  # noqa: BLE001 -- a port exception ends the walk; reported below
        error = e
    finally:
        driver_module.RxReaderThread = real_rx_reader

    rmmod = next((k for k, s in enumerate(steps) if RMMOD.search(s["cmd"])), None)
    end_frame = ends[rmmod] if rmmod is not None else nums[-1] + 1
    end_op = next((i for i, o in enumerate(ops) if o["frame"] >= end_frame), len(ops))
    end_tx = sum(1 for u in tx_urbs if u["frame"] < end_frame)
    complete = (error is None and dev.divergence is None and dev.i == end_op
                and dev.tx_i == end_tx)
    if not complete:
        driving = steps[w.steps_done]["cmd"] if w.steps_done < len(steps) else "after the last step"
        print(f"\nFRONTIER at op {dev.i}, TX URB {dev.tx_i}, driving step "
              f"{w.steps_done + 1}/{len(steps)} '{driving}'")
        if dev.divergence is not None:
            print(f"  {dev.divergence}")
        elif error is not None:
            print(f"  {type(error).__name__}: {error}")
        else:
            print(f"  capture ops the driver did not emit, before op {end_op}")
        if dev.i < len(ops):
            print(f"  capture op: {rp.ReplayDevice._fmt(ops[dev.i])}, {step_of(ops[dev.i]['frame'])}")

    waived = sum(dev.waived_ops.values())
    print(f"\nops: {dev.matched} matched by the driver, {waived} waived, {end_op - dev.i} not "
          f"reached, of {end_op} up to the walk's end; {len(ops) - end_op} after it not replayed")
    print(f"TX URBs: {dev.tx_i} rebuilt byte-identical, {end_tx - dev.tx_i} not reached, of "
          f"{end_tx}; {len(tx_urbs) - end_tx} after the walk's end not replayed")
    if rmmod is not None:
        print(f"walk ends at step {rmmod + 1} '{steps[rmmod]['cmd']}' (op {end_op}); "
              "the driver restart after it is not modelled")
    print(f"steps driven: {w.steps_done}/{len(steps)}; iw channels rejected: {w.rejected or 'none'}")
    print("waivers:")
    for wv in WAIVERS:
        print(f"  {wv.name}: {dev.waived_hits[wv.name]} hits, {dev.waived_ops[wv.name]} ops. "
              f"{wv.reason}")
    print(f"  {CONNECT_TUNE_WAIVER[0]}: {w.connect_tune_waived}. {CONNECT_TUNE_WAIVER[1]}")
    print(f"  {INJECTOR_NOACK_WAIVER[0]}: {dev.injector_noack_waived} TX URBs. "
          f"{INJECTOR_NOACK_WAIVER[1]}")
    if not audit_ok:
        print("FAIL: the coverage audit found a blind spot")
        return 1
    if not complete:
        print("FAIL")
        return 1
    print("PASS")
    return 0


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
        return max(_verify(p) for p in pcaps)
    finally:
        time.sleep = real_sleep


def main() -> int:
    return run(sys.argv[1] if len(sys.argv) > 1 else None)


if __name__ == "__main__":
    raise SystemExit(main())
