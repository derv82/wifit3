"""RT2870 (RT2872/RF2750, ALFA AWUS051NH v1) hardware test, driving RT2870Driver directly.

  1. finds the card (any rt2870 SUPPORTED_IDS VID:PID) and runs connect(): cold bring-up, or a
     warm reattach when a previous run left the chip up
  2. RX on 2.4 GHz and 5 GHz channels: frames, beacons, APs seen, strongest RSSI
  3. with --bssid/--channel: an aireplay-style injection test against YOUR AP: directed probe
     requests from the card's MAC, counting the AP's hardware ACKs and probe responses

The default run transmits nothing. Exit 0 on a clean bring-up, 1 on a hard failure.

    uv run python scripts/chips/rt2870/test_hw.py
    uv run python scripts/chips/rt2870/test_hw.py --bssid AA:BB:CC:DD:EE:FF --channel 1
    uv run python scripts/chips/rt2870/test_hw.py --bssid AA:BB:CC:DD:EE:FF --channel 1 --active-monitor
    uv run python scripts/chips/rt2870/test_hw.py --channels 1,6,11,36,112 --dwell 5 --debug

Run it twice in a row to exercise the warm reattach. BSSIDs stay on your terminal; never commit them.
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src"))

import usb.core  # noqa: E402

from wifit3.chips import rt2870  # noqa: E402
from wifit3.chips.rt2870 import eeprom, mac  # noqa: E402
from wifit3.chips.rt2870.driver import RT2870Driver  # noqa: E402
from wifit3.device.backend import usb_backend  # noqa: E402

CONNECT_TIMEOUT = 60
TUNE_TIMEOUT = 5


def _fail(msg: str) -> None:
    print(f"[FAIL] {msg}")
    sys.exit(1)


def _mac(s: str) -> bytes:
    b = bytes(int(x, 16) for x in s.replace("-", ":").split(":"))
    if len(b) != 6:
        raise argparse.ArgumentTypeError(f"not a MAC: {s}")
    return b


def _probe_request(src: bytes, bssid: bytes) -> bytes:
    """Directed probe request (aireplay --test): FC=0x40, addr1=addr3=AP, wildcard SSID, 1/2/5.5/11 Mbps."""
    return (b"\x40\x00\x00\x00" + bssid + src + bssid + b"\x00\x00"
            + b"\x00\x00" + b"\x01\x04\x02\x04\x0b\x16")


async def _listen(driver: RT2870Driver, seconds: float) -> list:
    frames: list = []
    driver.register_rx_callback(frames.append)
    await asyncio.sleep(seconds)
    driver.register_rx_callback(lambda _f: None)
    return frames


def _summary(frames: list) -> str:
    beacons = [f for f in frames if f.type == "beacon"]
    aps = {f.bssid for f in beacons}
    best = max((f.rssi for f in beacons), default=None)
    kinds = Counter(f.type for f in frames).most_common(4)
    return (f"{len(frames)} frames ({', '.join(f'{k}={n}' for k, n in kinds)}), "
            f"{len(beacons)} beacons, {len(aps)} APs, best beacon RSSI {best} dBm")


async def _injection_test(driver: RT2870Driver, bssid: bytes, channel: int, count: int,
                          active_monitor: bool) -> bool:
    am = "on" if active_monitor else "off"
    print(f"\n--- injection test: {count} directed probe requests on CH{channel}, active monitor {am} ---")
    await driver.set_channel(channel)
    me = bytes.fromhex(driver.mac_address.replace(":", ""))
    if active_monitor:
        await driver.enter_active_monitor(me)
    frames: list = []
    driver.register_rx_callback(frames.append)
    await driver.enable_rx_acks()
    for _ in range(count):
        await driver.inject_frame(_probe_request(me, bssid))
        await asyncio.sleep(0.05)
    await asyncio.sleep(0.5)
    acks = driver.acks_seen(me)
    await driver.disable_rx_acks()
    if active_monitor:
        await driver.exit_active_monitor()
        regs = mac.read_mac_address_regs(driver.transport)
        print(f"  after exit_active_monitor: MAC_ADDR_DW0/1 = {regs.hex(' ')}")
    want = driver.mac_address.lower()
    responses = [f for f in frames if f.type == "probe_resp" and f.dest.lower() == want]
    unique = {f.raw[22:24] for f in responses}           # the AP's retransmissions share a seqctl
    beacons = sum(1 for f in frames if f.type == "beacon" and f.bssid.lower() == bssid.hex(":"))
    print(f"  AP beacons heard: {beacons}")
    print(f"  ACK frames to {want}: {acks} (the chip retries each frame until it sees an ACK as its own, "
          f"up to its retry limit; with active monitor off it never does)")
    print(f"  probe responses to us: {len(unique)} distinct, {len(responses)} with the AP's retransmissions")
    return acks > 0 or bool(responses)


async def main(args) -> int:
    logging.basicConfig(level=logging.DEBUG if args.debug else logging.INFO,
                        format="%(asctime)s.%(msecs)03d [%(levelname)-5s] %(name)s: %(message)s",
                        datefmt="%H:%M:%S")
    backend = usb_backend()
    dev = did = None
    for d in rt2870.SUPPORTED_IDS:
        dev = backend.find(d.vid, d.pid)
        if dev is not None:
            did = d
            break
    if dev is None:
        _fail("no RT2870 card found (" + ", ".join(f"{d.vid:04x}:{d.pid:04x}" for d in rt2870.SUPPORTED_IDS) + ")")
    print(f"[PASS] found {did.vid:04x}:{did.pid:04x} at bus {dev.bus} address {dev.address}")

    driver = RT2870Driver.from_usb_device(dev, did)
    start = time.monotonic()
    try:
        await asyncio.wait_for(driver.connect(lambda p, m: print(f"  [{p * 100:5.1f}%] {m}")),
                               timeout=CONNECT_TIMEOUT)
    except Exception as e:  # noqa: BLE001
        _fail(f"connect() raised {type(e).__name__}: {e}")
    ev = driver._eeprom
    print(f"[PASS] connect() in {time.monotonic() - start:.1f}s, {'warm' if driver.is_warm else 'cold'}: "
          f"MAC {driver.mac_address}, chip 0x{driver._chip.rt:04x} rev 0x{driver._chip.rev:04x}, "
          f"{eeprom.rf_name(ev.rf)} {ev.tx_chain_num}T{ev.rx_chain_num}R")

    regs = mac.read_mac_address_regs(driver.transport)
    print(f"  MAC_ADDR_DW0/1 = {regs.hex(' ')} (self-MAC {regs[:6].hex(':')}, "
          f"UNICAST_TO_ME_MASK 0x{regs[6]:02x})")

    ok = True
    try:
        for ch in [int(c) for c in args.channels.split(",")]:
            try:
                await asyncio.wait_for(driver.set_channel(ch), timeout=TUNE_TIMEOUT)
            except Exception as e:  # noqa: BLE001
                print(f"[FAIL] set_channel({ch}) raised {type(e).__name__}: {e}")
                ok = False
                continue
            frames = await _listen(driver, args.dwell)
            print(f"  CH{ch:<3} {_summary(frames)}")
        if args.bssid:
            if not await _injection_test(driver, args.bssid, args.channel, args.count, args.active_monitor):
                print("[FAIL] injection test: no ACK and no probe response")
                ok = False
    except usb.core.USBError as e:
        _fail(f"USB error: {e}")
    finally:
        await driver.close()
    print("\n[PASS] done" if ok else "\n[FAIL] see above")
    return 0 if ok else 1


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--channels", default="1,6,11,36,44,112,149", help="RX channels (comma-separated)")
    p.add_argument("--dwell", type=float, default=3.0, help="seconds per RX channel")
    p.add_argument("--bssid", type=_mac, help="YOUR AP's BSSID for the injection test (transmits)")
    p.add_argument("--channel", type=int, default=1, help="the AP's channel for the injection test")
    p.add_argument("--count", type=int, default=30, help="probe requests to send")
    p.add_argument("--active-monitor", action="store_true",
                   help="program the card's MAC for the test so the chip ACKs and stops retrying")
    p.add_argument("--debug", action="store_true")
    raise SystemExit(asyncio.run(main(p.parse_args())))
