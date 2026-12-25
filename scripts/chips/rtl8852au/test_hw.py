"""Live RTL8852AU test: connect(), then beacons per second of reference APs after scan and calibrated tunes.

connect() and every calibrated tune send 20 calibration packets (rtw8852a_rfk.c _tssi_pre_tx) on the tuned channel;
scan tunes send nothing. Calibrated tunes go only to the reference APs' channels. Prints counts, never addresses.

    uv run python scripts/chips/rtl8852au/test_hw.py --ref-2g <SSID> --ref-5g <SSID> [--channels-5g 149 157]
"""
import argparse
import asyncio
import logging
import statistics
import sys
import time
from collections import Counter, defaultdict

from wifit3.chips.rtl8852au import SUPPORTED_IDS
from wifit3.chips.rtl8852au.driver import RTL8852AUDriver
from wifit3.device.backend import usb_backend


class BeaconCounter:
    def __init__(self):
        self.reset()

    def reset(self):
        self.frames = 0
        self.beacons = Counter()
        self.rssi = defaultdict(list)
        self.bssids = set()

    def on_packet(self, packet):
        self.frames += 1
        if packet.type == "beacon":
            self.bssids.add(packet.bssid)
            self.beacons[packet.ssid] += 1
            self.rssi[packet.ssid].append(packet.rssi)


async def tune_and_count(driver, counter, channel, scan, seconds, ssid):
    start = time.perf_counter()
    await driver.set_channel(channel, scan=scan)
    tune_ms = (time.perf_counter() - start) * 1000
    await count(counter, f"ch {channel:3} {'scan' if scan else 'calibrated':10} tune {tune_ms:6.0f} ms", seconds, ssid)
    return counter.beacons[ssid]


async def count(counter, label, seconds, ssid):
    counter.reset()
    await asyncio.sleep(seconds)
    rssi = f"{statistics.median(counter.rssi[ssid]):.0f} dBm" if counter.rssi[ssid] else "-"
    print(f"{label} | frames/s {counter.frames / seconds:7.1f} | APs {len(counter.bssids):3} | "
          f"{ssid}: {counter.beacons[ssid] / seconds:5.1f} beacons/s, {rssi}", flush=True)


async def main(args):
    devices = [(dev, entry) for entry in SUPPORTED_IDS
               for dev in usb_backend().find_all(entry.vid, entry.pid)]
    if not devices:
        sys.exit("no RTL8852AU found")
    driver = RTL8852AUDriver.from_usb_device(*devices[0])
    counter = BeaconCounter()
    driver.register_rx_callback(counter.on_packet)
    driver.register_disconnect_callback(lambda e: print(f"DISCONNECTED: {e!r}", flush=True))

    start = time.perf_counter()
    await driver.connect(progress_cb=lambda pct, msg: print(f"  [{pct * 100:3.0f}%] {msg}", flush=True))
    print(f"connect() took {time.perf_counter() - start:.1f} s", flush=True)
    try:
        await count(counter, "ch   1 after connect()          ", args.seconds, args.ref_2g)
        found = {channel: await tune_and_count(driver, counter, channel, True, 3, args.ref_5g)
                 for channel in args.channels_5g}
        channel_5g = max(found, key=found.get)
        if not found[channel_5g]:
            print(f"{args.ref_5g} not heard on {args.channels_5g}: no calibrated 5 GHz tune")
            return
        for channel, scan, ssid in (
            (channel_5g, True, args.ref_5g),        # 5 GHz on the 2.4 GHz calibration
            (channel_5g, False, args.ref_5g),
            (1, True, args.ref_2g),                 # 2.4 GHz on the 5 GHz calibration
            (1, False, args.ref_2g),
            (36, True, args.ref_5g),
            (channel_5g, False, args.ref_5g),       # 5 GHz to 5 GHz
        ):
            await tune_and_count(driver, counter, channel, scan, args.seconds, ssid)
    finally:
        await driver.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ref-2g", required=True, help="SSID of the reference AP on channel 1")
    parser.add_argument("--ref-5g", required=True, help="SSID of the 5 GHz reference AP")
    parser.add_argument("--channels-5g", type=int, nargs="+", default=[149, 157])
    parser.add_argument("--seconds", type=int, default=10)
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()
    logging.basicConfig(level=logging.DEBUG if args.debug else logging.INFO,
                        format="%(asctime)s.%(msecs)03d %(levelname)-5s %(name)s: %(message)s", datefmt="%H:%M:%S")
    asyncio.run(main(args))
