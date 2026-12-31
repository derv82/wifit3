"""Passive capture to a pcap: every frame heard on one channel, or only frames to/from --bssid."""
import argparse
import asyncio
import logging
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "src"))

from wifit3.device.manager import wlan_ifaces
from wifit3.dot11.mac import str_to_mac
from wifit3.persist.pcap.writer import write_pcap


async def main(args) -> None:
    logging.basicConfig(level=logging.DEBUG if args.debug else logging.ERROR)
    ifaces = [i for i in wlan_ifaces() if args.card.lower() in (i.description or "").lower()
              and args.channel in i.driver.SUPPORTED_CHANNELS]
    if not ifaces:
        print(f"[-] no '{args.card}' card that supports channel {args.channel}")
        return
    iface = ifaces[0]
    if not await iface.connect():
        print("[-] connect failed")
        return
    await iface.set_channel(args.channel)
    bssid = str_to_mac(args.bssid) if args.bssid else None
    records = []

    def on_frame(pkt) -> None:
        if bssid is None or bssid in (pkt.raw[4:10], pkt.raw[10:16], pkt.raw[16:22]):
            records.append((pkt.raw, time.time()))

    iface.register_rx_callback(on_frame)
    print(f"[*] {iface.description}, channel {args.channel}. Ctrl+C to stop and write {args.pcap}")
    try:
        while True:
            print(f"\rCapturing... (Frames: {len(records)})", end="", flush=True)
            await asyncio.sleep(0.5)
    finally:
        print()
        await iface.close()
        count = write_pcap(Path(args.pcap), records)
        print(f"[+] {count} frames -> {args.pcap}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Passive capture to a pcap")
    p.add_argument("--card", required=True, help="substring of the adapter name, e.g. 7925")
    p.add_argument("--channel", type=int, required=True)
    p.add_argument("--bssid", default="", help="keep only frames to/from this BSSID")
    p.add_argument("--debug", action="store_true")
    p.add_argument("pcap")
    try:
        asyncio.run(main(p.parse_args()))
    except KeyboardInterrupt:
        pass
