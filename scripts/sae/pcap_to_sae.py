"""Write one captures/*.sae file per AP group-19 SAE Commit in a pcap.

SSID and channel come from the capture's own beacons. Pass --elicited for a pcap recorded by a
Commit probe rather than a passive dump."""
import argparse
from pathlib import Path

from wifit3.dot11.mac import mac_to_str
from wifit3.dot11.sae import parse_sae_commit
from wifit3.persist.pcap import read_access_points, read_pcap
from wifit3.persist.sae_capture import SaeCapture, save_sae_capture


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap")
    parser.add_argument("--bssid", help="only this AP's commits")
    parser.add_argument("--elicited", action="store_true",
                        help="the commits answer a probe we sent, not a passive capture")
    args = parser.parse_args()

    path = Path(args.pcap)
    frames = list(read_pcap(path))
    access_points = {ap.bssid: ap for ap in read_access_points(path.name, frames)}
    if not access_points:
        print(f"[-] no beacons in {path.name}: no SSID or channel to attach")
        return
    wanted = args.bssid.lower() if args.bssid else None

    saved = 0
    for raw, timestamp in frames:
        commit = parse_sae_commit(raw)
        if commit is None:
            continue
        bssid = mac_to_str(commit.sender)
        ap = access_points.get(bssid)
        if ap is None or (wanted is not None and bssid != wanted):
            continue                      # a station's own commit, or another AP
        result = save_sae_capture(SaeCapture(
            bssid=bssid, ssid=ap.ssid, ssid_bytes=ap.ssid_bytes,
            client_mac=mac_to_str(commit.receiver), channel=ap.channel,
            status=commit.status, group=commit.group, captured_at=int(timestamp),
            elicited=args.elicited, scalar=commit.scalar,
            element_x=commit.element_x, element_y=commit.element_y))
        saved += 1
        print(f"[{'+' if result.was_new else '='}] status {commit.status} {ap.ssid} "
              f"{bssid} -> {result.path.name}")
    print(f"[*] {saved} AP commit(s) from {path.name}")


if __name__ == "__main__":
    main()
