"""Compare the handshakes and PMKIDs wifit3 saves from a recording with the ones hcxpcapngtool finds in it.

The recording goes through the app's own code: parser, WlanSink, ApWatcher and Vault. What they save lands
in the output folder, as if it were captures/.

    hcxpcapngtool --all --nonce-error-corrections=8 -o hcx.hc22000 recording.pcap
    uv run python scripts/campaigns/hcx_vs_wifit3.py recording.pcap hcx.hc22000 output_folder

Then check that hcxpcapngtool finds the same handshakes in the pcaps wifit3 saved. When the output folder
exists, the recording isn't read again:

    hcxpcapngtool --all --nonce-error-corrections=8 -o pcaps.hc22000 output_folder/*_handshake.pcap
    uv run python scripts/campaigns/hcx_vs_wifit3.py recording.pcap hcx.hc22000 output_folder --pcap-hashlines pcaps.hc22000

To run another version of wifit3, point PYTHONPATH at its src folder.
"""
from __future__ import annotations

import argparse
import mmap
from collections import Counter
from dataclasses import replace
from pathlib import Path
from typing import NamedTuple

import wifit3
from wifit3.crack.hc22000_format import Hc22000Line, read_hc22000
from wifit3.crack.wpa_psk import psk_matches
from wifit3.dot11.packet import EapolPacket
from wifit3.dot11.parser import WlanFrameParser
from wifit3.persist.config import Config
from wifit3.persist.pcap.reader import pcap_frames
from wifit3.persist.vault import Vault
from wifit3.watchers.ap_watcher import ApWatcher
from wifit3.wlan.array import WlanArray
from wifit3.wlan.sink import WlanSink

POLL_INTERVAL_S = 1 / 15            # WifiteApp polls ApWatcher this often
EAPOL_NONCE = slice(34, 98)         # hex digits of the nonce in a hashline's EAPOL field


class Capture(NamedTuple):
    """What a hashline is about: a PMKID, or the two nonces of a handshake."""
    bssid: str
    client_mac: str
    pmkid: str = ""
    anonce: str = ""
    snonce: str = ""


def capture_of(line: Hc22000Line) -> Capture:
    if line.is_pmkid:
        return Capture(line.mac_ap, line.mac_sta, pmkid=line.pmkid_or_mic)
    nonce_in_eapol = line.eapol[EAPOL_NONCE]
    if int(line.message_pair, 16) & 7 in (3, 4):        # the EAPOL frame is the M3: the nonces swap places
        return Capture(line.mac_ap, line.mac_sta, anonce=nonce_in_eapol, snonce=line.anonce)
    return Capture(line.mac_ap, line.mac_sta, anonce=line.anonce, snonce=nonce_in_eapol)


def run_wifit3(recording: Path, output: Path) -> None:
    """Feed every frame to the sink, and poll the watcher POLL_INTERVAL_S after each EAPOL frame."""
    Config.captures_dir = str(output)
    Config.auto_crack = None
    sink = WlanSink()
    array = WlanArray(sink)
    watcher = ApWatcher(Vault())
    poll_at = None
    with recording.open("rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as data:
        for frame, timestamp in pcap_frames(data):
            if poll_at is not None and timestamp >= poll_at:
                watcher.poll(array)
                poll_at = None
            packet = WlanFrameParser.parse_80211_frame(frame, 0)
            if packet is None:
                continue
            sink.update(packet, "recording", timestamp=timestamp)
            if isinstance(packet, EapolPacket) and poll_at is None:
                poll_at = timestamp + POLL_INTERVAL_S
    watcher.poll(array)


def read_captures(paths: list[Path]) -> dict[Capture, list[Hc22000Line]]:
    captures: dict[Capture, list[Hc22000Line]] = {}
    for path in paths:
        for _raw, line in read_hc22000(path):
            captures.setdefault(capture_of(line), []).append(line)
    return captures


def read_passwords(folder: Path) -> set[str]:
    passwords = set()
    for path in [*folder.glob("*_wpa_psk.txt"), *folder.glob("*_wps_p*.txt")]:
        for text in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if text.startswith("PSK: ") and len(text) >= len("PSK: ") + 8:
                passwords.add(text.removeprefix("PSK: "))
    return passwords


def show(title: str, captures: list[Capture], lines: dict[Capture, list[Hc22000Line]], passwords: set[str]) -> None:
    """Prints the captures and whether a saved password cracks any hashline of each."""
    rows = []
    for capture in captures:
        cracks = any(psk_matches(password, line) for password in passwords for line in lines[capture])
        rows.append((capture, lines[capture][0].ssid, "cracks" if cracks else "no saved password cracks it"))
    handshakes = Counter(verdict for capture, _ssid, verdict in rows if not capture.pmkid)
    pmkids = Counter(verdict for capture, _ssid, verdict in rows if capture.pmkid)
    print(f"\n{title}\n  handshakes: {dict(handshakes) or 'none'}\n  PMKIDs:     {dict(pmkids) or 'none'}")
    if title.startswith("Both"):
        return
    for capture, ssid, verdict in sorted(rows):
        if capture.pmkid:
            what = f"PMKID {capture.pmkid[:8]}"
        else:
            what = f"ANonce ..{capture.anonce[-6:]} SNonce ..{capture.snonce[-6:]}"
        pairs = "/".join(sorted({line.message_pair for line in lines[capture]}))
        print(f"    {ssid[:16]:16} client ..{capture.client_mac[-4:]}  {what:36} pair {pairs:12} {verdict}")


def show_line_differences(title: str, ours: dict[Capture, list[Hc22000Line]], theirs: dict[Capture, list[Hc22000Line]]) -> None:
    """For the captures both saved, whether hcxpcapngtool wrote our exact hashline."""
    results: Counter[str] = Counter()
    for capture in ours.keys() & theirs.keys():
        for line in ours[capture]:
            their_pairs = {their.message_pair for their in theirs[capture] if replace(their, message_pair="") == replace(line, message_pair="")}
            if line.message_pair in their_pairs:
                results["identical"] += 1
            elif their_pairs:
                results[f"only the message pair differs: ours '{line.message_pair}', theirs '{'/'.join(sorted(their_pairs))}'"] += 1
            else:
                results[f"DIFFERENT: {line.ssid} client ..{line.mac_sta[-4:]} {line.pmkid_or_mic[:8]}"] += 1
    print(f"\n{title}")
    for result, count in results.most_common():
        print(f"  {count:4} {result}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("recording", type=Path)
    parser.add_argument("hcx_hashlines", type=Path)
    parser.add_argument("output", type=Path, help="folder for what wifit3 saves")
    parser.add_argument("--pcap-hashlines", type=Path, help="what hcxpcapngtool finds in the output folder's pcaps")
    parser.add_argument("--passwords", type=Path, default=Path("captures"), help="folder with *_wpa_psk.txt files")
    args = parser.parse_args()

    if args.output.exists():
        print(f"Using what wifit3 already saved in {args.output}")
    else:
        args.output.mkdir(parents=True)
        print(f"wifit3 from {Path(wifit3.__path__[0])}")
        run_wifit3(args.recording, args.output)
    ours = read_captures(list(args.output.rglob("*.hc22000")))
    theirs = read_captures([args.hcx_hashlines])
    passwords = read_passwords(args.passwords)

    our_anonces = {capture[:4] for capture in ours}
    missing = [capture for capture in theirs if capture not in ours]
    show("Both", [capture for capture in theirs if capture in ours], theirs, passwords)
    show("Only hcxpcapngtool, and we saved nothing with that ANonce or PMKID",
         [capture for capture in missing if capture[:4] not in our_anonces], theirs, passwords)
    show("Only hcxpcapngtool, but we saved the same ANonce with another SNonce",
         [capture for capture in missing if capture[:4] in our_anonces], theirs, passwords)
    show("Only wifit3", [capture for capture in ours if capture not in theirs], ours, passwords)
    show_line_differences("Our hashlines, field by field", ours, theirs)

    if args.pcap_hashlines:
        our_handshakes = {capture: lines for capture, lines in ours.items() if not capture.pmkid}
        in_pcaps = {capture: lines for capture, lines in read_captures([args.pcap_hashlines]).items() if not capture.pmkid}
        show("Our hashline, but no saved pcap has the handshake",
             [capture for capture in our_handshakes if capture not in in_pcaps], ours, passwords)
        show("In a saved pcap, but not in our hashlines",
             [capture for capture in in_pcaps if capture not in our_handshakes], in_pcaps, passwords)
        show_line_differences("Our hashlines against the saved pcaps, field by field", our_handshakes, in_pcaps)


if __name__ == "__main__":
    main()
