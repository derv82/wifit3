"""Auth + Assoc against nearby APs, every frame sent and received logged to station.log; one line per AP
with the Auth / Assoc Reqs sent, the replies and M1s heard, and the AP's deauths. Run before and after a
change to wlan/station.py and compare.

    uv run python -m scripts.station.assoc --scan aps.csv          # write bssid,channel,ssid, most beacons first
    uv run python -m scripts.station.assoc --scan aps.csv --encryption wpa2
    uv run python -m scripts.station.assoc --aps aps.csv [--card 8822]
    uv run python -m scripts.station.assoc --ssid MyNet
    uv run python -m scripts.station.assoc --bssid 00:11:22:33:44:55
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import logging
from collections import Counter
from dataclasses import dataclass, field
from typing import Optional

from rich.console import Console
from rich.live import Live
from rich.markup import escape
from rich.text import Text

from scripts.dev import select_device
from wifit3.device.manager import wlan_close, wlan_ifaces
from wifit3.dot11 import mac_to_str, str_to_mac
from wifit3.dot11.auth_assoc import status_description
from wifit3.dot11.chan import is_dfs_channel
from wifit3.dot11.deauth import reason_description
from wifit3.dot11.ie import GENERIC_RSN_IE, force_psk_akm
from wifit3.dot11.packet import DeauthPacket, EapolPacket, Packet
from wifit3.dot11.rsn import AKM_PSK
from wifit3.models import AccessPoint
from wifit3.ui.encryption_format import format_encryption_markup
from wifit3.wlan.array import WlanArray
from wifit3.wlan.station import Association, build_client_leaving

logger = logging.getLogger("assoc")

HOP_INTERVAL_SEC = 0.5
BEACON_WAIT_SEC = 1.0
M1_TIMEOUT_SEC = 2.0
LOG_FILE = "station.log"
ENCRYPTION_WIDTH = 12


@dataclass
class AttemptResult:
    association: Association
    m1s_received: int = 0
    # Reason names of the AP's deauths and disassocs, one per frame (retransmissions dropped).
    deauth_reasons: list[str] = field(default_factory=list)


async def scan(array: WlanArray, console: Console, bssid: Optional[str] = None,
               ssid: Optional[str] = None) -> list[AccessPoint]:
    """One sweep of every non-DFS channel, or until ``bssid`` or ``ssid`` is heard; every AP heard, most
    beacons first."""
    channels = [channel for channel in array.supported_channels if not is_dfs_channel(channel)]
    hopped = 0
    with Live(console=console) as live:
        for channel in channels:
            live.update(f" ● ({len(array.access_points)} APs) Hopping to channel [cyan]{channel}[/cyan]...")
            await array.set_channel(channel)
            await asyncio.sleep(HOP_INTERVAL_SEC)
            hopped += 1
            if bssid is not None and bssid in array.access_points:
                break
            if ssid is not None and ssid in [ap.ssid for ap in array.get_access_points()]:
                break
        live.update(f" ● ({len(array.access_points)} APs) Hopped {hopped} channels")
    return sorted(array.get_access_points(), key=lambda ap: ap.beacons, reverse=True)


def skip_reason(ap: Optional[AccessPoint], encryption: str) -> Optional[str]:
    if ap is None:
        return "beacon not seen"
    if is_dfs_channel(ap.channel):
        return f"DFS channel {ap.channel}"
    if not ap.ssid_bytes:
        return "hidden SSID"
    if encryption.lower() not in (ap.encryption or "").lower():
        return f"encryption {ap.encryption}, not {encryption!r}"
    return None


def ap_label(ap: AccessPoint) -> str:
    """SSID, channel, and the Scanner's encryption label."""
    encryption = format_encryption_markup(ap)
    padding = " " * max(0, ENCRYPTION_WIDTH - Text.from_markup(encryption).cell_len)
    return f"[bold]{escape(f'{ap.ssid[:24]:<24}')}[/] [dim]ch {ap.channel:<3}[/] {encryption}{padding}"


def received_markup(text: str, received: int, status: Optional[int] = None) -> str:
    """Green when the AP answered, red when it never did or refused us."""
    if received and not status:
        return f"[green]{text}[/]"
    return f"[red]{text}[/]"


def results_line(ap: AccessPoint, result: AttemptResult) -> str:
    association = result.association
    # Widths fit two-digit counts: "auth(→13 ←31)", "assoc(→39 ←15)", "M1(←12)".
    auth = received_markup(f"auth(→{association.auth_reqs_sent:<2} ←{association.auth_resps_received})".ljust(13),
                           association.auth_resps_received, association.auth_status)
    assoc = received_markup(f"assoc(→{association.assoc_reqs_sent:<2} ←{association.assoc_resps_received})".ljust(14),
                            association.assoc_resps_received, association.assoc_status)
    m1 = received_markup(f"M1(←{result.m1s_received})".ljust(7), result.m1s_received)
    line = f"{ap_label(ap)} {auth}  {assoc}  {m1}"
    errors = []
    if association.auth_status:
        errors.append(f"auth status {association.auth_status}: {status_description(association.auth_status)}")
    if association.assoc_status:
        errors.append(f"assoc status {association.assoc_status}: {status_description(association.assoc_status)}")
    errors += [f"{n} {reason}" for reason, n in Counter(result.deauth_reasons).most_common()]
    if errors:
        line += f" [italic red]({escape(', '.join(errors))})[/]"
    return line


async def attempt(array: WlanArray, ap: AccessPoint) -> AttemptResult:
    """Auth + Assoc, wait for M1, deauth."""
    bssid = str_to_mac(ap.bssid)
    rsn_ie = b""
    if AKM_PSK in ap.akm_suites:
        rsn_ie = force_psk_akm(ap.rsn_ie or GENERIC_RSN_IE, AKM_PSK, pmf_capable=ap.pmf_capable) or GENERIC_RSN_IE
    m1_received = asyncio.Event()
    deauth_seqs: set[int] = set()
    loop = asyncio.get_running_loop()
    lease = array.lease(channel=ap.channel, bssid=bssid)
    async with lease as iface:
        our_mac = lease.active_monitor_mac
        assoc = Association(iface, ap.bssid, ap.ssid_bytes, ap, our_mac=our_mac,
                            assoc_trailer_ies=rsn_ie, beacon_frame=ap.last_beacon_frame)
        result = AttemptResult(assoc)

        def on_rx(pkt: Packet) -> None:
            if pkt.raw[4:10] != our_mac or pkt.raw[10:16] != bssid:
                return
            if isinstance(pkt, EapolPacket) and pkt.msg_num == 1:
                logger.info("<- M1 from %s", ap.bssid)
                result.m1s_received += 1
                loop.call_soon_threadsafe(m1_received.set)
            elif isinstance(pkt, DeauthPacket):
                seq = int.from_bytes(pkt.raw[22:24], "little") >> 4
                if seq not in deauth_seqs:
                    deauth_seqs.add(seq)
                    result.deauth_reasons.append(reason_description(pkt.reason))

        logger.info("== %s (ch %d) as %s", ap.ssid, ap.channel, mac_to_str(our_mac))
        iface.register_rx_callback(on_rx)
        assoc.start()
        try:
            await assoc.associate()
            try:
                await asyncio.wait_for(m1_received.wait(), M1_TIMEOUT_SEC)
            except asyncio.TimeoutError:
                logger.info("no M1 after %.1f s", M1_TIMEOUT_SEC)
            logger.info("-> Deauth (reason 3) to %s", ap.bssid)
            await iface.send_no_wait(build_client_leaving(bssid, our_mac))
        finally:
            assoc.stop()
            iface.unregister_rx_callback(on_rx)
    return result


async def run(array: WlanArray, args: argparse.Namespace, console: Console) -> int:
    if args.scan:
        console.print(f" ● Scanning APs and saving to [cyan]{escape(args.scan)}[/cyan]")
        aps = [ap for ap in await scan(array, console) if skip_reason(ap, args.encryption) is None]
        with open(args.scan, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            for ap in aps:
                writer.writerow([ap.bssid, ap.channel, ap.ssid])
        console.print(f" ● {len(aps)} APs written to [cyan]{escape(args.scan)}[/cyan]")
        return 0

    candidates: list[tuple[str, str, Optional[AccessPoint]]] = []   # (ssid, bssid, ap)
    if args.aps:
        with open(args.aps, newline="", encoding="utf-8") as f:
            rows = [row for row in csv.reader(f) if row]
        with Live(console=console) as live:
            for n, (bssid, channel, ssid) in enumerate(rows, 1):
                bssid = bssid.lower()
                live.update(f" ● ({n}/{len(rows)}) Listening on channel [cyan]{channel}[/cyan] "
                            f"for [bold cyan]{escape(ssid)}[/bold cyan]")
                await array.set_channel(int(channel))
                await array.wait_until(lambda: bssid in array.access_points, BEACON_WAIT_SEC)
                candidates.append((ssid, bssid, array.access_points.get(bssid)))
    else:
        console.print(" ● Scanning APs")
        aps = await scan(array, console, args.bssid.lower() if args.bssid else None, args.ssid)
        if args.bssid:
            ap = array.access_points.get(args.bssid.lower())
            ssid = ""
            if ap is not None and ap.ssid:
                ssid = ap.ssid
            candidates.append((ssid, args.bssid.lower(), ap))
        else:
            candidates = [(ap.ssid, ap.bssid, ap) for ap in aps if ap.ssid == args.ssid]
            if not candidates:
                console.print(f" [red]●[/] no AP named {escape(args.ssid)} heard")
                return 1

    targets: list[AccessPoint] = []
    for ssid, bssid, ap in candidates:
        reason = skip_reason(ap, args.encryption)
        if reason is None:
            targets.append(ap)
        else:
            console.print(f" [red]●[/] [dark_orange bold]{escape(ssid)}[/] [dim]({bssid})[/dim] "
                          f"[italic dark_orange]{escape(reason)}, skipping[/]")

    console.print(f" ● frames logged to [cyan]{LOG_FILE}[/cyan]")
    for ap in targets:
        with Live(f"{ap_label(ap)} Auth/assoc...", console=console, transient=True):
            result = await attempt(array, ap)
        console.print(results_line(ap, result))
    return 0


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--scan", metavar="CSV", help="write the APs heard to this file and exit")
    target.add_argument("--aps", metavar="CSV", help="auth/assoc every AP in this file (from --scan)")
    target.add_argument("--ssid", help="auth/assoc the APs with this SSID, on the first channel it is heard on")
    target.add_argument("--bssid", help="auth/assoc this AP")
    parser.add_argument("--encryption", default="",
                        help="only APs whose encryption contains this, e.g. wpa2, psk, open, wep")
    parser.add_argument("--card", default="", help="device name substring, e.g. 8822")
    args = parser.parse_args()
    logging.basicConfig(filename=LOG_FILE, filemode="w", level=logging.WARNING, datefmt="%H:%M:%S",
                        format="%(asctime)s.%(msecs)03d %(message)s")
    logging.getLogger("wifit3.wlan.station").setLevel(logging.INFO)
    logger.setLevel(logging.INFO)
    console = Console(highlight=False)

    ifaces = wlan_ifaces()
    iface = select_device(ifaces, args.card, log=print)
    if iface is None:
        await wlan_close(ifaces)
        return 1
    console.print(f" ● device: {escape(iface.description)}")
    try:
        if not await iface.connect():
            await wlan_close(ifaces)
            return 1
    except Exception as exc:
        console.print(f" [red]●[/] bring-up failed: {escape(str(exc))}")
        await wlan_close(ifaces)
        return 1
    array = WlanArray()
    array.attach(iface)
    try:
        return await run(array, args, console)
    finally:
        await wlan_close(ifaces)


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except KeyboardInterrupt:
        print("\n ● interrupted")
        raise SystemExit(130)
