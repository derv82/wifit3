"""Send one group-19 SAE Commit (status 0 = hunting-and-pecking, 126 = hash-to-element) from a
throwaway MAC, record the AP's answer to a pcap, then deauth our own session. No Confirm, no
association. An anti-clogging token request (status 76) gets one resend carrying the token."""
import argparse
import asyncio
import os
import struct
import time
from pathlib import Path
from typing import Optional

from wifit3.crack import sae
from wifit3.device.manager import wlan_ifaces
from wifit3.dot11.auth_assoc import status_description
from wifit3.dot11.deauth import build_deauth
from wifit3.dot11.mac import mac_header, mac_to_str, str_to_mac
from wifit3.dot11.sae import (AUTH_ALGORITHM_SAE, GROUP_P256, SAE_COMMIT,
                              STATUS_SAE_HASH_TO_ELEMENT, parse_sae_commit)
from wifit3.persist.pcap import write_pcap

STATUS_UNSPECIFIED_FAILURE = 1
STATUS_ANTI_CLOGGING_TOKEN_REQUIRED = 76
STATUS_FINITE_CYCLIC_GROUP_UNSUPPORTED = 77
ELEMENT_ID_EXTENSION = 255
EXTENSION_ID_ANTI_CLOGGING_TOKEN = 93
REASON_LEAVING = 3
REPLY_TIMEOUT = 2.0
CONFIRM_WAIT = 1.0


def random_element() -> tuple[int, int]:
    while True:
        x = int.from_bytes(os.urandom(32), "big") % sae.PRIME
        y_squared = sae.curve_y_squared(x)
        if sae.is_quadratic_residue(y_squared):
            return x, sae.square_root(y_squared)


def sae_commit(bssid: bytes, station: bytes, status: int, token: bytes) -> bytes:
    """H&P carries the token between group and scalar; H2E carries it in a trailing
    Anti-Clogging Token Container element (802.11-2020 9.4.1.x, hostap sae_write_commit)."""
    scalar = int.from_bytes(os.urandom(32), "big") % (sae.ORDER - 2) + 2
    element_x, element_y = random_element()
    scalar_and_element = (scalar.to_bytes(32, "big") + element_x.to_bytes(32, "big")
                          + element_y.to_bytes(32, "big"))
    frame = (mac_header(b"\xb0\x00", bssid, station, bssid)
             + struct.pack("<HHHH", AUTH_ALGORITHM_SAE, SAE_COMMIT, status, GROUP_P256))
    if not token:
        return frame + scalar_and_element
    if status == STATUS_SAE_HASH_TO_ELEMENT:
        container = bytes([ELEMENT_ID_EXTENSION, len(token) + 1, EXTENSION_ID_ANTI_CLOGGING_TOKEN])
        return frame + scalar_and_element + container + token
    return frame + token + scalar_and_element


def anti_clogging_token(raw: bytes) -> bytes:
    body = raw[32:]                                   # after the fixed fields and the group
    if len(body) >= 3 and body[0] == ELEMENT_ID_EXTENSION and body[2] == EXTENSION_ID_ANTI_CLOGGING_TOKEN:
        return body[3:2 + body[1]]
    return body


def commit_reply(records: list, start: int, bssid: bytes, station: bytes) -> Optional[bytes]:
    for raw, _ in records[start:]:
        if len(raw) < 30 or raw[0] != 0xB0 or raw[10:16] != bssid or raw[4:10] != station:
            continue
        algorithm, sequence, _ = struct.unpack_from("<HHH", raw, 24)
        if algorithm == AUTH_ALGORITHM_SAE and sequence == SAE_COMMIT:
            return raw
    return None


async def send_and_wait(iface, frame: bytes, records: list, bssid: bytes,
                        station: bytes) -> Optional[bytes]:
    start = len(records)
    await iface.send_no_wait(frame)
    deadline = time.monotonic() + REPLY_TIMEOUT
    while time.monotonic() < deadline:
        reply = commit_reply(records, start, bssid, station)
        if reply is not None:
            return reply
        await asyncio.sleep(0.05)
    return None


def verdict(reply: Optional[bytes]) -> str:
    if reply is None:
        return "[-] no Commit reply from the AP"
    status = struct.unpack_from("<H", reply, 28)[0]
    commit = parse_sae_commit(reply)
    if commit is not None:
        return f"[+] AP Commit, status {commit.status}, group {commit.group}, scalar {commit.scalar:064x}"
    if status == STATUS_ANTI_CLOGGING_TOKEN_REQUIRED:
        return "[-] AP still asks for an anti-clogging token after one resend"
    if status == STATUS_FINITE_CYCLIC_GROUP_UNSUPPORTED:
        return "[-] AP does not support group 19"
    if status == STATUS_UNSPECIFIED_FAILURE:
        return "[-] AP rejected our Commit (status 1, unspecified failure)"
    return f"[-] AP rejected our Commit: status {status} ({status_description(status)})"


async def main(args) -> None:
    bssid = str_to_mac(args.bssid)
    iface = next((i for i in wlan_ifaces() if args.card.lower() in (i.description or "").lower()), None)
    if iface is None or not await iface.connect():
        print(f"[-] no '{args.card}' card, or connect failed")
        return
    await iface.set_channel(args.channel)
    station_text = await iface.set_fake_mac(bssid=args.bssid)
    if station_text is None:
        print("[-] card can't ACK a forged MAC")
        await iface.close()
        return
    station = str_to_mac(station_text)
    records = []

    def on_frame(pkt) -> None:
        if bssid in (pkt.raw[4:10], pkt.raw[10:16], pkt.raw[16:22]):
            records.append((pkt.raw, time.time()))

    iface.register_rx_callback(on_frame)
    print(f"[*] Commit {station_text} -> {args.bssid}, status {args.status}, group 19")
    reply = await send_and_wait(iface, sae_commit(bssid, station, args.status, b""), records, bssid, station)
    if reply is not None and struct.unpack_from("<H", reply, 28)[0] == STATUS_ANTI_CLOGGING_TOKEN_REQUIRED:
        token = anti_clogging_token(reply)
        print(f"[*] anti-clogging token ({len(token)} bytes), resending once")
        reply = await send_and_wait(iface, sae_commit(bssid, station, args.status, token),
                                    records, bssid, station)
    await asyncio.sleep(CONFIRM_WAIT)
    await iface.send_no_wait(build_deauth(bssid, station, bssid, REASON_LEAVING))
    await asyncio.sleep(0.5)
    await iface.clear_fake_mac()
    await iface.close()

    for raw, _ in records:
        if len(raw) < 30 or raw[0] != 0xB0 or raw[10:16] != bssid or raw[4:10] != station:
            continue
        algorithm, sequence, status = struct.unpack_from("<HHH", raw, 24)
        print(f"    AP auth: algorithm {algorithm} seq {sequence} status {status} ({status_description(status)})")
    print(verdict(reply))
    count = write_pcap(Path(args.pcap), records)
    print(f"[+] {count} frames -> {args.pcap}  (station {mac_to_str(station)})")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="One SAE Commit probe")
    p.add_argument("--card", required=True, help="substring of the adapter name, e.g. 7925")
    p.add_argument("--channel", type=int, required=True)
    p.add_argument("--bssid", required=True)
    p.add_argument("--status", type=int, choices=(0, STATUS_SAE_HASH_TO_ELEMENT), default=0,
                   help="0 = hunting-and-pecking, 126 = hash-to-element")
    p.add_argument("pcap")
    asyncio.run(main(p.parse_args()))
