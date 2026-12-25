"""Stand up one FakeAP on one card and report what reached it. The EvilTwin capability test.

No target, no beacon cloning, no punting: the campaign's own FakeAP hosts a BSS built from a
BssConfig, so whatever this script proves, the campaign inherits. Pass runs clean = the card can
host a BSS and hear what is addressed to it, which is all EvilTwin needs from a card.

With --auth-card a second card plays the client (wifit3 auths, assocs and answers M1), so the test
is self-contained and exits on its own. Without one, connect manually (phone, wpa_supplicant) and
the script waits. WPA2 passes on an M2; OPEN passes on an Association Response.

    uv run python scripts/ap/fake_ap.py --ap-card 7925 --auth-card 8822
    uv run python scripts/ap/fake_ap.py --ap-card 8192fu --channel 44 --encryption open

Output prefixes: [+] ok   [*] step   [#] a measured number   [-] a problem.
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
import time
from pathlib import Path

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent.parent / "src"))
sys.path.insert(0, str(_HERE.parent))

from dev import select_device
from wifit3.campaigns.eviltwin import FakeAP, ClientPhase
from wifit3.chips.driver import FakeMacSupport
from wifit3.crack.wpa_psk import mic_for
from wifit3.device.manager import wlan_ifaces, wlan_close
from wifit3.dot11 import mac_to_str, str_to_mac
from wifit3.dot11.ap import BssConfig, Encryption
from wifit3.dot11.eapol import LLC_SNAP_EAPOL, data_header, eapol_key, set_mic
from wifit3.dot11.ie import GENERIC_RSN_IE
from wifit3.dot11.packet import EapolPacket
from wifit3.models import AccessPoint
from wifit3.wlan.station import Association

_DEFAULT_BSSID = "02:00:00:00:00:01"
_DEFAULT_SSID = "wifit3-test"
_M2_KEY_INFO = 0x010A            # Pairwise + MIC + key descriptor version 2 (HMAC-SHA1)
_CCMP_KEY_LEN = 16
_FAKE_CLIENT_PSK = "wifit3-fake-client"   # any passphrase: the FakeAP never verifies the M2 MIC
_POLL_SEC = 0.25
_M1_WAIT_SEC = 5.0
_PASS_WAIT_SEC = 10.0


def _log_to_stdout() -> None:
    """INFO from the FakeAP responder and the client Association only; everything else stays quiet."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("    %(message)s"))
    logging.basicConfig(level=logging.WARNING, handlers=[handler])
    for name in ("wifit3.campaigns.eviltwin.fake_ap", "wifit3.wlan.station"):
        logging.getLogger(name).setLevel(logging.INFO)


def _bssid_for(iface, requested: str) -> str:
    """A FIXED_MAC card can only ACK its own address, so it can only host a BSS on that BSSID."""
    if iface.driver.FAKE_MAC is FakeMacSupport.FIXED_MAC and iface.mac_address:
        if requested != _DEFAULT_BSSID:
            print(f"[!] {requested} ignored: FIXED_MAC card only ACKs {iface.mac_address}")
        return iface.mac_address
    return requested


def _client_m2(bssid: bytes, client: bytes, ssid: bytes, anonce: bytes, snonce: bytes,
               replay: int) -> bytes:
    """The M2 a station holding _FAKE_CLIENT_PSK would send for this M1."""
    payload = eapol_key(key_info=_M2_KEY_INFO, key_len=_CCMP_KEY_LEN, replay=replay,
                        nonce=snonce, key_data=GENERIC_RSN_IE)
    mic = mic_for(_FAKE_CLIENT_PSK, ssid, bssid, client, anonce, snonce, payload)
    return (data_header(to_ds=True, bssid=bssid, client=client) + LLC_SNAP_EAPOL
            + set_mic(payload, mic))


class FakeClient:
    """The --auth-card side: auth + assoc through wifit3's Association, then answer M1 with an M2."""

    def __init__(self, iface, bss: BssConfig, our_mac: bytes):
        self.iface = iface
        self.bss = bss
        self.our_mac = our_mac
        self.m1: EapolPacket | None = None
        ap = AccessPoint(bssid=mac_to_str(bss.bssid), ssid_bytes=bss.ssid, channel=bss.channel)
        self.assoc = Association(iface, ap.bssid, bss.ssid, ap,
                                 our_mac=our_mac, assoc_trailer_ies=GENERIC_RSN_IE)

    def _on_rx(self, pkt) -> None:
        if isinstance(pkt, EapolPacket) and pkt.msg_num == 1 and self.m1 is None:
            self.m1 = pkt

    async def connect(self) -> bool:
        armed = await self.iface.set_fake_mac(mac_to_str(self.our_mac))
        if armed is None:
            print("[-] auth-card could not enter active monitor; it will not ACK our responses")
        self.iface.register_rx_callback(self._on_rx)
        self.assoc.start()
        try:
            if not await self.assoc.associate():
                print(f"[-] client: {self.assoc.fail_reason} "
                      f"(auth status {self.assoc.auth_status}, assoc status {self.assoc.assoc_status})")
                return False
            print("[+] client: authed + assoced")
            if self.bss.encryption is Encryption.OPEN:
                return True
            return await self._answer_m1()
        finally:
            self.assoc.stop()
            self.iface.unregister_rx_callback(self._on_rx)

    async def _answer_m1(self) -> bool:
        waited = 0.0
        while self.m1 is None and waited < _M1_WAIT_SEC:
            await asyncio.sleep(_POLL_SEC)
            waited += _POLL_SEC
        if self.m1 is None:
            print(f"[-] client: no M1 within {_M1_WAIT_SEC:.0f}s of the assoc response")
            return False
        anonce, replay = self.m1.nonce or b"", self.m1.replay_counter or b""
        snonce = os.urandom(32)
        frame = _client_m2(self.bss.bssid, self.our_mac, self.bss.ssid, anonce, snonce,
                           int.from_bytes(replay, "big"))
        print(f"[*] client: M1 seen (ANonce {anonce[:4].hex()}...), answering with M2")
        await self.iface.send_no_wait(frame)
        return True


def _passed(fakeap: FakeAP, encryption: Encryption) -> bool:
    if encryption is Encryption.OPEN:
        return any(rec.phase >= ClientPhase.ASSOCED for rec in fakeap.stats.clients.values())
    return fakeap.stats.m2 > 0


def _report(fakeap: FakeAP, encryption: Encryption) -> None:
    stats = fakeap.stats
    print(f"\n[#] probes: {stats.probes_direct} direct, {stats.probes_wildcard} wildcard")
    print(f"[#] auth: {stats.auth}   assoc: {stats.assoc}   M2: {stats.m2}")
    for client, rec in stats.clients.items():
        print(f"[#]   {client}: {rec.phase.name}")
    if not stats.clients:
        print("[#]   no client reached auth")
    verdict = "PASS" if _passed(fakeap, encryption) else "FAIL"
    print(f"[{'+' if verdict == 'PASS' else '-'}] {verdict}")


async def main(args) -> None:
    _log_to_stdout()
    ifaces = wlan_ifaces()
    if not ifaces:
        print("[-] no supported cards found")
        return
    ap_iface = select_device(ifaces, args.ap_card, log=lambda m: print(m))
    if ap_iface is None:
        return
    auth_iface = None
    if args.auth_card:
        auth_iface = select_device(ifaces, args.auth_card, log=lambda m: print(m))
        if auth_iface is None:
            return
        if auth_iface.instance_key == ap_iface.instance_key:
            print("[-] --ap-card and --auth-card resolved to the same device")
            return
    try:
        await _run(args, ap_iface, auth_iface)
    finally:
        await wlan_close([i for i in (ap_iface, auth_iface) if i is not None])


async def _run(args, ap_iface, auth_iface) -> None:
    support = ap_iface.driver.FAKE_MAC
    print(f"[*] ap-card: {ap_iface.description} (FAKE_MAC={support.value})")
    if not await ap_iface.connect():
        print("[-] ap-card connect failed")
        return
    await ap_iface.set_channel(args.channel)
    if support in (FakeMacSupport.NONE, FakeMacSupport.UNIMPLEMENTED):
        print(f"[-] ap-card cannot ACK a chosen MAC ({support.value}); it cannot host a BSS")
        return

    encryption = Encryption.OPEN if args.encryption == "open" else Encryption.WPA2_PSK
    bss = BssConfig(bssid=str_to_mac(_bssid_for(ap_iface, args.bssid)),
                    ssid=args.ssid.encode("utf-8"), channel=args.channel, encryption=encryption)
    fakeap = FakeAP(ap_iface, bss, time.monotonic(), rx_source=ap_iface)
    await fakeap.start()
    print(f"[+] hosting '{args.ssid}' ({encryption.value}) as {mac_to_str(bss.bssid)} "
          f"on ch {args.channel}")

    try:
        if auth_iface is not None:
            await _drive_fake_client(args, auth_iface, bss)
        else:
            print("[*] connect a client now (Ctrl-C to stop)")
        started = time.monotonic()
        while not _passed(fakeap, encryption):
            if auth_iface is not None and time.monotonic() - started > _PASS_WAIT_SEC:
                print(f"[-] no pass within {_PASS_WAIT_SEC:.0f}s of the client finishing")
                break
            await asyncio.sleep(_POLL_SEC)
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        await fakeap.stop()
        _report(fakeap, encryption)


async def _drive_fake_client(args, auth_iface, bss: BssConfig) -> None:
    print(f"[*] auth-card: {auth_iface.description}")
    if not await auth_iface.connect():
        print("[-] auth-card connect failed")
        return
    await auth_iface.set_channel(bss.channel)
    our_mac = (str_to_mac(auth_iface.mac_address)
               if auth_iface.driver.FAKE_MAC is FakeMacSupport.FIXED_MAC and auth_iface.mac_address
               else str_to_mac("02:00:00:00:00:99"))
    await FakeClient(auth_iface, bss, our_mac).connect()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Host one FakeAP and report what reached it")
    p.add_argument("--ap-card", default="", help="substring of the card that hosts the BSS")
    p.add_argument("--auth-card", default="",
                   help="substring of a second card that plays the client (omit to connect manually)")
    p.add_argument("--ssid", default=_DEFAULT_SSID)
    p.add_argument("--bssid", default=_DEFAULT_BSSID,
                   help="ignored on a FIXED_MAC card, which can only host on its own MAC")
    p.add_argument("--channel", type=int, default=1)
    p.add_argument("--encryption", choices=("wpa2", "open"), default="wpa2")
    try:
        asyncio.run(main(p.parse_args()))
    except KeyboardInterrupt:
        pass
