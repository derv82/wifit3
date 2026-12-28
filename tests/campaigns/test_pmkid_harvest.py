"""PMKID harvest: deauth-on-M1 + the empty-M1 no-retry behaviour.

M1 is terminal for the harvest (we can't compute M2's MIC without the PSK), so on
ANY M1 we send a leaving-deauth (a 3x burst: the path runs without active-monitor,
so our TX is un-ACKed) and stop: with the PMKID on success, empty-handed on a
PMKID-less M1 (no retry: the same AP would only re-send the same empty M1). We only
rotate the MAC + retry when the AP stays silent (no M1).
"""
from typing import Optional

import pytest

from wifit3.campaigns.pmkid import PmkidFail, PmkidHarvestAttack
from wifit3.chips.driver import FakeMacSupport
from wifit3.crack.hc22000_format import pmkid_hashline
from wifit3.dot11.ie import GENERIC_RSN_IE, force_psk_akm
from wifit3.dot11.rsn import AKM_PSK, AKM_PSK_SHA256
from wifit3.dot11.mac import BROADCAST_MAC, mac_header, mac_to_str
from wifit3.dot11.parser import WlanFrameParser
from wifit3.models import AccessPoint, Handshake
from wifit3.wlan.array import WlanArray
from wifit3.wlan.interface import WlanInterface
from wifit3.wlan.sink import WlanSink

from tests.wlan_interface import wlan_interface

_BSSID = "aa:bb:cc:dd:ee:01"
_BSSID_B = bytes.fromhex("aabbccddee01")


def _target(pmf_required: bool = False, pmf_capable: bool = False,
            akm_suites: tuple[int, ...] = (0x02,), rsn_ie: bytes | None = None) -> AccessPoint:
    return AccessPoint(bssid=_BSSID, channel=36, ssid="TESTNET", rsn_ie=rsn_ie,
                       pmf_required=pmf_required, pmf_capable=pmf_capable,
                       akm_suites=list(akm_suites))


class _SimulatedAp:
    """Records the frames sent through the interface's driver mock. Answers Auth and Assoc
    Requests with status-0 responses through the driver's RX callback, and (``deliver_m1``)
    records an M1 in the AP's handshakes the instant the Assoc Request is sent."""

    def __init__(self, iface: WlanInterface, ap: AccessPoint, deliver_m1: bool,
                 pmkid: Optional[bytes]) -> None:
        self.sent: list[bytes] = []
        self._ap = ap
        self._deliver_m1 = deliver_m1
        self._pmkid = pmkid
        self._deliver_rx = iface.driver.register_rx_callback.call_args.args[0]
        iface.driver.inject_frame.side_effect = self._inject
        iface.driver.inject_frame_slow_retry.side_effect = self._inject

    @staticmethod
    def _auth_resp(our_mac: bytes, bssid: bytes) -> bytes:
        # mgmt/auth (0xB0); addr1=us; body: algo, seq=2, status=0 (@28:30).
        return (b"\xb0\x00\x00\x00" + our_mac + bssid + bssid + b"\x00\x00"
                + b"\x00\x00" + b"\x02\x00" + b"\x00\x00")

    @staticmethod
    def _assoc_resp(our_mac: bytes, bssid: bytes) -> bytes:
        # mgmt/assoc-resp (0x10); addr1=us; body: cap, status=0 (@26:28), aid.
        return (b"\x10\x00\x00\x00" + our_mac + bssid + bssid + b"\x00\x00"
                + b"\x00\x00" + b"\x00\x00" + b"\x01\x00")

    def _inject(self, frame: bytes, *args, **kwargs) -> bool:
        self.sent.append(bytes(frame))
        our_mac = bytes(frame[10:16])            # addr2 = our forged MAC
        bssid = bytes(frame[4:10])               # addr1 = BSSID
        if frame[0] == 0xB0:                                   # Auth Req → Auth Resp
            self._deliver_rx(WlanFrameParser.parse_80211_frame(self._auth_resp(our_mac, bssid), -40))
        elif frame[0] == 0x00:                                 # Assoc Req
            self._deliver_rx(WlanFrameParser.parse_80211_frame(self._assoc_resp(our_mac, bssid), -40))
            if self._deliver_m1:                               # the AP "replies" with M1
                client_mac = mac_to_str(our_mac)
                self._ap.handshakes[client_mac] = Handshake(bssid=self._ap.bssid, client_mac=client_mac,
                                                            pmkid=self._pmkid)
        return True


def _array(target: AccessPoint, *, deliver_m1: bool, pmkid: Optional[bytes] = None,
           fake_mac: FakeMacSupport = FakeMacSupport.UNIMPLEMENTED) -> tuple[WlanArray, _SimulatedAp]:
    iface = wlan_interface("RTL8812AU", supported_channels=(target.channel,), fake_mac=fake_mac)
    iface.driver.enter_active_monitor.return_value = bytes.fromhex("02aabbccddee")
    simulated_ap = _SimulatedAp(iface, target, deliver_m1, pmkid)
    array = WlanArray()
    array.attach(iface)
    array.access_points[target.bssid] = target
    return array, simulated_ap


def _deauths(simulated_ap: _SimulatedAp) -> list[bytes]:
    return [f for f in simulated_ap.sent if f[0] == 0xC0]       # subtype DEAUTH


def _assoc_reqs(simulated_ap: _SimulatedAp) -> list[bytes]:
    return [f for f in simulated_ap.sent if f[0] == 0x00]       # subtype ASSOC_REQ


async def test_success_returns_pmkid_and_bursts_deauth():
    pmkid = bytes(range(16))
    target = _target()
    array, simulated_ap = _array(target, deliver_m1=True, pmkid=pmkid)
    a = PmkidHarvestAttack(array, target, m1_timeout=0.05)
    await a._loop()
    await a.teardown()
    assert a.pmkid == pmkid
    assert a.fail_reason is None
    assert len(_deauths(simulated_ap)) == 3                    # 3x leaving-deauth
    assert len(_assoc_reqs(simulated_ap)) == 1                 # no retry on success


async def test_empty_m1_deauths_does_not_retry_and_says_why():
    target = _target()
    array, simulated_ap = _array(target, deliver_m1=True, pmkid=None)
    a = PmkidHarvestAttack(array, target, attempts=3, m1_timeout=0.05)
    await a._loop()
    await a.teardown()
    assert a.pmkid is None
    assert a.fail_reason is PmkidFail.NO_KDE                   # specific, definitive reason
    assert len(_deauths(simulated_ap)) == 3                    # still deauth: we got M1
    assert len(_assoc_reqs(simulated_ap)) == 1                 # the fix: ONE attempt, not 3


async def test_silent_ap_retries_then_gives_up_without_deauth():
    target = _target()
    array, simulated_ap = _array(target, deliver_m1=False)
    a = PmkidHarvestAttack(array, target, attempts=3, m1_timeout=0.02)
    await a._loop()
    await a.teardown()
    assert a.pmkid is None
    assert a.fail_reason is PmkidFail.NO_RESPONSE
    assert len(_assoc_reqs(simulated_ap)) == 3                 # rotate + retry while silent
    assert _deauths(simulated_ap) == []                        # never got M1 → nothing to leave


async def test_pmf_required_associates_as_a_pmf_capable_client():
    target = _target(pmf_required=True, pmf_capable=True)
    array, simulated_ap = _array(target, deliver_m1=True, pmkid=bytes(range(16)))
    a = PmkidHarvestAttack(array, target, m1_timeout=0.05)
    await a._loop()
    await a.teardown()
    assert a.pmkid == bytes(range(16))
    assert _assoc_reqs(simulated_ap)[0].endswith(force_psk_akm(GENERIC_RSN_IE, pmf_capable=True))


async def test_invalid_pmf_short_circuits_without_tx():
    target = _target(pmf_required=True, pmf_capable=False)
    array, simulated_ap = _array(target, deliver_m1=False)
    a = PmkidHarvestAttack(array, target)
    await a._loop()
    await a.teardown()
    assert a.fail_reason is PmkidFail.PMF_INVALID
    assert simulated_ap.sent == []


@pytest.mark.parametrize("offered, claimed", [
    ((AKM_PSK_SHA256,), AKM_PSK_SHA256),
    ((AKM_PSK_SHA256, AKM_PSK), AKM_PSK),
])
async def test_harvest_claims_one_psk_akm_and_saves_the_pmkid_under_it(offered, claimed):
    target = _target(akm_suites=offered)
    array, simulated_ap = _array(target, deliver_m1=True, pmkid=bytes(range(16)))
    a = PmkidHarvestAttack(array, target, m1_timeout=0.05)
    await a._loop()
    await a.teardown()
    assert _assoc_reqs(simulated_ap)[0].endswith(force_psk_akm(GENERIC_RSN_IE, claimed))
    handshake = target.handshakes[a.client_mac]
    hashline = pmkid_hashline(b"TESTNET", handshake)
    assert handshake.pmkid_akm == claimed
    assert hashline.endswith("***03" if claimed == AKM_PSK_SHA256 else "***01")


async def test_no_psk_akm_short_circuits():
    # SAE-only AP (WPA3) → no PSK PMK to harvest → bail before any TX.
    target = _target(akm_suites=(0x08,))                       # 0x08 = SAE
    array, simulated_ap = _array(target, deliver_m1=True, pmkid=bytes(16))
    a = PmkidHarvestAttack(array, target)
    await a._loop()
    await a.teardown()
    assert a.pmkid is None
    assert a.fail_reason is PmkidFail.NO_PSK_AKM
    assert simulated_ap.sent == []


def test_force_psk_akm_selects_psk_from_sae_first_list():
    # SAE + PSK (SAE listed first) → rewritten to a single PSK AKM.
    rsn = bytes.fromhex("30180100000fac040100000fac040200000fac08000fac020000")
    assert force_psk_akm(rsn) == bytes.fromhex(
        "30140100000fac040100000fac040100000fac020000")


def test_force_psk_akm_non_pmf_cleans_caps_and_drops_group_mgmt():
    # Non-PMF target (default): force single PSK, author clean 0x0000 caps, and never
    # echo the AP's MFP tail (its raw caps / PMKID list / group-mgmt cipher).
    rsn = bytes.fromhex("30180100000fac040100000fac040100000fac028c00000fac06")
    out = force_psk_akm(rsn)                   # pmf_capable=False
    assert out == bytes.fromhex("30140100000fac040100000fac040100000fac020000")
    assert out.endswith(b"\x00\x00")           # explicit clean RSN caps (no MFP)
    assert b"\x0f\xac\x06" not in out          # BIP group-mgmt cipher dropped


def test_force_psk_akm_pmf_capable_advertises_mfpc_and_bip():
    # PMF-capable target (WPA3→WPA2 transition): present as a PMF-*capable* PSK client
    # so the AP associates us: MFPC=1 (MFPR clear), PMKID-count 0, BIP-CMAC-128 group
    # mgmt. HW-observed: an MFPC=0 Assoc was ACKed at Auth then silently dropped.
    rsn = bytes.fromhex("30140100000fac040100000fac040100000fac020000")
    out = force_psk_akm(rsn, pmf_capable=True)
    assert out[0] == 0x30 and out[1] == len(out) - 2         # well-formed RSN IE
    assert bytes.fromhex("0100000fac02") in out              # forced single PSK AKM
    # Tail = RSN caps(2) + PMKID-count(2)=0 + BIP-CMAC-128(4).
    assert out.endswith(bytes.fromhex("0000") + b"\x00\x0f\xac\x06")
    caps = int.from_bytes(out[-8:-6], "little")
    assert caps & 0x0080 and not (caps & 0x0040)             # MFPC set, MFPR clear


def test_force_psk_akm_selects_ccmp_from_tkip_ccmp_list():
    # Group TKIP, pairwise TKIP+CCMP → group TKIP kept, pairwise CCMP only.
    rsn = bytes.fromhex("30180100000fac020200000fac02000fac040100000fac020000")
    assert force_psk_akm(rsn) == bytes.fromhex(
        "30140100000fac020100000fac040100000fac020000")


@pytest.mark.parametrize("offered, claimed", [
    ("0100000fac02", "0100000fac02"),                  # TKIP only
    ("0200000fac09000fac08", "0100000fac08"),          # GCMP-256 + GCMP -> GCMP
    ("0200000fac0a000fac09", "0100000fac0a"),          # CCMP-256 + GCMP-256 -> the first
])
def test_force_psk_akm_selects_one_pairwise_cipher_without_ccmp(offered, claimed):
    body = bytes.fromhex("0100000fac04" + offered + "0100000fac020000")
    assert force_psk_akm(bytes([0x30, len(body)]) + body) == bytes.fromhex(
        "30140100000fac04" + claimed + "0100000fac020000")


def test_force_psk_akm_rejects_malformed():
    assert force_psk_akm(b"\x30\x02\x01\x00") is None         # too short for an AKM list
    assert force_psk_akm(b"\xdd\x10rubbish!!") is None        # not an RSN IE (tag 0xDD)
    assert force_psk_akm(bytes.fromhex("30100100000fac0400000100000fac020000")) is None   # no pairwise cipher


async def test_active_monitor_armed_when_supported():
    target = _target()
    array, _ = _array(target, deliver_m1=True, pmkid=bytes(range(16)), fake_mac=FakeMacSupport.SPOOFABLE)
    a = PmkidHarvestAttack(array, target, m1_timeout=0.05)
    await a._loop()
    await a.teardown()
    driver = array.members[0].driver
    assert a.pmkid == bytes(range(16))
    assert driver.enter_active_monitor.await_count >= 1        # HW-ACK armed for our forged MAC
    driver.exit_active_monitor.assert_awaited_once()           # and torn down exactly once at the end


async def test_active_monitor_skipped_when_unsupported():
    # FAKE_MAC unimplemented → set_fake_mac returns None → keep going un-ACKed, no clear.
    target = _target()
    array, _ = _array(target, deliver_m1=True, pmkid=bytes(range(16)))
    a = PmkidHarvestAttack(array, target, m1_timeout=0.05)
    await a._loop()
    await a.teardown()
    assert a.pmkid == bytes(range(16))                         # still harvests via the un-ACKed fallback
    array.members[0].driver.exit_active_monitor.assert_not_awaited()   # nothing armed → nothing to clear


def test_build_deauth_frame():
    target = _target()
    array, _ = _array(target, deliver_m1=False)
    a = PmkidHarvestAttack(array, target)
    a.source_mac = bytes.fromhex("02aabbccddee")
    f = a._build_deauth()
    assert f[0] == 0xC0 and f[1] == 0x00                       # mgmt, subtype DEAUTH
    assert f[4:10] == _BSSID_B                                 # addr1 = AP
    assert f[10:16] == a.source_mac                            # addr2 = us
    assert f[16:22] == _BSSID_B                                # addr3 = AP
    assert f[24:26] == b"\x03\x00"                             # reason 3 = STA leaving
    assert len(f) == 26


@pytest.mark.parametrize("ssid_element", [
    pytest.param(b"\x00\x05Caf\xc3\xa9", id="utf-8"),
    pytest.param(b"\x00\x04Caf\xe9", id="latin-1"),
])
async def test_assoc_req_sends_the_beacons_ssid_element(ssid_element):
    rsn_psk = bytes.fromhex("30140100000fac040100000fac040100000fac020000")
    beacon = (mac_header(b"\x80\x00", BROADCAST_MAC, _BSSID_B, _BSSID_B) + bytes(8) + bytes.fromhex("64001104")
              + ssid_element + b"\x01\x01\x82" + rsn_psk)
    sink = WlanSink()
    sink.update(WlanFrameParser.parse_80211_frame(beacon, -40), "test")
    [ap] = sink.get_access_points()
    array, simulated_ap = _array(ap, deliver_m1=True, pmkid=bytes(range(16)))
    attack = PmkidHarvestAttack(array, ap, m1_timeout=0.05)
    await attack._loop()
    await attack.teardown()
    [assoc_req] = _assoc_reqs(simulated_ap)
    assert ssid_element in assoc_req
