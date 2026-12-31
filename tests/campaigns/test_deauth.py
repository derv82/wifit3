"""Deauth campaign: round-robin clients then broadcast each round, stopping only on
a NEW crackable handshake (a pre-existing one must not end the campaign instantly).

No hardware: a real ``WlanArray`` over a ``wlan_interface()``, whose driver mock records the frames.
A crackable capture is modelled as a plain-PSK PMKID (AKM 2), which ``pmkid_crackable``
counts, so the loop's stop condition fires without building a real 4-way.
"""
import math

import pytest

from wifit3.campaigns.deauth import (BCAST_COUNT, CSA_COUNT, DeauthCampaign, deauth_broadcast,
                                     deauth_client)
from wifit3.dot11.mac import mac_to_str
from wifit3.models import AccessPoint, Client, Handshake, HandshakeMessage
from wifit3.persist.config import AutoDeauthSettings
from wifit3.wlan.array import WlanArray
from wifit3.wlan.interface import WlanInterface

from tests.wlan_interface import wlan_interface

_BSSID = "aa:bb:cc:dd:ee:01"
_CLIENT_1 = "02:00:00:00:00:01"
_CLIENT_2 = "02:00:00:00:00:02"


def _pmkid_hs(client_mac: str) -> Handshake:
    """A crackable capture: plain-PSK PMKID (AKM 2)."""
    return Handshake(bssid=_BSSID, client_mac=client_mac, pmkid=b"\x11" * 16, pmkid_akm=2)


def _mixed_offer_pmkid_hs(client_mac: str) -> Handshake:
    return Handshake(bssid=_BSSID, client_mac=client_mac, pmkid=b"\x11" * 16,
                     pmkid_akm=None, akm_offered=[1, 2])


class _WlanArrayNoSettle(WlanArray):
    """``wait_until`` evaluates once: the campaign's settle waits are wall-clock."""

    async def wait_until(self, condition, timeout: float, poll: float = 0.05) -> bool:
        return bool(condition())


class _SentFrames:
    """Records the deauth and CSA frames the interface's driver mock is given, every one ACKed."""

    def __init__(self, iface: WlanInterface) -> None:
        self.client_calls: list[str] = []   # client MAC of each deauth_client burst
        self.bcast_frames: list[bytes] = []
        self.csa_frames: list[bytes] = []
        self.on_client = None       # test hook: fired after each deauth_client burst
        self.on_bcast = None        # test hook: fired after each broadcast deauth frame
        self.on_csa = None          # test hook: fired after each CSA beacon
        self.events: list[str] = []   # "client" / "bcast" / "csa", in send order
        self._burst_frames: list[bytes] = []
        iface.driver.enable_rx_acks.side_effect = self._burst_start
        iface.driver.inject_frame_slow_retry.side_effect = self._send_until_ack
        iface.driver.disable_rx_acks.side_effect = self._burst_end
        iface.driver.inject_frame.side_effect = self._send_no_wait

    def _burst_start(self) -> None:
        self._burst_frames = []

    def _send_until_ack(self, frame: bytes, max_resends: int = 0) -> bool:
        self._burst_frames.append(frame)
        return True

    def _burst_end(self) -> None:
        self.client_calls.append(mac_to_str(self._burst_frames[0][4:10]))
        self.events.append("client")
        if self.on_client:
            self.on_client()

    def _send_no_wait(self, frame: bytes) -> None:
        if frame[0] == 0xC0:
            self.bcast_frames.append(frame)
            self.events.append("bcast")
            if self.on_bcast:
                self.on_bcast()
        else:
            self.csa_frames.append(frame)
            self.events.append("csa")
            if self.on_csa:
                self.on_csa()


def _array(ap: AccessPoint, client_macs: list[str]) -> tuple[WlanArray, _SentFrames]:
    iface = wlan_interface("RTL8812AU", supported_channels=(6,))
    frames = _SentFrames(iface)
    array = _WlanArrayNoSettle()
    array.attach(iface)
    array.access_points[ap.bssid] = ap
    for mac in client_macs:
        array.clients[mac] = Client(mac=mac, bssid=ap.bssid)
    return array, frames


_BEACON = bytes.fromhex("80000000" + "ff" * 6 + "aabbccddee01" * 2 + "0000"
                        + "00" * 8 + "64001104" + "0007" + b"TESTNET".hex() + "030106")


def _target(pmf_required: bool = False, pmf_capable: bool = False,
            beacon: bytes | None = _BEACON) -> AccessPoint:
    return AccessPoint(bssid=_BSSID, channel=6, ssid="TESTNET",
                       pmf_required=pmf_required, pmf_capable=pmf_capable,
                       akm_suites=[2], last_beacon_frame=beacon)


async def test_round_robins_clients_then_broadcasts_and_stops_on_capture():
    """Two clients get a targeted burst each (in order), then a broadcast; the broadcast
    provokes the handshake, so the campaign stops with captured=True."""
    ap = _target()
    array, frames = _array(ap, [_CLIENT_1, _CLIENT_2])
    camp = DeauthCampaign(array, ap, AutoDeauthSettings())
    frames.on_bcast = lambda: ap.handshakes.__setitem__("c1", _pmkid_hs("c1"))

    await camp._loop()

    assert frames.client_calls == [_CLIENT_1, _CLIENT_2]            # round-robin, in order
    assert len(frames.bcast_frames) == BCAST_COUNT                  # one broadcast that round
    assert camp.captured is True
    assert camp.client_sent == 40 and camp.client_acks == 40       # 2 clients x 10 rounds x 2 dirs
    assert camp.bcast_sent == 20


async def test_pre_existing_handshake_does_not_stop_instantly():
    """A handshake captured BEFORE the campaign starts is the baseline: the loop still
    runs (deauths its client) rather than exiting at once. It ends here via a stop hook."""
    ap = _target()
    ap.handshakes["old"] = _pmkid_hs("old")
    array, frames = _array(ap, [_CLIENT_1])
    camp = DeauthCampaign(array, ap, AutoDeauthSettings())
    frames.on_client = lambda: setattr(camp, "stopped", True)       # end after one burst

    await camp._loop()

    assert frames.client_calls == [_CLIENT_1]                       # it DID deauth, not short-circuit
    assert frames.bcast_frames == []                                # stopped before the broadcast
    assert camp.captured is False                                  # no NEW capture beyond baseline


@pytest.mark.parametrize("last_msg_num, last_nonce", [(3, b"\xaa" * 32), (4, bytes(32))])
async def test_an_m1_m2_does_not_stop_it_but_its_m3_or_m4_does(last_msg_num, last_nonce):
    ap = _target()
    array, frames = _array(ap, [_CLIENT_1])
    camp = DeauthCampaign(array, ap, AutoDeauthSettings())
    hs = Handshake(bssid=_BSSID, client_mac=_CLIENT_1, akm_offered=[2])
    ap.handshakes[_CLIENT_1] = hs
    m1, m2, m3_or_m4 = (HandshakeMessage(raw=bytes([msg_num]), msg_num=msg_num, replay_hex=f"{counter:016x}", nonce=nonce, mic=b"\x11" * 16,
                                         eapol_payload=bytes(120), timestamp=100.0 + msg_num / 100)
                        for msg_num, counter, nonce in ((1, 1, b"\xaa" * 32), (2, 1, b"\x55" * 32), (last_msg_num, 2, last_nonce)))
    rounds = []

    def on_bcast():
        rounds.append(1)
        for message in (m1, m2) if len(rounds) <= BCAST_COUNT else (m3_or_m4,):
            hs.add_message(message)
        camp.stopped = len(rounds) > 2 * BCAST_COUNT    # fails instead of running forever

    frames.on_bcast = on_bcast

    await camp._loop()

    assert len(rounds) == 2 * BCAST_COUNT
    assert camp.captured is True


async def test_no_clients_broadcasts_each_round():
    """With no known clients the campaign still broadcasts; the broadcast provokes the
    capture and it stops."""
    ap = _target()
    array, frames = _array(ap, [])
    camp = DeauthCampaign(array, ap, AutoDeauthSettings())
    frames.on_bcast = lambda: ap.handshakes.__setitem__("c1", _pmkid_hs("c1"))

    await camp._loop()

    assert frames.client_calls == []                               # no clients to target
    assert len(frames.bcast_frames) == BCAST_COUNT
    assert camp.captured is True


async def test_a_replaced_capture_is_new_though_the_count_stays_the_same():
    ap = _target()
    ap.handshakes["c1"] = _pmkid_hs("c1")
    array, frames = _array(ap, [_CLIENT_1])
    camp = DeauthCampaign(array, ap, AutoDeauthSettings())
    fresh = Handshake(bssid=_BSSID, client_mac="c1", pmkid=b"\x22" * 16, pmkid_akm=2)
    bursts = []

    def on_client():
        bursts.append(1)
        if len(bursts) == 1:
            ap.handshakes["c1"] = fresh
        else:
            camp.stopped = True

    frames.on_client = on_client

    await camp._loop()

    assert camp.captured is True


async def test_mixed_offer_pmkid_is_not_a_campaign_capture():
    ap = _target()
    ap.handshakes["c1"] = _mixed_offer_pmkid_hs("c1")
    array, frames = _array(ap, [_CLIENT_1])
    camp = DeauthCampaign(array, ap, AutoDeauthSettings())
    assert camp._crackable_captures() == set()
    frames.on_client = lambda: setattr(camp, "stopped", True)
    await camp._loop()
    assert camp.captured is False


def test_visible_requires_psk():
    assert DeauthCampaign.visible(AccessPoint(bssid=_BSSID, pmf_required=False, akm_suites=[2])) is True
    assert DeauthCampaign.visible(AccessPoint(bssid=_BSSID, pmf_required=False, akm_suites=[4])) is True    # FT-PSK (WPA*04)
    assert DeauthCampaign.visible(AccessPoint(bssid=_BSSID, pmf_required=False, akm_suites=[0x13])) is False  # FT-PSK-SHA384: no mode
    assert DeauthCampaign.visible(AccessPoint(bssid=_BSSID, pmf_required=False, akm_suites=[8])) is False   # SAE
    assert DeauthCampaign.visible(AccessPoint(bssid=_BSSID, pmf_required=False, akm_suites=[])) is False    # WEP/open
    assert DeauthCampaign.visible(AccessPoint(bssid=_BSSID, pmf_required=True, akm_suites=[2])) is True     # PMF: CSA


def test_pmf_required_without_a_beacon_is_ineligible():
    assert DeauthCampaign.ineligible_reason(
        _target(pmf_required=True, pmf_capable=True, beacon=None))
    assert DeauthCampaign.ineligible_reason(
        _target(pmf_required=True, pmf_capable=True)) is None
    assert DeauthCampaign.ineligible_reason(_target(beacon=None)) is None


def test_invalid_pmf_without_mfpc_needs_a_beacon_for_csa():
    assert DeauthCampaign.ineligible_reason(
        _target(pmf_required=True, pmf_capable=False, beacon=None))


async def test_csa_burst_follows_the_deauths():
    ap = _target()
    array, frames = _array(ap, [_CLIENT_1])
    camp = DeauthCampaign(array, ap, AutoDeauthSettings())
    frames.on_csa = lambda: ap.handshakes.__setitem__("c1", _pmkid_hs("c1"))

    await camp._loop()

    assert frames.events == ["client"] + ["bcast"] * BCAST_COUNT + ["csa"] * CSA_COUNT
    assert camp.captured is True
    assert frames.csa_frames[0][:2] == bytes.fromhex("8000") and bytes.fromhex("2503") in frames.csa_frames[0]


async def test_pmf_required_sends_csa_only():
    ap = _target(pmf_required=True, pmf_capable=True)
    array, frames = _array(ap, [_CLIENT_1])
    camp = DeauthCampaign(array, ap, AutoDeauthSettings())
    frames.on_csa = lambda: setattr(camp, "stopped", True) if len(frames.csa_frames) == 3 else None

    await camp._loop()

    assert frames.client_calls == [] and frames.bcast_frames == []
    assert camp.csa_sent == 3 and set(frames.events) == {"csa"}


async def test_invalid_pmf_sends_csa_only():
    ap = _target(pmf_required=True, pmf_capable=False)
    array, frames = _array(ap, [_CLIENT_1])
    camp = DeauthCampaign(array, ap, AutoDeauthSettings())
    frames.on_csa = lambda: setattr(camp, "stopped", True) if len(frames.csa_frames) == 3 else None
    await camp._loop()
    assert frames.client_calls == [] and frames.bcast_frames == []
    assert camp.csa_sent == 3 and set(frames.events) == {"csa"}


@pytest.mark.parametrize("settings, expected_events", [
    (AutoDeauthSettings(broadcast=False, csa=False), {"client"}),
    (AutoDeauthSettings(each_client=False, csa=False), {"bcast"}),
    (AutoDeauthSettings(each_client=False, broadcast=False), {"csa"}),
])
async def test_only_the_enabled_methods_are_sent(settings, expected_events):
    ap = _target()
    array, frames = _array(ap, [_CLIENT_1])
    camp = DeauthCampaign(array, ap, settings)

    def stop_in_round_two() -> None:
        camp.stopped = len(frames.events) > BCAST_COUNT

    frames.on_client = frames.on_bcast = frames.on_csa = stop_in_round_two

    await camp._loop()

    assert set(frames.events) == expected_events


@pytest.mark.parametrize("csa_channel, sent_channel", [(None, 1), (14, 14), (36, 36), (6, 1)])
async def test_csa_announces_the_selected_channel_unless_the_ap_is_on_it(csa_channel, sent_channel):
    ap = _target()                                                  # on channel 6
    array, frames = _array(ap, [])
    camp = DeauthCampaign(array, ap, AutoDeauthSettings(each_client=False, broadcast=False,
                                                        csa_channel=csa_channel))
    frames.on_csa = lambda: setattr(camp, "stopped", True)

    await camp._loop()

    ecsa = frames.csa_frames[0].index(b"\x3c\x04")
    assert frames.csa_frames[0][ecsa + 4] == sent_channel


async def test_clients_only_waits_for_a_client():
    ap = _target()
    array, frames = _array(ap, [])
    camp = DeauthCampaign(array, ap, AutoDeauthSettings(broadcast=False, csa=False))
    frames.on_client = lambda: setattr(camp, "stopped", True)
    timeouts = []

    async def client_arrives(condition, timeout, poll=0.05) -> bool:
        timeouts.append(timeout)
        array.clients[_CLIENT_1] = Client(mac=_CLIENT_1, bssid=ap.bssid)
        return condition()

    array.wait_until = client_arrives
    await camp._loop()

    assert frames.client_calls == [_CLIENT_1]
    assert timeouts == [math.inf, camp.settings.delay_sec]


async def test_deauth_sets_unicast_ack_nav():
    """A client-targeted deauth burst carries the unicast-ACK NAV (0x013A) in the duration
    of both spoofed frames: the destination (addr1) ACKs, so we reserve SIFS + a 1 Mbps
    ACK."""
    iface = wlan_interface("RTL8812AU")
    iface.driver.inject_frame_slow_retry.return_value = True

    await deauth_client(iface, "aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", rounds=1)

    frames = [c.args[0] for c in iface.driver.inject_frame_slow_retry.call_args_list]
    client_deauth, ap_deauth = frames[0], frames[1]
    # client_deauth addr1 = client (unicast) → NAV 0x013A (little-endian)
    assert client_deauth[4:10] == bytes.fromhex("001122334455")
    assert client_deauth[2:4] == b"\x3a\x01"
    # ap_deauth addr1 = AP (unicast) → NAV 0x013A
    assert ap_deauth[4:10] == bytes.fromhex("aabbccddeeff")
    assert ap_deauth[2:4] == b"\x3a\x01"


async def test_deauth_client_tallies_per_direction_acks():
    """deauth_client arms TX-ACK detection and returns a per-direction ACK tally: an
    AP→Client frame ACKed = the CLIENT heard us; a Client→AP frame ACKed = the AP heard us.
    Here the client ACKs every AP→Client frame but the AP ACKs none."""
    iface = wlan_interface("RTL8812AU")
    # slow-retry returns True (ACKed) for the AP->Client frame (addr2 = AP), False otherwise.
    def _inject(frame, max_resends=0):
        return frame[10:16] == bytes.fromhex("aabbccddeeff")   # addr2 = spoofed AP
    iface.driver.inject_frame_slow_retry.side_effect = _inject

    res = await deauth_client(iface, "aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", rounds=4)

    iface.driver.enable_rx_acks.assert_awaited_once()
    iface.driver.disable_rx_acks.assert_awaited_once()
    assert res.measured and res.client_sent == 4 and res.ap_sent == 4
    assert res.client_acks == 4 and res.ap_acks == 0      # client heard us, AP silent
    assert res.total_acked == 4 and res.total_sent == 8


async def test_broadcast_deauth_only_group_frame_nav_zero():
    """'Deauth all' sends a single AP→ff:ff:ff:ff:ff:ff wave: a group address that is never
    ACKed, so NAV is 0. One direction only: there is NO reverse (broadcast→AP) frame: that
    would de-auth nobody. Broadcast is fire-and-forget (never arms TX-ACK detection)."""
    iface = wlan_interface("RTL8812AU")

    sent = await deauth_broadcast(iface, "aa:bb:cc:dd:ee:ff", count=3)

    frames = [c.args[0] for c in iface.driver.inject_frame.call_args_list]
    assert sent == 3 and len(frames) == 3                 # one direction, no reverse frame
    iface.driver.enable_rx_acks.assert_not_awaited()
    for f in frames:
        assert f[4:10] == b"\xff\xff\xff\xff\xff\xff"      # addr1 = broadcast
        assert f[10:16] == bytes.fromhex("aabbccddeeff")   # addr2 = AP (spoofed source)
        assert f[2:4] == b"\x00\x00"                       # group dest → NAV 0
