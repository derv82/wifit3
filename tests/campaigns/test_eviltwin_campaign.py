"""EvilTwinCampaign: arms the twin, punts the target channel, auto-stops on a crackable handshake,
and tears down. Plus the WlanSink M1-seed hook that lets our injected M1 pair with the client's M2.
"""
import asyncio
import struct
from types import SimpleNamespace

from wifit3.campaigns.campaign import Campaign
from wifit3.campaigns.eviltwin import (
    EvilTwinCampaign, EvilTwinInput, PuntMode, default_punt_modes, csa_target_channel,
)
from wifit3.dot11.ap import Encryption, build_beacon, eapol_m1, parse_bss_config
from wifit3.dot11.eapol import eapol_key, data_header, LLC_SNAP_EAPOL
from wifit3.dot11.ie import (
    ssid_ie, rates_ie, ds_param_ie, iter_information_elements, GENERIC_RSN_IE,
)
from wifit3.campaigns.eviltwin.punter import BURST_SIZE
from wifit3.dot11.parser import WlanFrameParser
from wifit3.crack.handshake import crackable_pairs
from wifit3.models import AccessPoint, Handshake, HandshakeMessage
from wifit3.persist.save import save_handshake
from wifit3.wlan.lease import Lease
from wifit3.wlan.sink import WlanSink

_BSSID = "94:83:c4:8c:3f:78"
_BSSID_B = bytes.fromhex("9483c48c3f78")
_CLIENT = "02:aa:bb:cc:dd:ee"
_CLIENT_B = bytes.fromhex("02aabbccddee")
_BROADCAST = b"\xff" * 6
_SSID = "GL-Test"
_FIXED = struct.pack("<Q", 0) + struct.pack("<H", 100) + b"\x11\x04"   # TSF, interval, cap (ESS+Privacy)
_BEACON = (b"\x80\x00\x00\x00" + _BROADCAST + _BSSID_B + _BSSID_B + b"\x00\x00"
           + _FIXED + ssid_ie(_SSID.encode("utf-8")) + rates_ie() + ds_param_ie(11) + GENERIC_RSN_IE)


class _FakeIface:
    name = "card0"

    def __init__(self, channel: int = 1):
        self.sent: list[bytes] = []
        self.current_channel = channel
        self.fake_mac_arms = 0
        self.fake_mac_clears = 0

    async def send_no_wait(self, frame: bytes) -> bool:
        self.sent.append(bytes(frame))
        return True

    async def set_channel(self, channel: int, scan: bool = False) -> bool:
        self.current_channel = channel
        return True

    async def set_fake_mac(self, mac, bssid=None):
        self.fake_mac_arms += 1
        return ":".join(f"{b:02x}" for b in mac)

    async def clear_fake_mac(self) -> None:
        self.fake_mac_clears += 1

    def register_rx_callback(self, cb) -> None:
        pass

    def unregister_rx_callback(self, cb) -> None:
        pass


class _FakeArray:
    def __init__(self):
        self.access_points: dict = {}
        self.clients: dict = {}
        self.seeded_m1: list[bytes] = []
        self.injected_beacons: list[bytes] = []
        self.stray_beacons: dict = {}
        self.evil_twins: set = set()
        self.heard_aps: list[AccessPoint] = []

    def select_iface(self, channel):
        return None

    def lease(self, channel=None, iface=None, fake_mac=None, active_monitor=True, register_mac=True,
              bssid=None, enable_rx_acks=False):
        return Lease(self, iface, channel=channel, fake_mac=fake_mac, active_monitor=active_monitor,
                     register_mac=register_mac, bssid=bssid, enable_rx_acks=enable_rx_acks)

    async def wait_until(self, condition, timeout, poll=0.05):
        return bool(condition())

    def get_access_points(self, include_eviltwin=True):
        return [ap for ap in self.heard_aps if include_eviltwin or ap.bssid not in self.evil_twins]

    def record_injected_eapol(self, frame) -> None:
        self.seeded_m1.append(bytes(frame))

    def record_injected_beacon(self, frame, card_id, channel_hint) -> None:
        self.injected_beacons.append(bytes(frame))

    def ignore_stray_beacons(self, bssid, channel) -> None:
        self.stray_beacons[bssid] = channel

    def stop_ignoring_stray_beacons(self, bssid) -> None:
        self.stray_beacons.pop(bssid, None)

    def mark_evil_twin(self, bssid) -> None:
        self.evil_twins.add(bssid)

    def mark_leased(self, iface) -> None:
        pass

    def unmark_leased(self, iface) -> None:
        pass


def _target(ssid: str | None = _SSID, akm_suites: tuple[int, ...] = (2,),
            beacon: bytes | None = _BEACON) -> AccessPoint:
    return AccessPoint(bssid=_BSSID, ssid=ssid, channel=11,
                       last_beacon_frame=beacon, akm_suites=list(akm_suites), rsn_valid=True)


def _input(twin, punt, modes=(PuntMode.DEAUTH, PuntMode.CSA), period=0.5, bssid=_BSSID):
    return EvilTwinInput(twin_iface=twin, punt_iface=punt, twin_channel=1, twin_bssid=bssid,
                         ssid_bytes=_SSID.encode("utf-8"), punt_modes=modes, punt_period_sec=period)


def _crackable_hs():
    hs = Handshake(bssid=_BSSID, client_mac=_CLIENT, beacon_frame=_BEACON, akm_offered=[2])
    hs.messages.append(HandshakeMessage(raw=b"", msg_num=1, replay_hex="0000000000000005",
                                        nonce=b"\xaa" * 32, mic=bytes(16),
                                        eapol_payload=bytes(120), timestamp=1.0))
    hs.messages.append(HandshakeMessage(raw=b"", msg_num=2, replay_hex="0000000000000005",
                                        nonce=b"\x02" * 32, mic=b"\x11" * 16,
                                        eapol_payload=bytes(120), akm=2, timestamp=1.1))
    return hs


def _pmkid_hs():
    hs = Handshake(bssid=_BSSID, client_mac=_CLIENT, beacon_frame=_BEACON, akm_offered=[2])
    hs.pmkid, hs.pmkid_akm = b"\x33" * 16, 2       # crackable PSK PMKID, no 4-way pairs
    return hs


def _client_m2(snonce: bytes, bssid: bytes = _BSSID_B) -> bytes:
    payload = eapol_key(key_info=0x010A, key_len=0, replay=1, nonce=snonce, key_data=GENERIC_RSN_IE,
                        mic=bytes(range(16)))
    return data_header(to_ds=True, bssid=bssid, client=_CLIENT_B) + LLC_SNAP_EAPOL + payload


async def _capture_after_start(camp, ap_entry, hs) -> None:
    task = asyncio.create_task(camp._loop())
    await asyncio.sleep(0.05)
    ap_entry.handshakes[_CLIENT] = hs
    await asyncio.wait_for(task, timeout=1.0)


def test_visible_and_ineligible():
    assert EvilTwinCampaign.visible(_target())
    assert EvilTwinCampaign.visible(_target(ssid=None)) is False
    assert EvilTwinCampaign.visible(_target(akm_suites=())) is False
    # EAP, FILS, 802.1X-SHA-384, FT-802.1X-SHA-384, OWE, unknown, PSK-SHA384: shown, disabled.
    for akm_suites in ((1,), (1, 5, 12), (14,), (23,), (22,), (18,), (31,), (20,)):
        ap = _target(akm_suites=akm_suites)
        assert EvilTwinCampaign.visible(ap) is True
        assert (EvilTwinCampaign.ineligible_reason(ap)
                == "Needs a PSK or SAE network")
    for akm_suites in ((1, 2), (8,), (24,)):
        assert EvilTwinCampaign.ineligible_reason(_target(akm_suites=akm_suites)) is None
    assert EvilTwinCampaign.ineligible_reason(_target(beacon=None)) == "no beacon captured yet"
    assert (EvilTwinCampaign.ineligible_reason(_target(akm_suites=(1,), beacon=None))
            == "Needs a PSK or SAE network")


def test_default_punt_modes():
    all_modes = (PuntMode.DEAUTH, PuntMode.CSA, PuntMode.BTM)
    for capable, required, modes in (
        (False, False, all_modes),            # DISABLED
        (True, False, all_modes),             # OPTIONAL
        (True, True, (PuntMode.CSA,)),        # REQUIRED
        (False, True, (PuntMode.CSA,)),       # INVALID
    ):
        ap = AccessPoint(bssid=_BSSID, pmf_capable=capable, pmf_required=required)
        assert default_punt_modes(ap) == modes


def test_csa_target_channel():
    assert csa_target_channel(1) == 6                 # 2.4G decoy
    assert csa_target_channel(11) == 1
    assert csa_target_channel(36) == 40               # 5G target stays in-band
    assert csa_target_channel(56) == 36               # a DFS target's decoy is not DFS
    assert csa_target_channel(100) == 36
    assert csa_target_channel(11, 1) == 1             # preferred honored when off the AP's channel
    assert csa_target_channel(11, 11) == 1            # preferred == AP channel -> decoy (the no-op guard)


async def test_own_bssid_marks_twin_and_keys_capture_on_it():
    array, twin, punt = _FakeArray(), _FakeIface(), _FakeIface(11)
    own_b = bytes.fromhex("9483c48c3f79")            # target BSSID + 1 nibble: an own-BSSID twin
    own_s = "94:83:c4:8c:3f:79"
    array.access_points[own_s] = SimpleNamespace(handshakes={})
    camp = EvilTwinCampaign(array, _target(), _input(twin, punt, modes=(PuntMode.CSA,), bssid=own_s))
    assert camp.same_bssid is False
    assert camp.twin_bssid == own_s
    assert camp.twin_beacon[10:16] == own_b and camp.twin_beacon[16:22] == own_b  # Addr2/Addr3 rewritten
    await _capture_after_start(camp, array.access_points[own_s], _crackable_hs())  # on the twin entry
    assert own_s in array.evil_twins                    # hidden from the scanner
    assert array.injected_beacons == [camp.twin_beacon]  # the twin's AP record is seeded
    await camp.teardown()
    assert own_s in array.evil_twins                    # stays hidden after teardown (no re-attack)
    assert camp.captured


_ELEMID_CSA = 37


def _announced_switch(beacon: bytes) -> tuple[int, int]:
    """(new channel, count) from a beacon's Channel Switch Announcement."""
    body = next(b for tag, b, _raw in iter_information_elements(beacon, 36) if tag == _ELEMID_CSA)
    return body[1], body[2]


async def test_csa_return_counts_down_to_the_target_channel():
    array, twin, punt = _FakeArray(), _FakeIface(), _FakeIface(11)
    camp = EvilTwinCampaign(array, _target(), _input(twin, punt, modes=(PuntMode.CSA,)))
    await camp._csa_return()
    assert len(twin.sent) == BURST_SIZE
    switches = [_announced_switch(frame) for frame in twin.sent]
    assert switches == [(11, count) for count in range(BURST_SIZE - 1, -1, -1)]
    assert twin.sent[0][:2] == b"\x80\x00"                    # a beacon from our own BSS
    assert twin.sent[0][16:22] == camp.twin_bss.bssid


async def test_arms_punts_and_tears_down():
    array, twin, punt = _FakeArray(), _FakeIface(6), _FakeIface(6)
    array.access_points[_BSSID] = SimpleNamespace(handshakes={})   # nothing crackable yet
    camp = EvilTwinCampaign(array, _target(), _input(twin, punt, modes=(PuntMode.DEAUTH, PuntMode.CSA)))
    task = asyncio.create_task(camp._loop())
    await asyncio.sleep(0.05)
    camp.stopped = True
    await task
    await camp.teardown()
    assert twin.fake_mac_arms >= 1                    # twin armed on the exact BSSID
    assert twin.current_channel == 6                  # back on its pre-campaign channel
    assert twin.sent                                  # twin beaconed
    assert punt.current_channel == 6 and punt.sent    # punted, then back on its pre-campaign channel
    assert twin.fake_mac_clears == 1                  # torn down once
    assert array.injected_beacons == []               # same BSSID: the target's record is used
    assert not camp.captured


async def test_stops_on_crackable_handshake_captured_after_start():
    array, twin, punt = _FakeArray(), _FakeIface(), _FakeIface(11)
    array.access_points[_BSSID] = SimpleNamespace(handshakes={})
    camp = EvilTwinCampaign(array, _target(), _input(twin, punt, modes=(PuntMode.DEAUTH, PuntMode.CSA)))
    await _capture_after_start(camp, array.access_points[_BSSID], _crackable_hs())
    await camp.teardown()
    assert camp.captured


async def test_handshake_captured_before_start_does_not_stop_it():
    array, twin, punt = _FakeArray(), _FakeIface(), _FakeIface(11)
    array.access_points[_BSSID] = SimpleNamespace(handshakes={_CLIENT: _crackable_hs()})
    camp = EvilTwinCampaign(array, _target(), _input(twin, punt, modes=(PuntMode.DEAUTH, PuntMode.CSA)))
    task = asyncio.create_task(camp._loop())
    for _ in range(50):
        await asyncio.sleep(0)
    assert punt.sent                                   # got past the capture check and punted
    assert not task.done() and not camp.captured
    camp.stopped = True
    await task
    await camp.teardown()
    assert not camp.captured


async def test_stops_on_real_ap_handshake_with_distinct_twin():
    # Single-card/distinct twin: a 4-way sniffed on the REAL AP (target BSSID) after a punt kicks a
    # client back onto it also completes, not just a forged M2 on the twin's own BSSID.
    array, twin, punt = _FakeArray(), _FakeIface(), _FakeIface(11)
    array.access_points[_BSSID] = SimpleNamespace(handshakes={})
    camp = EvilTwinCampaign(array, _target(),
                            _input(twin, punt, modes=(PuntMode.DEAUTH,), bssid="94:83:c4:8c:3f:79"))
    assert camp.same_bssid is False
    await _capture_after_start(camp, array.access_points[_BSSID], _crackable_hs())
    assert camp.captured


async def test_stops_on_crackable_pmkid():
    array, twin, punt = _FakeArray(), _FakeIface(), _FakeIface(11)
    array.access_points[_BSSID] = SimpleNamespace(handshakes={})
    camp = EvilTwinCampaign(array, _target(), _input(twin, punt, modes=(PuntMode.DEAUTH,)))
    await _capture_after_start(camp, array.access_points[_BSSID], _pmkid_hs())
    assert camp.captured


def test_record_injected_m1_pairs_with_real_m2():
    sink = WlanSink()
    sink.update(WlanFrameParser.parse_80211_frame(_BEACON, -40), "card0", 11)
    ap = sink.access_points[_BSSID]
    assert ap.akm_suites == [2] and ap.last_beacon_frame == _BEACON

    sink.record_injected_eapol(eapol_m1(_BSSID_B, _CLIENT_B, b"\xaa" * 32, replay=1))
    sink.update(WlanFrameParser.parse_80211_frame(_client_m2(b"\x02" * 32), -40), "card0", 11)

    hs = ap.handshakes[_CLIENT]
    assert {m.msg_num for m in hs.messages} == {1, 2}
    assert crackable_pairs(hs)


class _SinkArray(_FakeArray):
    def __init__(self, sink: WlanSink):
        super().__init__()
        self.sink = sink
        self.access_points = sink.access_points

    def record_injected_eapol(self, frame) -> None:
        self.sink.record_injected_eapol(frame)

    def record_injected_beacon(self, frame, card_id, channel_hint) -> None:
        self.sink.record_injected_beacon(frame, card_id, channel_hint)


async def test_own_bssid_twin_m1_and_client_m2_make_a_capture_under_the_twin():
    twin_s, twin_b = "02:00:00:00:00:02", bytes.fromhex("020000000002")
    sink = WlanSink()
    sink.update(WlanFrameParser.parse_80211_frame(_BEACON, -40), "card0", 11)
    array, twin, punt = _SinkArray(sink), _FakeIface(), _FakeIface(11)
    camp = EvilTwinCampaign(array, _target(), _input(twin, punt, modes=(PuntMode.CSA,), bssid=twin_s))
    task = asyncio.create_task(camp._loop())
    await asyncio.sleep(0.05)
    twin_ap = sink.access_points[twin_s]
    assert twin_ap.ssid == _SSID and twin_ap.last_beacon_frame == camp.twin_beacon
    assert twin_s in array.evil_twins

    array.record_injected_eapol(eapol_m1(twin_b, _CLIENT_B, bytes.fromhex("aa" * 32), replay=1))
    sink.update(WlanFrameParser.parse_80211_frame(_client_m2(bytes.fromhex("02" * 32), twin_b), -40), "card0", 1)
    await asyncio.wait_for(task, timeout=1.0)
    await camp.teardown()

    assert camp.captured
    assert crackable_pairs(twin_ap.handshakes[_CLIENT])
    assert not sink.access_points[_BSSID].handshakes
    result = save_handshake(twin_ap, _CLIENT)
    assert result is not None and result.was_new
    assert result.path.read_text().split("*")[3] == "020000000002"   # hashline AP MAC is the twin


def test_record_injected_beacon_reuses_the_beacon_handler():
    twin_b = bytes.fromhex("020000000002")
    sink = WlanSink()
    bss = parse_bss_config(_BEACON, 1, twin_b, encryption=Encryption.WPA2_PSK)
    twin = build_beacon(bss, tsf=0)
    sink.record_injected_beacon(twin, "card0", 1)
    ap = sink.access_points["02:00:00:00:00:02"]
    assert ap.ssid == _SSID and ap.channel == 1 and ap.akm_suites == [2] and ap.beacons == 1


async def test_run_drives_loop_and_restores_channel():
    array, twin, punt = _FakeArray(), _FakeIface(6), _FakeIface(11)
    array.select_iface = lambda channel: punt        # the base _drive liveness election
    array.access_points[_BSSID] = SimpleNamespace(handshakes={})
    camp = EvilTwinCampaign(array, _target(), _input(twin, punt, modes=(PuntMode.CSA,)))
    try:
        assert camp.run(lambda _message: None) is True                    # claims the radio, schedules _drive
        await asyncio.sleep(0.05)
        await camp.stop()                            # cooperative stop, awaits teardown
    finally:
        Campaign.active = None
    assert twin.fake_mac_arms >= 1                    # _loop actually ran (not skipped)
    assert twin.current_channel == 6                 # teardown restored the twin channel
    assert punt.sent                                 # the CSA punt went out the TX card


def test_m2_pairs_with_the_resent_m1_whose_replay_counter_it_echoes():
    sink = WlanSink()
    sink.update(WlanFrameParser.parse_80211_frame(_BEACON, -40), "card0", 11)
    anonce = bytes.fromhex("aa" * 32)
    for replay in (1, 2, 3, 4):
        sink.record_injected_eapol(eapol_m1(_BSSID_B, _CLIENT_B, anonce, replay=replay))
    m2_payload = eapol_key(key_info=0x010A, key_len=0, replay=3, nonce=bytes.fromhex("02" * 32),
                           key_data=GENERIC_RSN_IE, mic=bytes(range(16)))
    m2 = data_header(to_ds=True, bssid=_BSSID_B, client=_CLIENT_B) + LLC_SNAP_EAPOL + m2_payload
    sink.update(WlanFrameParser.parse_80211_frame(m2, -40), "card0", 11)
    pairs = crackable_pairs(sink.access_points[_BSSID].handshakes[_CLIENT])
    assert len(pairs) == 1 and pairs[0].anonce_frame.replay_hex == "0000000000000003"


async def test_twin_bssid_already_beaconing_on_the_twin_channel_fails_the_start():
    twin_s = "02:00:00:00:00:02"
    array, twin, punt = _FakeArray(), _FakeIface(6), _FakeIface(11)
    array.heard_aps.append(AccessPoint(bssid=twin_s, channel=1))
    camp = EvilTwinCampaign(array, _target(), _input(twin, punt, bssid=twin_s))
    await camp._loop()
    await camp.teardown()
    assert camp.error is not None and camp.fakeap is None
    assert twin.fake_mac_arms == 0 and twin.current_channel == 6
    assert twin_s not in array.evil_twins


async def test_a_previous_twin_on_the_twin_bssid_does_not_fail_the_start():
    twin_s = "02:00:00:00:00:02"
    array, twin, punt = _FakeArray(), _FakeIface(6), _FakeIface(11)
    array.heard_aps.append(AccessPoint(bssid=twin_s, channel=1))
    array.evil_twins.add(twin_s)
    camp = EvilTwinCampaign(array, _target(), _input(twin, punt, modes=(), bssid=twin_s))
    task = asyncio.create_task(camp._loop())
    await asyncio.sleep(0.05)
    camp.stopped = True
    await task
    await camp.teardown()
    assert camp.error is None and twin.fake_mac_arms == 1
