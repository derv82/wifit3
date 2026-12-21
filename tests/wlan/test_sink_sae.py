"""The sink keeps an AP's own SAE Commits, keyed by scalar."""
import struct

from wifit3.dot11.ie import SaePwe
from wifit3.dot11.mac import mac_header, str_to_mac
from wifit3.dot11.parser import WlanFrameParser
from wifit3.dot11.sae import AUTH_SAE, AUTH_TR_SEQ_SAE_COMMIT, SaeGroup, SaeCommitStatus
from wifit3.wlan.sink import WlanSink

from tests.frames import pkt

BSSID = "aa:bb:cc:dd:ee:ff"
STATION = "02:00:00:00:00:02"
CARD = "wlan0"
_ELEMENT_X = 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff
_ELEMENT_Y = 0xdeadbeef00000000000000000000000000000000000000000000000000000001


def _beacon(sae_pwe: SaePwe = SaePwe.HUNT_AND_PECK_ONLY):
    return pkt({"type": "beacon", "bssid": BSSID, "source": BSSID, "dest": "ff:ff:ff:ff:ff:ff",
                "rssi": -40, "ssid": "Test_SSID", "channel": 6, "encryption": "WPA3",
                "sae_pwe": sae_pwe})


def _commit_frame(sender: str, receiver: str, scalar: int, status: int = 126,
                  group: SaeGroup = SaeGroup.P256) -> bytes:
    """An Authentication frame in the AP's direction, so addr3 is the sender's BSSID."""
    sender_bytes, receiver_bytes = str_to_mac(sender), str_to_mac(receiver)
    header = mac_header(b"\xb0\x00", receiver_bytes, sender_bytes, str_to_mac(BSSID))
    body = struct.pack("<HHHH", AUTH_SAE, AUTH_TR_SEQ_SAE_COMMIT, status, group)
    return header + body + b"".join(value.to_bytes(group.prime_length, "big")
                                    for value in (scalar, _ELEMENT_X, _ELEMENT_Y))


def _feed(sink: WlanSink, frame: bytes) -> None:
    parsed = WlanFrameParser.parse_80211_frame(frame, 0)
    assert parsed is not None
    sink.update(parsed, CARD)


def test_an_ap_commit_is_kept_keyed_by_its_scalar():
    sink = WlanSink()
    sink.update(_beacon(), CARD)
    _feed(sink, _commit_frame(BSSID, STATION, 0x1234))
    ap = sink.access_points[BSSID]
    assert list(ap.sae_commits) == [f"{0x1234:064x}"]
    commit = ap.sae_commits[f"{0x1234:064x}"]
    assert commit.method == SaeCommitStatus.HASH_TO_ELEMENT and commit.group == SaeGroup.P256
    assert commit.sender == str_to_mac(BSSID) and commit.receiver == str_to_mac(STATION)


def test_a_retransmitted_commit_collapses_onto_the_first():
    sink = WlanSink()
    sink.update(_beacon(), CARD)
    for _ in range(3):
        _feed(sink, _commit_frame(BSSID, STATION, 0x1234))
    assert len(sink.access_points[BSSID].sae_commits) == 1


def test_a_hunting_and_pecking_commit_is_kept_too():
    sink = WlanSink()
    sink.update(_beacon(), CARD)
    _feed(sink, _commit_frame(BSSID, STATION, 0x4321, status=0))
    assert sink.access_points[BSSID].sae_commits[f"{0x4321:064x}"].method == SaeCommitStatus.HUNT_AND_PECK


def test_a_commit_in_another_group_is_kept_too():
    sink = WlanSink()
    sink.update(_beacon(), CARD)
    _feed(sink, _commit_frame(BSSID, STATION, 0x5678, group=SaeGroup.P384))
    assert sink.access_points[BSSID].sae_commits[f"{0x5678:064x}"].group == SaeGroup.P384


def test_a_stations_own_commit_is_ignored():
    sink = WlanSink()
    sink.update(_beacon(), CARD)
    station_frame = (mac_header(b"\xb0\x00", str_to_mac(BSSID), str_to_mac(STATION),
                                str_to_mac(BSSID))
                     + struct.pack("<HHHH", AUTH_SAE, AUTH_TR_SEQ_SAE_COMMIT, 126, SaeGroup.P256)
                     + b"".join(v.to_bytes(32, "big") for v in (0x9999, _ELEMENT_X, _ELEMENT_Y)))
    _feed(sink, station_frame)
    assert sink.access_points[BSSID].sae_commits == {}


def test_commits_from_an_unknown_ap_are_dropped():
    sink = WlanSink()
    _feed(sink, _commit_frame(BSSID, STATION, 0x1234))
    assert BSSID not in sink.access_points


def test_the_stored_commits_are_capped():
    sink = WlanSink()
    sink.update(_beacon(), CARD)
    for scalar in range(1, WlanSink.SAE_COMMITS_MAX + 5):
        _feed(sink, _commit_frame(BSSID, STATION, scalar))
    assert len(sink.access_points[BSSID].sae_commits) == WlanSink.SAE_COMMITS_MAX


def test_only_a_frame_that_shows_h2e_updates_sae_pwe():
    sink = WlanSink()
    sink.update(_beacon(), CARD)
    ap = sink.access_points[BSSID]
    assert ap.sae_pwe == SaePwe.HUNT_AND_PECK_ONLY
    for sae_pwe, expected in [(SaePwe.BOTH, SaePwe.BOTH),
                              (SaePwe.HUNT_AND_PECK_ONLY, SaePwe.BOTH),
                              (SaePwe.HASH_TO_ELEMENT_ONLY, SaePwe.HASH_TO_ELEMENT_ONLY)]:
        sink.update(_beacon(sae_pwe), CARD)
        assert ap.sae_pwe == expected


def test_commit_statuses_to_and_from_the_ap_are_observed():
    sink = WlanSink()
    sink.update(_beacon(), CARD)
    _feed(sink, _commit_frame(STATION, BSSID, 0x1111, status=0))
    _feed(sink, _commit_frame(BSSID, STATION, 0x2222, status=127))
    assert sink.access_points[BSSID].observed_sae_methods == {
        SaeCommitStatus.HUNT_AND_PECK, SaeCommitStatus.HASH_TO_ELEMENT_PUBLIC_KEY}


def test_commits_to_or_from_our_own_mac_are_not_observed():
    sink = WlanSink()
    sink.update(_beacon(), CARD)
    sink.register_own_mac(STATION)
    _feed(sink, _commit_frame(BSSID, STATION, 0x3333, status=126))
    assert sink.access_points[BSSID].observed_sae_methods == set()
