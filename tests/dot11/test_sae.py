"""SAE Commit frame build / parse (802.11-2020 9.4.1.x)."""
import struct

from wifit3.dot11.packet import AuthPacket
from wifit3.dot11.parser import WlanFrameParser
from wifit3.dot11.sae import (GROUP_P256, PweMethod, SaeCommit, anti_clogging_token,
                              build_sae_commit, parse_sae_commit, sae_commit_group)

_STATION = bytes.fromhex("02aabbccddee")
_BSSID = bytes.fromhex("020000000001")
_COMMIT = SaeCommit(sender=_STATION, receiver=_BSSID, method=PweMethod.HUNT_AND_PECK,
                    group=GROUP_P256, scalar=0x1122334455667788 << 192, element_x=3, element_y=4)
_TOKEN_REQUEST = b"\xb0\x00" + bytes(22) + struct.pack("<HHHH", 3, 1, 76, GROUP_P256)


def _auth_packet(frame: bytes) -> AuthPacket:
    packet = WlanFrameParser.parse_80211_frame(frame, 0)
    assert isinstance(packet, AuthPacket)
    return packet


def test_commit_round_trip_hunting_and_pecking():
    assert parse_sae_commit(_auth_packet(build_sae_commit(_COMMIT))) == _COMMIT


def test_commit_round_trip_hash_to_element():
    commit = SaeCommit(sender=_STATION, receiver=_BSSID, method=PweMethod.HASH_TO_ELEMENT,
                       group=GROUP_P256, scalar=5, element_x=6, element_y=7)
    assert parse_sae_commit(_auth_packet(build_sae_commit(commit))) == commit


def test_commit_is_addressed_to_the_access_point():
    frame = build_sae_commit(_COMMIT)
    assert frame[4:10] == _BSSID and frame[10:16] == _STATION and frame[16:22] == _BSSID


def test_hunting_and_pecking_token_precedes_the_scalar():
    frame = build_sae_commit(_COMMIT, b"TOKEN")
    assert frame[32:37] == b"TOKEN"
    assert len(frame) == len(build_sae_commit(_COMMIT)) + 5


def test_hash_to_element_token_is_a_trailing_container():
    commit = SaeCommit(sender=_STATION, receiver=_BSSID, method=PweMethod.HASH_TO_ELEMENT,
                       group=GROUP_P256, scalar=5, element_x=6, element_y=7)
    assert build_sae_commit(commit, b"TOKEN").endswith(bytes([255, 6, 93]) + b"TOKEN")


def test_commit_without_elements_has_no_password_identifier():
    assert parse_sae_commit(_auth_packet(build_sae_commit(_COMMIT))).password_identifier == b""


def test_parse_reads_the_password_identifier():
    frame = build_sae_commit(_COMMIT) + bytes([255, 1 + 5, 33]) + b"alice"
    assert parse_sae_commit(_auth_packet(frame)).password_identifier == b"alice"


def test_parse_skips_rejected_groups_before_the_password_identifier():
    rejected_groups = bytes([255, 1 + 2, 92]) + struct.pack("<H", 20)
    frame = build_sae_commit(_COMMIT) + rejected_groups + bytes([255, 1 + 3, 33]) + b"bob"
    assert parse_sae_commit(_auth_packet(frame)).password_identifier == b"bob"


def test_parse_ignores_an_element_that_runs_past_the_frame():
    frame = build_sae_commit(_COMMIT) + bytes([255, 40, 33]) + b"short"
    assert parse_sae_commit(_auth_packet(frame)).password_identifier == b""


def test_parse_rejects_another_group():
    frame = bytearray(build_sae_commit(_COMMIT))
    frame[30:32] = struct.pack("<H", 20)
    assert parse_sae_commit(_auth_packet(bytes(frame))) is None


def test_sae_commit_group_names_another_group():
    frame = bytearray(build_sae_commit(_COMMIT))
    frame[30:32] = struct.pack("<H", 20)
    assert sae_commit_group(_auth_packet(bytes(frame))) == 20


def test_parse_rejects_a_confirm():
    frame = bytearray(build_sae_commit(_COMMIT))
    frame[26:28] = struct.pack("<H", 2)
    assert parse_sae_commit(_auth_packet(bytes(frame))) is None


def test_parse_rejects_another_status():
    frame = bytearray(build_sae_commit(_COMMIT))
    frame[28:30] = struct.pack("<H", 1)
    assert parse_sae_commit(_auth_packet(bytes(frame))) is None


def test_parse_rejects_a_truncated_commit():
    assert parse_sae_commit(_auth_packet(build_sae_commit(_COMMIT)[:-1])) is None


def test_anti_clogging_token_bare_and_in_its_container():
    assert anti_clogging_token(_auth_packet(_TOKEN_REQUEST + b"RAWTOKEN")) == b"RAWTOKEN"
    container = bytes([255, 6, 93]) + b"TOKEN"
    assert anti_clogging_token(_auth_packet(_TOKEN_REQUEST + container)) == b"TOKEN"
    assert anti_clogging_token(_auth_packet(_TOKEN_REQUEST)) == b""


def test_a_commit_carries_no_anti_clogging_token():
    assert anti_clogging_token(_auth_packet(build_sae_commit(_COMMIT))) == b""
