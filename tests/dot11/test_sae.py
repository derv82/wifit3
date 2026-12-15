"""SAE Commit frame build / parse (802.11-2020 9.4.1.x)."""
import struct

from wifit3.dot11.sae import (GROUP_P256, STATUS_SAE_HASH_TO_ELEMENT, SaeCommit,
                              anti_clogging_token, build_sae_commit, parse_sae_commit)

_STATION = bytes.fromhex("02aabbccddee")
_BSSID = bytes.fromhex("020000000001")
_COMMIT = SaeCommit(sender=_STATION, receiver=_BSSID, status=0, group=GROUP_P256,
                    scalar=0x1122334455667788 << 192, element_x=3, element_y=4)
_TOKEN_REQUEST = bytes(24) + struct.pack("<HHHH", 3, 1, 76, GROUP_P256)


def test_commit_round_trip_hunting_and_pecking():
    assert parse_sae_commit(build_sae_commit(_COMMIT)) == _COMMIT


def test_commit_round_trip_hash_to_element():
    commit = SaeCommit(sender=_STATION, receiver=_BSSID, status=STATUS_SAE_HASH_TO_ELEMENT,
                       group=GROUP_P256, scalar=5, element_x=6, element_y=7)
    assert parse_sae_commit(build_sae_commit(commit)) == commit


def test_commit_is_addressed_to_the_access_point():
    frame = build_sae_commit(_COMMIT)
    assert frame[4:10] == _BSSID and frame[10:16] == _STATION and frame[16:22] == _BSSID


def test_hunting_and_pecking_token_precedes_the_scalar():
    frame = build_sae_commit(_COMMIT, b"TOKEN")
    assert frame[32:37] == b"TOKEN"
    assert len(frame) == len(build_sae_commit(_COMMIT)) + 5


def test_hash_to_element_token_is_a_trailing_container():
    commit = SaeCommit(sender=_STATION, receiver=_BSSID, status=STATUS_SAE_HASH_TO_ELEMENT,
                       group=GROUP_P256, scalar=5, element_x=6, element_y=7)
    assert build_sae_commit(commit, b"TOKEN").endswith(bytes([255, 6, 93]) + b"TOKEN")


def test_parse_rejects_another_group():
    frame = bytearray(build_sae_commit(_COMMIT))
    frame[30:32] = struct.pack("<H", 20)
    assert parse_sae_commit(bytes(frame)) is None


def test_parse_rejects_a_confirm():
    frame = bytearray(build_sae_commit(_COMMIT))
    frame[26:28] = struct.pack("<H", 2)
    assert parse_sae_commit(bytes(frame)) is None


def test_parse_rejects_a_truncated_commit():
    assert parse_sae_commit(build_sae_commit(_COMMIT)[:-1]) is None


def test_anti_clogging_token_bare_and_in_its_container():
    assert anti_clogging_token(_TOKEN_REQUEST + b"RAWTOKEN") == b"RAWTOKEN"
    assert anti_clogging_token(_TOKEN_REQUEST + bytes([255, 6, 93]) + b"TOKEN") == b"TOKEN"
    assert anti_clogging_token(_TOKEN_REQUEST) == b""
