"""find_handshakes() on the small pcaps of tests/fixtures/handshake_cases.py."""
import functools
from collections import defaultdict
from typing import NamedTuple

import pytest

from tests.fixtures.handshake_cases import CASES
from tests.fixtures.make_handshake_pcaps import FOLDER, SSID, HandshakeCase, HandshakeLabel
from tests.fixtures.simulated_handshakes import SIMULATED_CASES
from wifit3.crack.four_way_handshake import ANonceHeard, Handshake, find_handshakes
from wifit3.crack.hc22000_format import parse_hc22000
from wifit3.crack.wpa_psk import psk_matches
from wifit3.dot11.eapol import MIC_LEN, set_mic
from wifit3.dot11.packet import BeaconPacket, EapolPacket
from wifit3.dot11.parser import WlanFrameParser
from wifit3.persist.pcap.reader import read_pcap
from wifit3.persist.pcap.writer import write_pcap

# These fail. Take a case out once it passes.
NOT_HANDLED = {
    # A late M2: the AP already sent its next message
    "random_older_m1_of_another_connection_with_the_m2s_counter",
    "random_new_anonce_for_every_m1_late_m2",
    "random_m2_resent_after_the_m3",
    "random_m3_heard_before_its_m2",
    # Another connection's M1 fits exactly, the right M3 doesn't
    "random_old_m1_fits_better_than_the_right_m3",
    # An M4 with the client's nonce, or an M2 that looks like an M4
    "random_m1_m4_with_the_clients_nonce_m3_resent",
    "random_m2_without_key_data",
    # A repeater
    "random_repeater",
    # hcxpcapngtool cracks a connection more: an M2 that needs an ANonce another M2 has
    "simulated_incremental_le_deauth_attack",
}
HANDLED = [case for case in CASES if case.name not in NOT_HANDLED]


def params(cases: list[HandshakeCase]) -> list:
    return [pytest.param(case, id=case.name, marks=[pytest.mark.xfail(strict=True)] if case.name in NOT_HANDLED else [])
            for case in cases]


class HcxHashline(NamedTuple):
    mic: bytes
    client_mac: str
    anonce: bytes
    message_pair: int


@pytest.fixture(scope="module")
def hcx_hashlines() -> dict[str, list[HcxHashline]]:
    """Per pcap, what hcxpcapngtool --all --nonce-error-corrections=8 wrote (tests/fixtures/run_hcxpcapngtool.sh)."""
    hashlines = defaultdict(list)
    for line in (FOLDER / "hcxpcapngtool.txt").read_text(encoding="utf-8").splitlines()[1:]:
        name, options, mic, client_mac, anonce, message_pair = line.split(" ")
        if options == "all":
            hashlines[name].append(HcxHashline(bytes.fromhex(mic), client_mac, bytes.fromhex(anonce), int(message_pair, 16)))
    return hashlines


@functools.cache
def eapol_packets_in(case: HandshakeCase) -> tuple[EapolPacket, ...]:
    case.records()      # fills in what each MIC was made with
    packets = []
    for frame, timestamp in read_pcap(case.path):
        packet = WlanFrameParser.parse_80211_frame(frame, -50)
        if isinstance(packet, BeaconPacket):
            assert packet.elements.rsn is not None and packet.elements.rsn.akm_suites == case.akms
        elif isinstance(packet, EapolPacket):
            packet.timestamp = timestamp
            packets.append(packet)
    return tuple(packets)


def cracks(case: HandshakeCase, m2: EapolPacket, anonce: bytes, message_pair: int) -> bool:
    """The hashline cracks with the password the client used."""
    ft_fields = f"*{m2.mdid.hex()}*{m2.r0khid.hex()}*{m2.r1khid.hex()}" if m2.mdid else ""
    line = parse_hc22000(
        f"WPA*{'04' if ft_fields else '02'}*{m2.mic.hex()}*{m2.bssid.replace(':', '')}*{m2.client_mac.replace(':', '')}*{SSID.hex()}"
        f"*{anonce.hex()}*{set_mic(m2.payload, bytes(MIC_LEN)).hex()}*{message_pair:02x}{ft_fields}")
    if line is None:
        return False    # an FT-PSK M2 without all its IDs
    return psk_matches(case.passwords[m2.mic], line)


def handshakes_in(case: HandshakeCase) -> list[Handshake]:
    packets_by_client = defaultdict(list)
    for packet in eapol_packets_in(case):
        packets_by_client[packet.client_mac].append(packet)
    handshakes: list[Handshake] = []
    for packets in packets_by_client.values():
        handshakes += find_handshakes(packets, case.anonce_pattern)
    return handshakes


def handshake_cracks(case: HandshakeCase, handshake: Handshake) -> bool:
    """With nonce correction, unless the ANonce is certain."""
    is_certain = handshake.anonce_heard is ANonceHeard.BEFORE_AND_AFTER
    message_pair = 0 if is_certain else int(case.anonce_pattern)
    return handshake.is_akm_crackable and cracks(case, handshake.m2, handshake.anonce_message.nonce, message_pair)


def label(handshake: Handshake) -> HandshakeLabel:
    """What the test cases call it."""
    if not handshake.is_akm_crackable:
        return HandshakeLabel.NOT_CRACKABLE
    if handshake.anonce_heard is ANonceHeard.BEFORE_AND_AFTER:
        return HandshakeLabel.CRACKABLE
    return HandshakeLabel.MIGHT_NOT_CRACK


@pytest.mark.parametrize("case", CASES + SIMULATED_CASES, ids=lambda case: case.name)
def test_pcap_has_the_frames_of_its_case(case, tmp_path):
    """To write the pcaps again: tests/fixtures/make_handshake_pcaps.py."""
    write_pcap(tmp_path / "case.pcap", case.records())
    assert case.path.read_bytes() == (tmp_path / "case.pcap").read_bytes()


@pytest.mark.parametrize("case", params(CASES))
def test_finds_the_expected_handshakes(case):
    found = {(label(handshake), handshake.anonce_message.nonce, handshake.ap_accepted_password, handshake_cracks(case, handshake))
             for handshake in handshakes_in(case)}
    assert found == {(expected.label, case.anonce(expected.anonce), expected.ap_accepted_password, expected.cracks) for expected in case.expected}


@pytest.mark.parametrize("case", CASES + SIMULATED_CASES, ids=lambda case: case.name)
def test_an_anonce_heard_before_and_after_the_m2_is_the_right_one(case):
    for handshake in handshakes_in(case):
        if handshake.anonce_heard is ANonceHeard.BEFORE_AND_AFTER:
            assert case.anonces[handshake.m2.mic] == handshake.anonce_message.nonce


@pytest.mark.parametrize("case", CASES + SIMULATED_CASES, ids=lambda case: case.name)
def test_anonce_heard_before_or_after_the_m2(case):
    for handshake in handshakes_in(case):
        if handshake.anonce_heard is ANonceHeard.BEFORE:
            assert handshake.anonce_message.timestamp <= handshake.m2.timestamp
        elif handshake.anonce_heard is ANonceHeard.AFTER:
            assert handshake.anonce_message.timestamp >= handshake.m2.timestamp


@pytest.mark.parametrize("case", HANDLED, ids=lambda case: case.name)
def test_every_difference_from_hcxpcapngtool_has_a_reason(case, hcx_hashlines):
    ours = {(handshake.m2.client_mac.replace(":", ""), handshake.anonce_message.nonce) for handshake in handshakes_in(case)}
    theirs = {(line.client_mac, line.anonce) for line in hcx_hashlines[case.name]}
    assert (ours != theirs) == bool(case.hcx_difference), f"ours {ours}, hcxpcapngtool's {theirs}"


@pytest.mark.parametrize("case", params(HANDLED + SIMULATED_CASES))
def test_finds_every_connection_hcxpcapngtool_can_crack(case, hcx_hashlines):
    m2s = {packet.mic: packet for packet in eapol_packets_in(case) if packet.msg_num in (2, 4)}
    ours = {case.anonces[handshake.m2.mic] for handshake in handshakes_in(case) if handshake_cracks(case, handshake)}
    theirs = {case.anonces[line.mic] for line in hcx_hashlines[case.name]
              if cracks(case, m2s[line.mic], line.anonce, line.message_pair)}
    assert (theirs <= ours) != case.only_hcx_cracks
