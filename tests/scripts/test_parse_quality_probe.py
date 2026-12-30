"""parse-quality probe: only beacons and probe responses count towards BSSID sanity."""
import argparse
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts" / "rx"))

from probes.parse_quality import ParseQualityProbe  # noqa: E402
from wifit3.dot11.ap import BssConfig, Encryption, build_beacon, build_probe_response  # noqa: E402
from wifit3.dot11.mac import BROADCAST_MAC, mac_header  # noqa: E402
from wifit3.dot11.parser import WlanFrameParser  # noqa: E402

AP = bytes.fromhex("021122334455")
CLIENT = bytes.fromhex("02aabbccddee")
PROBE_REQUEST = mac_header(b"\x40\x00", BROADCAST_MAC, CLIENT, BROADCAST_MAC) + b"\x00\x00\x01\x01\x82"


def beacon(bssid: bytes) -> bytes:
    return build_beacon(BssConfig(bssid, b"TestNet", 1, Encryption.OPEN), tsf=0)


def probe_response(bssid: bytes) -> bytes:
    return build_probe_response(BssConfig(bssid, b"TestNet", 1, Encryption.OPEN), CLIENT, tsf=0)


def probe_after(*frames: bytes) -> ParseQualityProbe:
    probe = ParseQualityProbe()
    for frame in frames:
        packet = WlanFrameParser.parse_80211_frame(frame, -40)
        assert packet is not None
        probe._on_raw(packet)
    return probe


def verdict(probe: ParseQualityProbe) -> str:
    return probe.verdict_lines(probe.finalize(), argparse.Namespace())[0]


def test_broadcast_probe_requests_do_not_count():
    probe = probe_after(*[PROBE_REQUEST] * 50, beacon(AP))
    assert "OK" in verdict(probe)
    assert "0/1 " in verdict(probe)


@pytest.mark.parametrize("build", [beacon, probe_response])
@pytest.mark.parametrize("bssid", [BROADCAST_MAC, bytes.fromhex("adf4a4000001"), bytes(6)])
def test_an_impossible_ap_bssid_is_garbage(build, bssid):
    probe = probe_after(build(bssid), build(AP))
    assert "WARN" in verdict(probe)
    assert "1/2 " in verdict(probe)
    assert probe.finalize()["garbage_examples"] == [bssid.hex(":")]


def test_nothing_to_check_is_not_ok():
    assert "OK" not in verdict(probe_after(PROBE_REQUEST))
