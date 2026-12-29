"""parse-quality probe: BSSID OUI sanity must be scored only on frames whose
addr3 is a real AP identity (beacons, probe responses).

A probe request / assoc request / broadcast data frame legitimately carries a
broadcast or multicast addr3, so scoring those as "garbage" measured the air
(how many such frames were around), not decode corruption — the regression this
guards against.
"""
import sys
from pathlib import Path
from types import SimpleNamespace

_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_ROOT / "src"))
sys.path.insert(0, str(_ROOT / "scripts" / "rx"))

from probes.parse_quality import ParseQualityProbe, _bssid_sane  # noqa: E402


def _pkt(type_, bssid, channel=None):
    return SimpleNamespace(type=type_, bssid=bssid,
                           elements=SimpleNamespace(channel=channel))


def _probe(tuned=1):
    p = ParseQualityProbe()
    p._iface = SimpleNamespace(current_channel=tuned)
    return p


def test_bssid_sane_rejects_broadcast_and_accepts_unicast():
    assert _bssid_sane("ff:ff:ff:ff:ff:ff") is False
    assert _bssid_sane("01:00:5e:00:00:16") is False      # multicast
    assert _bssid_sane("aa:bb:cc:11:22:33") is True


def test_broadcast_probe_request_is_not_scored_as_garbage():
    p = _probe()
    p._on_raw(_pkt("probe_req", "ff:ff:ff:ff:ff:ff"))
    r = p.finalize()
    assert r["total"] == 1
    assert r["oui_checked"] == 0
    assert r["oui_garbage"] == 0


def test_broadcast_data_frame_is_not_scored_as_garbage():
    p = _probe()
    p._on_raw(_pkt("data", "ff:ff:ff:ff:ff:ff"))
    assert p.finalize()["oui_garbage"] == 0


def test_beacon_with_unicast_bssid_is_sane():
    p = _probe()
    p._on_raw(_pkt("beacon", "aa:bb:cc:11:22:33"))
    r = p.finalize()
    assert r["oui_checked"] == 1 and r["oui_sane"] == 1 and r["oui_garbage"] == 0


def test_beacon_with_broadcast_bssid_is_garbage():
    p = _probe()
    p._on_raw(_pkt("beacon", "ff:ff:ff:ff:ff:ff"))
    r = p.finalize()
    assert r["oui_checked"] == 1 and r["oui_garbage"] == 1


def test_probe_response_bssid_is_scored():
    p = _probe()
    p._on_raw(_pkt("probe_resp", "00:00:00:00:00:00"))
    assert p.finalize()["oui_garbage"] == 1


def test_verdict_denominator_is_ap_identity_frames_not_total():
    p = _probe()
    for _ in range(50):
        p._on_raw(_pkt("probe_req", "ff:ff:ff:ff:ff:ff"))   # all legitimate broadcast
    p._on_raw(_pkt("beacon", "aa:bb:cc:11:22:33"))           # one clean AP-identity frame
    r = p.finalize()
    line = p.verdict_lines(r, SimpleNamespace())[0]
    assert "0/1 garbage" in line
    assert "OK" in line
