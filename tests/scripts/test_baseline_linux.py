"""baseline_linux's monitor-interface lookup after ``airmon-ng start``."""
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_ROOT / "scripts" / "baseline"))

import baseline_linux  # noqa: E402

# airmon-ng renamed a long wlx… interface to wlan0mon; the base interface is gone.
_IW_RENAMED = """phy#9
\tInterface wlan0mon
\t\tifindex 25
\t\twdev 0x900000002
\t\taddr 02:00:00:00:00:01
\t\ttype monitor
"""

_IW_SAME_PHY = """phy#1
\tInterface wlp2s0
\t\ttype managed
phy#0
\tInterface wlan1mon
\t\ttype monitor
\tInterface wlan1
\t\ttype managed
"""


def test_renamed_monitor_has_no_same_phy_match():
    assert baseline_linux.parse_monitor_iface(_IW_RENAMED, "wlx020000000001") is None


def test_first_monitor_finds_the_renamed_interface():
    assert baseline_linux.parse_first_monitor(_IW_RENAMED) == "wlan0mon"


def test_first_monitor_none_without_a_monitor():
    assert baseline_linux.parse_first_monitor("phy#0\n\tInterface wlan0\n\t\ttype managed\n") is None


def test_same_phy_lookup_still_wins():
    assert baseline_linux.parse_monitor_iface(_IW_SAME_PHY, "wlan1") == "wlan1mon"


def test_setup_monitor_returns_and_brings_up_the_renamed_interface(monkeypatch):
    class _Run:
        def __init__(self, stdout=""):
            self.stdout, self.returncode = stdout, 0

    calls = []

    def fake_run(cmd, **_kw):
        calls.append(cmd)
        return _Run(_IW_RENAMED if cmd[:2] == ["iw", "dev"] else "")

    monkeypatch.setattr(baseline_linux.subprocess, "run", fake_run)
    monkeypatch.setattr(baseline_linux.time, "sleep", lambda _s: None)
    assert baseline_linux.setup_monitor("wlx020000000001") == "wlan0mon"
    assert ["sudo", "ip", "link", "set", "wlan0mon", "up"] in calls
