"""Streaming per-AP pcap writer (persist/live_capture.py): BSSID filtering, incremental
writes, and a file that re-reads with the right frames and timestamps."""

from types import SimpleNamespace

from wifit3.persist.live_capture import LiveCapture
from wifit3.persist.pcap import read_pcap


def _pkt(bssid: str, raw: bytes) -> SimpleNamespace:
    return SimpleNamespace(bssid=bssid, raw=raw)


def test_live_capture_writes_only_the_filtered_bssid(tmp_path):
    path = tmp_path / "AP_dump.pcap"
    cap = LiveCapture(path, "AA:BB:CC:DD:EE:FF")        # filter stored lower-cased
    frame = b"\x80\x00" + b"\x11" * 30

    cap.feed(_pkt("aa:bb:cc:dd:ee:ff", frame), 1_000.5)
    cap.feed(_pkt("11:22:33:44:55:66", b"\x08\x00" + b"\x22" * 20), 1_001.0)   # other AP: dropped
    cap.feed(_pkt("aa:bb:cc:dd:ee:ff", b""), 1_002.0)                          # empty: dropped

    assert cap.frame_count == 1
    assert cap.close() == 1

    records = list(read_pcap(path))
    assert len(records) == 1
    read_frame, timestamp = records[0]
    assert read_frame == frame
    assert abs(timestamp - 1_000.5) < 1e-6


def test_live_capture_is_valid_before_close(tmp_path):
    """A capture read while still open (abrupt stop) still yields the flushed frames."""
    path = tmp_path / "AP_dump.pcap"
    cap = LiveCapture(path, "aa:bb:cc:dd:ee:ff")
    for i in range(3):
        cap.feed(_pkt("aa:bb:cc:dd:ee:ff", b"\x80\x00" + bytes([i]) * 28), 2_000.0 + i)
    cap.close()

    assert cap.frame_count == 3
    assert len(list(read_pcap(path))) == 3
