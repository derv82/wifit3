"""The CFG_PARAM_ACK wait is bounded by time, as the vendor's wait_halmac_event
(DEFAULT_INDICATOR_TIMELMT, hal_halmac.c:28), not by how many bulk-IN reads it took."""
import pytest

from wifit3.chips.rtl8822cu import phy

RX_FRAME = b"rx"
ACK = b"ack"
SEQ = 2
OFFSET_ACCUM = 0x10
VALUE_ACCUM = 0x20


@pytest.fixture
def bulk_in_reads(monkeypatch):
    reads = []
    monkeypatch.setattr(phy, "read_rx_burst", lambda dev, bulk_in, timeout_ms: reads.pop(0))
    monkeypatch.setattr(phy, "_parse_cfg_param_ack",
                        lambda buf: (SEQ, 0, OFFSET_ACCUM, VALUE_ACCUM) if buf == ACK else None)
    return reads


def test_rx_frames_before_the_ack_do_not_end_the_wait(bulk_in_reads):
    bulk_in_reads.extend([RX_FRAME] * 20 + [ACK])
    phy._wait_cfg_param_ack(None, 0x84, SEQ, OFFSET_ACCUM, VALUE_ACCUM)
    assert bulk_in_reads == []


def test_no_ack_within_the_time_limit_raises(bulk_in_reads, monkeypatch):
    clock = [0.0, 0.5, 1.5]
    monkeypatch.setattr(phy.time, "monotonic", lambda: clock.pop(0) if len(clock) > 1 else clock[0])
    bulk_in_reads.extend([RX_FRAME, RX_FRAME])
    with pytest.raises(RuntimeError, match="no FW ACK within 1000 ms"):
        phy._wait_cfg_param_ack(None, 0x84, SEQ, OFFSET_ACCUM, VALUE_ACCUM)
