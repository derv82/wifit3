import errno
import logging
from unittest.mock import MagicMock

import pytest
import usb.core

import wifit3.chips.rt3070.driver as drv
from wifit3.errors import is_device_gone


def _driver_with_failing_send_frame(monkeypatch, error: usb.core.USBError) -> drv.RT3070Driver:
    def failing_send_frame(*_a, **_kw):
        raise error

    monkeypatch.setattr(drv.tx, "send_frame", failing_send_frame)
    return drv.RT3070Driver(MagicMock())


def test_a_failed_bulk_out_drops_the_frame(monkeypatch, caplog):
    """rt2x00usb_kick_tx_entry marks a failed URB ENTRY_DATA_IO_FAILED and carries on (rt2x00usb.c:330-336)."""
    d = _driver_with_failing_send_frame(monkeypatch, usb.core.USBError("timeout", errno=errno.ETIMEDOUT))
    d._do_inject(bytes(24))
    assert [r for r in caplog.records if r.levelno > logging.DEBUG] == []


def test_an_unplug_during_bulk_out_propagates(monkeypatch):
    d = _driver_with_failing_send_frame(monkeypatch, usb.core.USBError("no device", errno=errno.ENODEV))
    with pytest.raises(usb.core.USBError):
        d._do_inject(bytes(24))
    assert d.transport.device_present is False


def test_enoent_during_bulk_out_marks_the_device_gone(monkeypatch):
    """rt2x00usb_check_usb_error: -ENOENT is gone as -ENODEV (rt2x00usb.c:25-26, 330-333)."""
    d = _driver_with_failing_send_frame(monkeypatch, usb.core.USBError("not found", errno=errno.ENOENT))
    with pytest.raises(usb.core.USBError) as excinfo:
        d._do_inject(bytes(24))
    assert is_device_gone(excinfo.value)
    assert d.transport.device_present is False


def test_once_the_device_is_gone_inject_raises_without_sending(monkeypatch):
    sent = []
    monkeypatch.setattr(drv.tx, "send_frame", lambda *a, **kw: sent.append(a))
    d = drv.RT3070Driver(MagicMock())
    d.transport.device_present = False
    with pytest.raises(usb.core.USBError) as excinfo:
        d._do_inject(bytes(24))
    assert is_device_gone(excinfo.value)
    assert sent == []


def _qid_and_ep(monkeypatch, frames: list[bytes]) -> list[tuple[int, int]]:
    sent = []
    monkeypatch.setattr(drv.tx, "send_frame", lambda dev, ep, frame, qid, entry_idx, **kw: sent.append((qid, ep)))
    d = drv.RT3070Driver(MagicMock())
    d._tx_usb_endpoint = [0x01, 0x02, 0x03, 0x04]
    for frame in frames:
        d._do_inject(frame)
    return sent


def _qos_data(tid: int, fc1: int, qos_ctl: int) -> bytes:
    frame = bytearray(qos_ctl + 2)
    frame[0:2] = bytes([0x88, fc1])
    frame[qos_ctl] = tid
    return bytes(frame)


def test_non_data_queues_on_ac_vo_and_non_qos_data_on_ac_be(monkeypatch):
    """priority 7 / 0 (wme.c:132-139), ieee80211_ac_from_tid (tx.c:2444), the queue's endpoint (rt2x00usb.c:326)."""
    assert _qid_and_ep(monkeypatch, [bytes(24), bytes([0x08]) + bytes(23)]) == [(0, 0x01), (2, 0x03)]


def test_qos_data_queues_by_the_tid_ac(monkeypatch):
    """ieee802_1d_to_ac (wme.c:23-32, 141-144)."""
    frames = [_qos_data(tid, 0x00, 24) for tid in range(8)]
    assert [qid for qid, _ in _qid_and_ep(monkeypatch, frames)] == [2, 3, 3, 2, 1, 1, 0, 0]


def test_four_address_qos_data_reads_the_tid_after_addr4(monkeypatch):
    """ieee80211_get_qos_ctl: ToDS and FromDS put QoS control at 30 (ieee80211.h:2295-2298)."""
    assert _qid_and_ep(monkeypatch, [_qos_data(1, 0x03, 30)]) == [(3, 0x04)]


def test_entry_idx_counts_per_queue(monkeypatch):
    """PACKETID_ENTRY from the queue's own Q_INDEX (rt2x00queue.c:670, 703, rt2800lib.c:839)."""
    sent = []
    monkeypatch.setattr(drv.tx, "send_frame", lambda dev, ep, frame, qid, entry_idx, **kw: sent.append((qid, entry_idx)))
    d = drv.RT3070Driver(MagicMock())
    for frame in [bytes(24), bytes([0x08]) + bytes(23), bytes(24), bytes([0x08]) + bytes(23)]:
        d._do_inject(frame)
    assert sent == [(0, 0), (2, 0), (0, 1), (2, 1)]
