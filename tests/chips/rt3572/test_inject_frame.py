import errno
import logging
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import usb.core

import wifit3.chips.rt3572.driver as drv
from wifit3.errors import is_device_gone


def _driver(monkeypatch, send) -> drv.RT3572Driver:
    monkeypatch.setattr(drv, "_tx_inject_frame", send)
    d = drv.RT3572Driver(MagicMock())
    d.chip_id = SimpleNamespace(silicon_id=0x3572)
    return d


def _failing_send(error):
    def send(*_a, **_kw):
        raise error
    return send


async def test_a_failed_bulk_out_drops_the_frame(monkeypatch, caplog):
    """rt2x00usb_kick_tx_entry marks a failed URB ENTRY_DATA_IO_FAILED and carries on (rt2x00usb.c:330-336)."""
    d = _driver(monkeypatch, _failing_send(usb.core.USBError("pipe", errno=errno.EPIPE)))
    await d._inject_frame(bytes(24))
    assert d.transport.device_present is True
    assert [r for r in caplog.records if r.levelno > logging.DEBUG] == []


async def test_an_unplug_during_bulk_out_marks_the_device_gone_and_raises(monkeypatch):
    d = _driver(monkeypatch, _failing_send(usb.core.USBError("no device", errno=errno.ENODEV)))
    with pytest.raises(usb.core.USBError):
        await d._inject_frame(bytes(24))
    assert d.transport.device_present is False


async def test_enoent_on_bulk_out_marks_the_device_gone_and_raises(monkeypatch):
    """-ENOENT is device gone (rt2x00usb.c:25-26)."""
    d = _driver(monkeypatch, _failing_send(usb.core.USBError("not found", errno=errno.ENOENT)))
    with pytest.raises(usb.core.USBError) as excinfo:
        await d._inject_frame(bytes(24))
    assert is_device_gone(excinfo.value)
    assert d.transport.device_present is False


async def test_eio_bulk_outs_after_bring_up_never_mark_the_device_gone(monkeypatch):
    """A completion error only sets ENTRY_DATA_IO_FAILED (rt2x00usb.c:278-279)."""
    d = _driver(monkeypatch, _failing_send(usb.core.USBError("io", errno=errno.EIO)))
    d.transport.device_started = True
    for _ in range(5):
        await d._inject_frame(bytes(24))
    assert d.transport.device_present is True


async def test_once_the_device_is_gone_inject_raises_without_sending(monkeypatch):
    sent = []
    d = _driver(monkeypatch, lambda *a, **kw: sent.append(a) or 0)
    d.transport.device_present = False
    with pytest.raises(usb.core.USBError) as excinfo:
        await d._inject_frame(bytes(24))
    assert is_device_gone(excinfo.value)
    assert sent == []


async def _qid_and_ep(monkeypatch, frames: list[bytes]) -> list[tuple[int, int]]:
    sent = []
    d = _driver(monkeypatch, lambda *a, **kw: sent.append((kw["qid"], kw["ep"])) or 0)
    d._tx_usb_endpoint = [0x01, 0x02, 0x03, 0x04]
    for frame in frames:
        await d._inject_frame(frame)
    return sent


def _qos_data(tid: int, fc1: int, qos_ctl: int) -> bytes:
    frame = bytearray(qos_ctl + 2)
    frame[0:2] = bytes([0x88, fc1])
    frame[qos_ctl] = tid
    return bytes(frame)


async def test_non_data_queues_on_ac_vo_and_non_qos_data_on_ac_be(monkeypatch):
    """priority 7 / 0 (wme.c:132-139), ieee80211_ac_from_tid (tx.c:2444), queue's endpoint (rt2x00usb.c:326)."""
    assert await _qid_and_ep(monkeypatch, [bytes(24), bytes([0x08]) + bytes(23)]) == [(0, 0x01), (2, 0x03)]


async def test_qos_data_queues_by_the_tid_ac(monkeypatch):
    """ieee802_1d_to_ac (wme.c:23-32, 141-144)."""
    frames = [_qos_data(tid, 0x00, 24) for tid in range(8)]
    assert [qid for qid, _ in await _qid_and_ep(monkeypatch, frames)] == [2, 3, 3, 2, 1, 1, 0, 0]


async def test_four_address_qos_data_reads_the_tid_after_addr4(monkeypatch):
    """ieee80211_get_qos_ctl: ToDS and FromDS put QoS control at 30 (ieee80211.h:2295-2298)."""
    assert await _qid_and_ep(monkeypatch, [_qos_data(1, 0x03, 30)]) == [(3, 0x04)]
