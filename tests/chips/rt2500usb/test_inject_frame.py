import errno
import logging
from unittest.mock import MagicMock

import pytest
import usb.core

import wifit3.chips.rt2500usb.driver as drv
from wifit3.chips.rt2500usb.constants import rt2x00_supported_rates
from wifit3.errors import BringUpError, is_device_gone


def _driver(monkeypatch, send) -> drv.RT2500USBDriver:
    monkeypatch.setattr(drv, "_tx_inject", send)
    d = drv.RT2500USBDriver(MagicMock())
    d._tx_usb_endpoint = 0x01
    d.current_channel = 1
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


async def test_once_the_device_is_gone_inject_raises_without_sending(monkeypatch):
    sent = []
    d = _driver(monkeypatch, lambda *a, **kw: sent.append(a) or 0)
    d.transport.device_present = False
    with pytest.raises(usb.core.USBError) as excinfo:
        await d._inject_frame(bytes(24))
    assert is_device_gone(excinfo.value)
    assert sent == []


async def test_enoent_during_bulk_out_marks_the_device_gone_and_raises(monkeypatch):
    """rt2x00usb_check_usb_error: -ENOENT is gone as -ENODEV (rt2x00usb.c:25-26, 330-333)."""
    d = _driver(monkeypatch, _failing_send(usb.core.USBError("not found", errno=errno.ENOENT)))
    with pytest.raises(usb.core.USBError) as excinfo:
        await d._inject_frame(bytes(24))
    assert is_device_gone(excinfo.value)
    assert d.transport.device_present is False


def _recording_driver(monkeypatch) -> tuple[drv.RT2500USBDriver, list]:
    sent = []
    d = _driver(monkeypatch, lambda dev, ep, frame, ack, hwrate, **kw: sent.append((frame, ack, hwrate)) or 0)
    return d, sent


_STA = bytes([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])
_AP = bytes([0x02, 0x66, 0x77, 0x88, 0x99, 0xAA])


@pytest.mark.parametrize("frame", [
    b"\xc0",                                # < 2 B (mac80211 tx.c:2346-2347)
    b"\xc0\x00" + bytes(20),                # < hdrlen 24 (tx.c:2349-2353)
    b"\x88\x00" + bytes(23),                # QoS data, < hdrlen 26
    b"\x0c\x00" + bytes(7),                 # extension frame (hdrlen 4), < 10 B (tx.c:1945-1948)
])
async def test_short_frames_are_dropped(monkeypatch, frame):
    d, sent = _recording_driver(monkeypatch)
    await d._inject_frame(frame)
    assert sent == []


@pytest.mark.parametrize("frame, ack", [
    (b"\xc0\x00" + bytes(2) + _STA + _AP + _AP + bytes(2) + b"\x07\x00", True),             # unicast addr1
    (b"\xc0\x00" + bytes(2) + b"\xff" * 6 + _AP + _AP + bytes(2) + b"\x07\x00", False),    # group addr1
    (b"\x88\x01" + bytes(2) + _AP + _STA + _AP + bytes(2) + b"\x20\x00", False),          # QoS NoAck (wme.c:207-211)
    (b"\x88\x01" + bytes(2) + _AP + _STA + _AP + bytes(2) + b"\x00\x00", True),             # QoS Normal Ack
])
async def test_ack_follows_addr1_group_bit_and_qos_ack_policy(monkeypatch, frame, ack):
    # mac80211 tx.c:1275-1277, wme.c:207-211 -> ENTRY_TXD_ACK (rt2x00queue.c:406-407)
    d, sent = _recording_driver(monkeypatch)
    await d._inject_frame(frame)
    assert [a for _, a, _ in sent] == [ack]


@pytest.mark.parametrize("channel, hwrate", [(1, rt2x00_supported_rates[0]), (14, rt2x00_supported_rates[0]),
                                             (36, rt2x00_supported_rates[4])])
async def test_injected_frames_use_the_bands_lowest_rate(monkeypatch, channel, hwrate):
    # bitrates of the 2.4 GHz band start at rates[0], the 5 GHz band's at rates[4] (rt2x00dev.c:1056, 1073)
    d, sent = _recording_driver(monkeypatch)
    d.current_channel = channel
    await d._inject_frame(bytes(24))
    assert [r for _, _, r in sent] == [hwrate]


def test_stamp_tx_seq_counts_from_0x10_and_keeps_the_fragment_number():
    # atomic_add_return(0x10, &intf->seqno); seq_ctrl &= IEEE80211_SCTL_FRAG (rt2x00queue.c:218-223)
    d = drv.RT2500USBDriver(MagicMock())
    frame = b"\xc0\x00" + bytes(2) + _STA + _AP + _AP + b"\xf3\xff" + b"\x07\x00"
    first = d._stamp_tx_seq(frame)
    second = d._stamp_tx_seq(frame)
    assert int.from_bytes(first[22:24], "little") == 0x0013
    assert int.from_bytes(second[22:24], "little") == 0x0023
    assert first[:22] == frame[:22] and first[24:] == frame[24:]


@pytest.mark.parametrize("frame", [
    b"\xb4\x00" + bytes(2) + _AP + _STA + bytes(8),     # control frame (mac80211 tx.c:836-837)
    b"\xc0\x00" + bytes(20),                            # shorter than its header
])
def test_stamp_tx_seq_leaves_frames_without_a_seq_field(frame):
    d = drv.RT2500USBDriver(MagicMock())
    assert d._stamp_tx_seq(frame) == frame
    assert d._seqno == 0


async def test_inject_frame_before_connect_raises_bring_up_error():
    d = drv.RT2500USBDriver(MagicMock())
    with pytest.raises(BringUpError, match="rt2500usb TX: driver is not connected"):
        await d.inject_frame(bytes(24))
