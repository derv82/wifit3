import errno
import logging
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import usb.core

import wifit3.chips.rt5572.driver as drv
from wifit3.chips.rt5572 import constants as C
from wifit3.errors import is_device_gone


def _driver(monkeypatch, send) -> drv.RT5572Driver:
    monkeypatch.setattr(drv, "_tx_inject_frame", send)
    d = drv.RT5572Driver(MagicMock())
    d.chip_id = SimpleNamespace(silicon_id=0x5592)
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


async def _queues(monkeypatch, frames) -> list[tuple[int, int]]:
    sent = []
    d = _driver(monkeypatch, lambda *a, **kw: sent.append((kw["qid"], kw["ep"])) or 0)
    d._tx_usb_endpoint = [0x01, 0x02, 0x03, 0x04]
    for frame in frames:
        await d._inject_frame(frame)
    return sent


def _qos_data(tid: int, fc1: int = 0x00, qos_ctrl: int = 24) -> bytes:
    frame = bytearray(qos_ctrl + 2)
    frame[0:2] = bytes([0x88, fc1])
    frame[qos_ctrl] = tid
    return bytes(frame)


async def test_mgmt_goes_out_ac_vo_and_non_qos_data_out_ac_be(monkeypatch):
    """Non-data -> priority 7 -> AC_VO; non-QoS data -> priority 0 -> AC_BE (wme.c:132-139)."""
    assert await _queues(monkeypatch, [bytes(24), bytes([0x08]) + bytes(23)]) == [(0, 0x01), (2, 0x03)]


async def test_qos_data_queues_by_tid_from_the_qos_control_field(monkeypatch):
    """priority = QoS TID & 7, AC from ieee802_1d_to_ac (wme.c:23-32, 141-144)."""
    frames = [_qos_data(tid) for tid in range(8)]
    assert [qid for qid, _ in await _queues(monkeypatch, frames)] == [2, 3, 3, 2, 1, 1, 0, 0]


async def test_four_address_qos_data_reads_the_tid_after_addr4(monkeypatch):
    """ieee80211_get_qos_ctl: ToDS+FromDS puts QoS control at 30."""
    assert await _queues(monkeypatch, [_qos_data(1, fc1=0x03, qos_ctrl=30)]) == [(3, 0x04)]


def _wire_driver() -> tuple[drv.RT5572Driver, list[bytes]]:
    d = drv.RT5572Driver(MagicMock())
    d.chip_id = SimpleNamespace(silicon_id=0x5592)
    urbs: list[bytes] = []
    d.dev.write.side_effect = lambda ep, data, timeout: urbs.append(bytes(data)) or len(data)
    return d, urbs


def _words(urb: bytes) -> tuple[int, int, int]:
    """TXINFO W0, TXWI W0, TXWI W1."""
    return tuple(int.from_bytes(urb[i:i + 4], "little") for i in (0, 4, 8))


async def test_qos_data_with_noack_policy_clears_txwi_ack():
    """wme.c:208-211 -> IEEE80211_TX_CTL_NO_ACK -> TXWI_W1_ACK 0 (rt2x00queue.c:406-407)."""
    d, urbs = _wire_driver()
    await d._inject_frame(_qos_data(0x20))
    await d._inject_frame(_qos_data(0x00))
    assert [_words(u)[2] & C.TXWI_W1_ACK for u in urbs] == [0, 1]


async def test_l2pad_between_qos_header_and_body():
    """L2PAD_SIZE(26) = 2 when there is a body (rt2x00queue.c:154-163); MPDU count is the
    pre-pad length (rt2x00queue.c:400), TX_PKT_LEN the padded one (rt2800usb.c:418-419)."""
    d, urbs = _wire_driver()
    await d._inject_frame(_qos_data(0) + b"\xaa\xbb\xcc\xdd")
    await d._inject_frame(_qos_data(0))
    padded, bare = urbs
    assert padded[24:24 + 32] == _qos_data(0) + b"\x00\x00" + b"\xaa\xbb\xcc\xdd"
    assert _words(padded)[0] & C.TXINFO_W0_USB_DMA_TX_PKT_LEN == 20 + 32
    assert (_words(padded)[2] & C.TXWI_W1_MPDU_TOTAL_BYTE_COUNT) >> 16 == 30
    assert bare[24:24 + 26] == _qos_data(0) and _words(bare)[0] & C.TXINFO_W0_USB_DMA_TX_PKT_LEN == 20 + 28


async def test_more_fragments_sets_burst_and_frag_and_rts_sets_burst():
    """MORE_FRAG -> BURST + TXWI_W0_FRAG; RTS -> BURST (rt2x00queue.c:410-433, rt2800usb.c:425-426)."""
    d, urbs = _wire_driver()
    await d._inject_frame(bytes([0x00, 0x04]) + bytes(22))
    await d._inject_frame(bytes([0xB4, 0x00]) + bytes(14))
    await d._inject_frame(bytes(24))
    assert [(bool(w0 & C.TXINFO_W0_USB_DMA_TX_BURST), bool(t0 & C.TXWI_W0_FRAG))
            for w0, t0, _ in map(_words, urbs)] == [(True, True), (True, False), (False, False)]


async def test_frames_mac80211_drops_send_nothing_and_take_no_entry():
    """Under 2 B or the header (tx.c:2346-2353), under 10 B (tx.c:1945-1948)."""
    d, urbs = _wire_driver()
    for frame in (b"", b"\x00", bytes(23), b"\x0c" + bytes(8)):
        await d._inject_frame(frame)
    await d._inject_frame(bytes(24))
    assert len(urbs) == 1
    assert (_words(urbs[0])[2] & C.TXWI_W1_PACKETID_ENTRY) >> 30 == 1      # entry_idx 0


async def test_a_frame_over_4095_bytes_goes_out_with_a_1000_ms_bulk_out_timeout():
    """No length cap on the TX path; the URB has no timeout (rt2x00usb.c:325-330), wifit3 can't hang."""
    d, urbs = _wire_driver()
    await d._inject_frame(bytes(4200))
    assert len(urbs[0]) == 4 + 20 + 4200 + 4
    assert d.dev.write.call_args.args[2] == 1000
