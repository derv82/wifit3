import asyncio
import errno
import logging
import struct
import time
from unittest.mock import MagicMock

import pytest
import usb.core

import wifit3.chips.rt5372.driver as drv
from wifit3.chips.rt5372 import constants as C
from wifit3.errors import is_device_gone


def _driver_with_failing_send_frame(monkeypatch, error: usb.core.USBError) -> drv.RT5372Driver:
    def failing_send_frame(*_a, **_kw):
        raise error

    monkeypatch.setattr(drv.tx, "send_frame", failing_send_frame)
    return drv.RT5372Driver(MagicMock())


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
    """rt2x00usb_check_usb_error: -ENOENT is gone as -ENODEV (rt2x00usb.c:25-26, 330-331)."""
    d = _driver_with_failing_send_frame(monkeypatch, usb.core.USBError("no entity", errno=errno.ENOENT))
    with pytest.raises(usb.core.USBError):
        d._do_inject(bytes(24))
    assert d.transport.device_present is False


def test_once_the_device_is_gone_inject_raises_without_sending(monkeypatch):
    sent = []
    monkeypatch.setattr(drv.tx, "send_frame", lambda *a, **kw: sent.append(a))
    d = drv.RT5372Driver(MagicMock())
    d.transport.device_present = False
    with pytest.raises(usb.core.USBError) as excinfo:
        d._do_inject(bytes(24))
    assert is_device_gone(excinfo.value)
    assert sent == []


def _qids(monkeypatch, frames: list[bytes]) -> list[tuple[int, int]]:
    sent = []
    monkeypatch.setattr(drv.tx, "send_frame", lambda dev, ep, frame, qid, entry_idx, **kw: sent.append((qid, ep)))
    d = drv.RT5372Driver(MagicMock())
    d._tx_usb_endpoint = [0x01, 0x02, 0x03, 0x04]
    for frame in frames:
        d._do_inject(frame)
    return sent


def _qos_data(tid: int, fc1: int, qos_ctl: int) -> bytes:
    frame = bytearray(qos_ctl + 2)
    frame[0:2] = bytes([0x88, fc1])
    frame[qos_ctl] = tid
    return bytes(frame)


def test_qos_data_queues_by_the_tid_ac(monkeypatch):
    """ieee802_1d_to_ac (wme.c:23-32, 141-144), the queue's endpoint (rt2x00usb.c:326)."""
    frames = [_qos_data(tid, 0x00, 24) for tid in range(8)]
    assert _qids(monkeypatch, frames) == [(2, 0x03), (3, 0x04), (3, 0x04), (2, 0x03),
                                          (1, 0x02), (1, 0x02), (0, 0x01), (0, 0x01)]


def test_four_address_qos_data_reads_the_tid_after_addr4(monkeypatch):
    """ieee80211_get_qos_ctl: ToDS and FromDS put QoS control at 30 (ieee80211.h:2295-2296)."""
    assert _qids(monkeypatch, [_qos_data(1, 0x03, 30)]) == [(3, 0x04)]


async def _urb(frame: bytes) -> bytes | None:
    d = drv.RT5372Driver(MagicMock())
    await d.inject_frame(frame)
    if not d.transport.dev.write.called:
        return None
    return bytes(d.transport.dev.write.call_args.args[1])


async def test_mac80211_drops_frames_shorter_than_2_b_their_header_or_10_b():
    """tx.c:2346-2353 (len < 2, len < ieee80211_hdrlen), tx.c:1945-1948 (len < 10; an EXT header is 4 B)."""
    for frame in (b"\x88", bytes([0x88, 0x00]) + bytes(23), bytes([0x0c, 0x00]) + bytes(7)):
        assert await _urb(frame) is None


async def test_the_bulk_out_write_has_a_1000_ms_timeout():
    """The URB has no timeout (rt2x00usb.c:324-330), wifit3 can't hang."""
    d = drv.RT5372Driver(MagicMock())
    await d.inject_frame(bytes(24))
    assert d.transport.dev.write.call_args.args[2] == 1000


async def test_qos_ack_policy_noack_clears_txwi_ack():
    """ieee80211_set_qos_hdr takes an injected frame's NoAck (wme.c:208-211) into TXWI_W1_ACK (rt2800lib.c:828-829)."""
    acked = await _urb(_qos_data(0, 0x00, 24))
    noack = await _urb(_qos_data(C.IEEE80211_QOS_CTL_ACK_POLICY_NOACK, 0x00, 24))
    assert struct.unpack_from("<I", acked, 8)[0] & C.TXWI_W1_ACK
    assert not struct.unpack_from("<I", noack, 8)[0] & C.TXWI_W1_ACK


async def test_l2_pad_repeats_the_header_tail_after_a_26_b_header():
    """rt2x00queue_insert_l2pad's skb_push + memmove (rt2x00queue.c:154-163); MPDU count is pre-pad."""
    frame = bytes([0x88, 0x00]) + bytes(range(2, 22)) + b"\x00\x00\x18\x19BODY"   # seqctl 0: the base stamps seq 0
    urb = await _urb(frame)
    txinfo, _, txwi_w1 = struct.unpack_from("<3I", urb)
    assert urb[20:20 + 32] == frame[:26] + frame[24:26] + b"BODY"
    assert (txwi_w1 & C.TXWI_W1_MPDU_TOTAL_BYTE_COUNT) >> 16 == 30
    assert txinfo & C.TXINFO_W0_USB_DMA_TX_PKT_LEN == C.TXWI_DESC_SIZE_4WORDS + 32


async def test_rts_and_more_fragments_set_tx_burst_and_more_fragments_sets_frag():
    """ENTRY_TXD_BURST / MORE_FRAG (rt2x00queue.c:412-433) into TXINFO TX_BURST (rt2800usb.c:425-426), TXWI FRAG
    (rt2800lib.c:806-807)."""
    rts = await _urb(bytes([0xb4, 0x00]) + bytes(14))
    frag = await _urb(bytes([0xc0, 0x04]) + bytes(24))
    for urb, frag_bit in ((rts, 0), (frag, C.TXWI_W0_FRAG)):
        txinfo, txwi_w0 = struct.unpack_from("<2I", urb)
        assert txinfo & C.TXINFO_W0_USB_DMA_TX_BURST
        assert txwi_w0 & C.TXWI_W0_FRAG == frag_bit


async def test_an_inject_called_during_a_slow_tune_is_written_after_the_tune(monkeypatch):
    """wifit3 serializes set_channel and inject in call order: a frame never goes out mid-hop."""
    usb_writes = []

    def slow_set_channel(t, _chip, _ev, _channel):
        time.sleep(0.2)
        t.register_write(C.MAC_SYS_CTRL, 0)     # start_queue_rx, the tune's last write

    monkeypatch.setattr(drv.chan, "set_channel", slow_set_channel)
    d = drv.RT5372Driver(MagicMock())
    d._chip, d._eeprom = MagicMock(), MagicMock()
    d.transport.register_write.side_effect = lambda *_a: usb_writes.append("register_write")
    d.transport.dev.write.side_effect = lambda _ep, data, _timeout: usb_writes.append("bulk-OUT") or len(data)
    tune = asyncio.create_task(d.set_channel(6))
    await asyncio.sleep(0)
    await d.inject_frame(bytes(24))
    await tune
    assert usb_writes == ["register_write", "bulk-OUT"]


async def test_an_inject_after_a_cancelled_slow_tune_is_written_after_the_tune_thread_finishes(monkeypatch):
    """Cancelling set_channel releases _io_lock while its executor thread still tunes."""
    usb_writes = []

    def slow_set_channel(t, _chip, _ev, _channel):
        time.sleep(0.2)
        t.register_write(C.MAC_SYS_CTRL, 0)     # start_queue_rx, the tune's last write

    monkeypatch.setattr(drv.chan, "set_channel", slow_set_channel)
    d = drv.RT5372Driver(MagicMock())
    d._chip, d._eeprom = MagicMock(), MagicMock()
    d.transport.register_write.side_effect = lambda *_a: usb_writes.append("register_write")
    d.transport.dev.write.side_effect = lambda _ep, data, _timeout: usb_writes.append("bulk-OUT") or len(data)
    tune = asyncio.create_task(d.set_channel(6))
    await asyncio.sleep(0.05)
    tune.cancel()
    await d.inject_frame(bytes(24))
    assert usb_writes == ["register_write", "bulk-OUT"]
