import asyncio
import errno
import logging
import time
from unittest.mock import MagicMock

import pytest
import usb.core

import wifit3.chips.rt2870.driver as drv
from wifit3.chips.rt2870 import constants as C
from wifit3.errors import is_device_gone


def _driver_with_failing_send_frame(monkeypatch, error: usb.core.USBError) -> drv.RT2870Driver:
    d = drv.RT2870Driver(MagicMock())
    d.transport.dev.write.side_effect = error
    return d


def _wire_driver() -> tuple[drv.RT2870Driver, list[tuple[int, bytes]]]:
    d = drv.RT2870Driver(MagicMock())
    d._tx_usb_endpoint = [0x01, 0x02, 0x03, 0x04]
    urbs: list[tuple[int, bytes]] = []
    d.transport.dev.write.side_effect = lambda ep, data, timeout: urbs.append((ep, bytes(data))) or len(data)
    return d, urbs


def _words(urb: bytes) -> tuple[int, int, int]:
    """TXINFO W0, TXWI W0, TXWI W1."""
    return tuple(int.from_bytes(urb[i:i + 4], "little") for i in (0, 4, 8))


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
    d, urbs = _wire_driver()
    d.transport.device_present = False
    with pytest.raises(usb.core.USBError) as excinfo:
        d._do_inject(bytes(24))
    assert is_device_gone(excinfo.value)
    assert urbs == []


def _qid_and_ep(monkeypatch, frames: list[bytes]) -> list[tuple[int, int]]:
    d, urbs = _wire_driver()
    for frame in frames:
        d._do_inject(frame)
    return [((_words(urb)[2] & C.TXWI_W1_PACKETID_QUEUE) >> 28, ep) for ep, urb in urbs]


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
    d, urbs = _wire_driver()
    for frame in [bytes(24), bytes([0x08]) + bytes(23), bytes(24), bytes([0x08]) + bytes(23)]:
        d._do_inject(frame)
    assert [((w1 & C.TXWI_W1_PACKETID_QUEUE) >> 28, (w1 & C.TXWI_W1_PACKETID_ENTRY) >> 30)
            for _, _, w1 in (_words(urb) for _, urb in urbs)] == [(0, 1), (2, 1), (0, 2), (2, 2)]


def test_qos_data_with_noack_policy_clears_txwi_ack():
    """wme.c:208-211 -> IEEE80211_TX_CTL_NO_ACK -> no ENTRY_TXD_ACK (rt2x00queue.c:406-407, rt2800lib.c:828-829)."""
    d, urbs = _wire_driver()
    d._do_inject(_qos_data(0x20, 0x00, 24))
    d._do_inject(_qos_data(0x00, 0x00, 24))
    assert [_words(urb)[2] & C.TXWI_W1_ACK for _, urb in urbs] == [0, 1]


def test_l2pad_is_the_header_tail_between_a_qos_header_and_its_body():
    """L2PAD_SIZE(26) = 2 with a body; memmove leaves header bytes 24-25 in the pad (rt2x00queue.c:154-163).
    MPDU count is txdesc->length (rt2x00queue.c:400), TX_PKT_LEN the padded skb (rt2800usb.c:418-419)."""
    d, urbs = _wire_driver()
    header = _qos_data(0x05, 0x00, 24)
    d._do_inject(header + b"\xaa\xbb\xcc\xdd")
    d._do_inject(header)
    (_, padded), (_, bare) = urbs
    assert padded[20:20 + 32] == header + header[24:26] + b"\xaa\xbb\xcc\xdd"
    assert _words(padded)[0] & C.TXINFO_W0_USB_DMA_TX_PKT_LEN == 16 + 32
    assert (_words(padded)[2] & C.TXWI_W1_MPDU_TOTAL_BYTE_COUNT) >> 16 == 30
    assert len(padded) == 20 + 32 + 4
    assert bare[20:20 + 26] == header and _words(bare)[0] & C.TXINFO_W0_USB_DMA_TX_PKT_LEN == 16 + 28


def test_more_fragments_sets_burst_and_frag_and_rts_sets_burst():
    """MORE_FRAG -> BURST + TXWI_W0_FRAG; RTS -> BURST (rt2x00queue.c:410-433, rt2800usb.c:425-426, rt2800lib.c:806-807)."""
    d, urbs = _wire_driver()
    for frame in (bytes([0x00, 0x04]) + bytes(22), bytes([0xB4, 0x00]) + bytes(14), bytes(24)):
        d._do_inject(frame)
    assert [(bool(w0 & C.TXINFO_W0_USB_DMA_TX_BURST), bool(t0 & C.TXWI_W0_FRAG))
            for w0, t0, _ in (_words(urb) for _, urb in urbs)] == [(True, True), (True, False), (False, False)]


def test_frames_mac80211_drops_send_nothing_and_take_no_entry():
    """Under 2 B or their header (tx.c:2346-2353), under 10 B (tx.c:1945-1948)."""
    d, urbs = _wire_driver()
    for frame in (b"", b"\x00", bytes(23), b"\x0c" + bytes(8)):
        d._do_inject(frame)
    d._do_inject(bytes(24))
    assert len(urbs) == 1
    assert (_words(urbs[0][1])[2] & C.TXWI_W1_PACKETID_ENTRY) >> 30 == 1      # entry_idx 0


def test_a_frame_over_4095_bytes_goes_out_with_a_1000_ms_bulk_out_timeout():
    """No length cap on the C path; the URB has no timeout (rt2x00usb.c:325-330), wifit3 can't hang."""
    d = drv.RT2870Driver(MagicMock())
    d._tx_usb_endpoint = [0x01, 0x02, 0x03, 0x04]
    d._do_inject(bytes(24) + bytes(4096))
    ep, data, timeout = d.transport.dev.write.call_args.args
    assert len(data) == 20 + 4120 + 4 and timeout == 1000


async def test_an_inject_called_during_a_slow_tune_is_written_after_the_tune(monkeypatch):
    """wifit3 serializes set_channel and inject in call order: a frame never goes out mid-hop."""
    usb_writes = []

    def slow_set_channel(t, _chip, _ev, _conf, _channel, _power_level, _max_power):
        time.sleep(0.2)
        t.register_write(C.MAC_SYS_CTRL, 0)     # start_queue_rx, the tune's last write

    monkeypatch.setattr(drv.chan, "set_channel", slow_set_channel)
    d = drv.RT2870Driver(MagicMock())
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

    def slow_set_channel(t, _chip, _ev, _conf, _channel, _power_level, _max_power):
        time.sleep(0.2)
        t.register_write(C.MAC_SYS_CTRL, 0)     # start_queue_rx, the tune's last write

    monkeypatch.setattr(drv.chan, "set_channel", slow_set_channel)
    d = drv.RT2870Driver(MagicMock())
    d._chip, d._eeprom = MagicMock(), MagicMock()
    d.transport.register_write.side_effect = lambda *_a: usb_writes.append("register_write")
    d.transport.dev.write.side_effect = lambda _ep, data, _timeout: usb_writes.append("bulk-OUT") or len(data)
    tune = asyncio.create_task(d.set_channel(6))
    await asyncio.sleep(0.05)
    tune.cancel()
    await d.inject_frame(bytes(24))
    assert usb_writes == ["register_write", "bulk-OUT"]
