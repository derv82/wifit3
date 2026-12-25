"""rtl8852au bulk-IN buffers the captures don't have: cut short, malformed or failed transfers (usb.c:446-630) and
descriptors with driver info (core.c:4145-4198)."""
import asyncio
import errno
import struct
import threading
from types import SimpleNamespace

import pytest
import usb.core
import usb.util

from wifit3.chips.rtl8852au import rx
from wifit3.chips.rtl8852au.driver import RTL8852AUDriver
from wifit3.chips.rtl8852au.rx import rtw89_rx_desc_info

from .test_power_on import Card
from .test_probe import Interface

ENODEV = usb.core.USBError("No such device", errno=errno.ENODEV)
STALL = usb.core.USBError("Pipe error", errno=errno.EPIPE)
WIFI, PPDU_STAT, C2H = 0, 1, 10


@pytest.fixture(autouse=True)
def rx_reader():
    """Replaces conftest's: these tests run the reader thread."""


@pytest.fixture(autouse=True)
def _rx_only(monkeypatch):
    async def _chip_info_setup(driver, progress_cb):
        pass
    monkeypatch.setattr(RTL8852AUDriver, "_chip_info_setup", _chip_info_setup)


def _desc(pkt_size, pkt_type=C2H, drv_info=0, long=False, dwords=(0, 0, 0), tail=(0, 0, 0, 0)):
    dword0 = pkt_size | pkt_type << 24 | drv_info << 28 | long << 31
    return struct.pack("<4I", dword0, *dwords) + (struct.pack("<4I", *tail) if long else b"")


def _packet(payload, **kwargs):
    """A packet padded to the 8-byte stride."""
    packet = _desc(len(payload), **kwargs) + bytes(8 * kwargs.get("drv_info", 0)) + payload
    return packet + bytes(-len(packet) % 8)


async def _receive(monkeypatch, *reads):
    """Brings up a card whose bulk-IN reads give `reads`, then ENODEV; a function is called with rtwdev first. Returns the driver, the (desc_info, packet)
    pairs that reached rtw89_core_rx and the error that stopped the reader."""
    received, reads, loop = [], [*reads, ENODEV], asyncio.get_running_loop()
    stopped = loop.create_future()      # a second disconnect callback would raise InvalidStateError
    brought_up = threading.Event()

    def read(endpoint, size, timeout):
        assert (endpoint, size) == (0x84, 20480)
        assert brought_up.wait(10)      # an error before that would fail the bring-up
        asyncio.run_coroutine_threadsafe(asyncio.sleep(0), loop).result(10)     # the loop has the previous buffer
        result = reads.pop(0)
        while callable(result):
            result(card.driver.rtwdev)
            result = reads.pop(0)
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(rx, "rtw89_core_rx", lambda rtwdev, desc_info, skb: received.append((desc_info, skb)))
    card = Card()
    card.dev.read.side_effect = read
    card.driver.rtwdev.parse(Interface(
        SimpleNamespace(bEndpointAddress=ep, bmAttributes=usb.util.ENDPOINT_TYPE_BULK, wMaxPacketSize=512)
        for ep in (0x84, 0x85, 5, 6, 7, 9, 10, 11, 12)))
    card.driver.register_disconnect_callback(stopped.set_result)
    await card.driver._bringup()
    brought_up.set()
    error = await asyncio.wait_for(stopped, 10)
    return card.driver, received, error


async def test_packets_follow_each_other_on_an_8_byte_stride(monkeypatch):
    payloads = [b"", b"a", b"b" * 7, b"c" * 8, b"d" * 9]
    buffer = b"".join(map(_packet, payloads)) + _packet(b"info", drv_info=3) + _packet(b"long", long=True)
    last = _desc(5) + b"unpad"
    _, received, _ = await _receive(monkeypatch, buffer + last)
    assert [skb for _, skb in received] == [*payloads, b"info", b"long", b"unpad"]


@pytest.mark.parametrize("cut", [
    b"\x01" * 15,                                               # inside the short descriptor
    _desc(0, long=True)[:16], _desc(0, long=True)[:31],         # inside the long one
    _desc(0x3FFF) + bytes(100),                                 # packet past the end
    _desc(4, drv_info=7) + bytes(59),                           # driver info pushes it past the end
    b"\xff" * 64,
])
async def test_a_packet_that_does_not_fit_drops_the_rest_of_its_buffer_only(cut, monkeypatch, caplog):
    _, received, _ = await _receive(monkeypatch, _packet(b"before") + cut, _packet(b"next"))
    assert [skb for _, skb in received] == [b"before", b"next"]
    assert "raised" not in caplog.text


async def test_a_transfer_shorter_than_a_descriptor_is_dropped(monkeypatch, caplog):
    _, received, _ = await _receive(monkeypatch, _desc(0)[:15], b"", _packet(b"next"))
    assert [skb for _, skb in received] == [b"next"]
    assert "failed to get urb length: 15" in caplog.text
    assert "failed to get urb length: 0" in caplog.text


async def test_the_short_descriptor_fields(monkeypatch):
    dword1 = 2 | 5 << 4 | 1 << 7 | 0xA5 << 8 | 0x1B3 << 16 | 6 << 25 | 2 << 30
    dword3 = 1 | 1 << 2 | 1 << 9
    buffer = _packet(b"\x01\x02", pkt_type=WIFI, drv_info=1, dwords=(dword1, 0xDEADBEEF, dword3))
    _, [(desc_info, skb)], _ = await _receive(monkeypatch, buffer)
    assert skb == b"\x01\x02"
    assert desc_info == rtw89_rx_desc_info(
        pkt_size=2, pkt_type=WIFI, drv_info_size=1, ppdu_type=2, ppdu_cnt=5, sr_en=True, user_id=0xA5,
        data_rate=0x1B3, gi_ltf=6, bw=2, free_run_cnt=0xDEADBEEF, addr1_match=True, hw_dec=True, crc32_err=True,
        offset=8, rxd_len=16)


async def test_the_other_flags_and_the_long_descriptor_fields(monkeypatch):
    dword0 = 1 | 1 << 23 | PPDU_STAT << 24 | 1 << 31
    dword5 = 0x11 | 0x22 << 8 | 0x33 << 16 | 4 << 24 | 1 << 28
    buffer = struct.pack("<8I", dword0, 0, 0, 1 << 1 | 1 << 3 | 1 << 10, 2, dword5, 0, 9 << 17) + b"x"
    _, [(desc_info, _)], _ = await _receive(monkeypatch, buffer)
    assert desc_info == rtw89_rx_desc_info(
        pkt_size=1, pkt_type=PPDU_STAT, long_rxdesc=True, mac_info_valid=True, sw_dec=True, ampdu=True, icv_err=True,
        offset=0, rxd_len=32, frame_type=2, sec_cam_id=0x11, addr_cam_id=0x22, mac_id=0x33, rx_pl_id=4,
        addr_cam_valid=True, sec_type=9)


async def test_the_descriptor_shift_is_ignored_as_in_the_c(monkeypatch):
    buffer = struct.pack("<4I", 4 | 3 << 14 | C2H << 24, 0, 0, 0) + b"dataXXXX"
    _, [(_, skb)], _ = await _receive(monkeypatch, buffer)
    assert skb == b"data"


async def test_a_timeout_is_not_an_error_and_an_unplug_stops_the_reader(monkeypatch):
    timeout = usb.core.USBTimeoutError("timeout", errno=errno.ETIMEDOUT)
    driver, received, error = await _receive(monkeypatch, *[timeout] * 6, _packet(b"next"))
    assert [skb for _, skb in received] == [b"next"]
    assert error is ENODEV
    assert driver.rtwdev.unplugged


async def test_four_failed_reads_are_retried(monkeypatch):
    _, received, error = await _receive(monkeypatch, *[STALL] * 4, _packet(b"next"))
    assert [skb for _, skb in received] == [b"next"]
    assert error is ENODEV


async def test_five_failed_reads_in_a_row_end_rx_and_register_access_despite_good_register_reads(monkeypatch):
    def read32(rtwdev):
        rtwdev.read32(0)

    driver, received, error = await _receive(monkeypatch, *[STALL, read32] * 5, _packet(b"never"))
    assert error is STALL
    assert received == []
    assert driver.rtwdev.unplugged
    with pytest.raises(usb.core.USBError, match="unplugged"):
        driver.rtwdev.read32(0)


async def test_failed_reads_that_are_not_consecutive_end_nothing(monkeypatch):
    unplugged = []
    _, received, error = await _receive(
        monkeypatch, *[STALL, STALL, STALL, _packet(b"next")] * 3, lambda rtwdev: unplugged.append(rtwdev.unplugged))
    assert [skb for _, skb in received] == [b"next"] * 3
    assert unplugged == [False]
    assert error is ENODEV


async def test_close_stops_the_bulk_in_reads_and_writes_nothing():
    card, reading = Card(), threading.Event()

    def read(endpoint, size, timeout):
        reading.set()
        raise usb.core.USBTimeoutError("timeout", errno=errno.ETIMEDOUT)

    card.dev.read.side_effect = read
    card.driver.rtwdev.in_pipe = [0x84]
    await card.driver._bringup()
    assert await asyncio.to_thread(reading.wait, 10)
    requests = card.dev.ctrl_transfer.call_count
    await card.driver.close()
    reads = card.dev.read.call_count
    await asyncio.sleep(0.05)
    assert card.dev.read.call_count == reads
    assert card.dev.ctrl_transfer.call_count == requests
    await card.driver.close()
