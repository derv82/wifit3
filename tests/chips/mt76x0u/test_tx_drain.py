"""mt76x0u TX order, TX against a channel switch and close, and the TX status drain: tx.c:344, :370,
mac80211.c:1037-1041, mt76x0/usb.c:87 -> usb.c:994, usb.c:791-819."""
import asyncio
import errno
import gc
import struct
import threading
import time
from unittest.mock import MagicMock

import usb.core

import wifit3.chips.mt76x0u.driver as driver_mod
from wifit3.chips.mt76x0u.constants import MT_TX_STAT_FIFO, MT_TX_STAT_FIFO_EXT, MT_TX_STAT_FIFO_VALID
from wifit3.chips.mt76x0u.driver import MT76x0UDriver
from wifit3.chips.mt76x0u.tx import TXWI_RATE_CCK_1MBPS


def _deauth(addr1_first_byte: int) -> bytes:
    return bytes([0xC0, 0x00, 0x00, 0x00, addr1_first_byte]) + bytes(21)


class _Transport:
    out_ep = [0x08, 0x04, 0x05, 0x06, 0x07, 0x09]
    removed = False

    def __init__(self, bulk_out):
        self.bulk_out = bulk_out

    def read32(self, _addr: int) -> int:
        return 0

    def dispose(self) -> None:
        pass


def _driver(bulk_out, efuse_full) -> MT76x0UDriver:
    d = MT76x0UDriver(MagicMock(), MagicMock())
    d.transport = _Transport(bulk_out)
    d.current_channel = 6
    d.efuse_full = efuse_full
    return d


async def test_two_concurrent_injects_reach_bulk_out_in_submission_order(efuse_full):
    sent = []

    def bulk_out(_ep, pkt, timeout_ms):
        addr1_first_byte = pkt[4 + 20 + 4]
        if addr1_first_byte == 0x01:
            time.sleep(0.05)
        sent.append(addr1_first_byte)

    d = _driver(bulk_out, efuse_full)
    await asyncio.gather(d.inject_frame(_deauth(0x01)), d.inject_frame(_deauth(0x03)))
    assert sent == [0x01, 0x03]


async def test_inject_submitted_during_set_channel_waits_for_the_tune(monkeypatch, efuse_full):
    events = []
    tune_started = threading.Event()
    tune_release = threading.Event()

    def blocking_tune(*_a, **_kw):
        events.append("tune start")
        tune_started.set()
        tune_release.wait(2)
        events.append("tune end")

    monkeypatch.setattr(driver_mod, "set_channel_20mhz", blocking_tune)
    monkeypatch.setattr(driver_mod, "mt76x02_mac_cc_reset", lambda _t: None)
    monkeypatch.setattr(driver_mod, "mt76x02_edcca_init", lambda _t: None)
    d = _driver(lambda _ep, pkt, timeout_ms: events.append(("tx", struct.unpack_from("<H", pkt, 6)[0])), efuse_full)

    tune = asyncio.create_task(d.set_channel(1))
    await asyncio.to_thread(tune_started.wait)
    tx = asyncio.create_task(d.inject_frame(_deauth(0x01)))
    await asyncio.sleep(0.05)
    assert events == ["tune start"]
    tune_release.set()
    await tune
    await tx
    assert events == ["tune start", "tune end", ("tx", TXWI_RATE_CCK_1MBPS)]


async def test_a_cancelled_set_channel_holds_tx_until_the_tune_thread_returns(monkeypatch, efuse_full):
    events = []
    tune_started = threading.Event()
    tune_release = threading.Event()

    def blocking_tune(*_a, **_kw):
        tune_started.set()
        tune_release.wait(2)
        events.append("tune end")

    monkeypatch.setattr(driver_mod, "set_channel_20mhz", blocking_tune)
    monkeypatch.setattr(driver_mod, "mt76x02_mac_cc_reset", lambda _t: None)
    monkeypatch.setattr(driver_mod, "mt76x02_edcca_init", lambda _t: None)
    d = _driver(lambda _ep, _pkt, timeout_ms: events.append("tx"), efuse_full)

    tune = asyncio.create_task(d.set_channel(1))
    await asyncio.to_thread(tune_started.wait)
    tune.cancel()
    tx = asyncio.create_task(d.inject_frame(_deauth(0x01)))
    await asyncio.sleep(0.05)
    assert events == []
    tune_release.set()
    await tx
    assert tune.cancelled()
    assert events == ["tune end", "tx"]


async def test_a_cancelled_inject_holds_tx_until_its_bulk_out_returns(efuse_full):
    events = []
    first_started = threading.Event()
    first_release = threading.Event()

    def bulk_out(_ep, pkt, timeout_ms):
        if pkt[4 + 20 + 4] == 0x01:
            first_started.set()
            first_release.wait(2)
        events.append(pkt[4 + 20 + 4])

    d = _driver(bulk_out, efuse_full)
    first = asyncio.create_task(d.inject_frame(_deauth(0x01)))
    await asyncio.to_thread(first_started.wait)
    first.cancel()
    second = asyncio.create_task(d.inject_frame(_deauth(0x03)))
    await asyncio.sleep(0.05)
    assert events == []
    first_release.set()
    await second
    assert first.cancelled()
    assert events == [0x01, 0x03]


async def test_a_cancelled_inject_whose_write_fails_leaves_no_unretrieved_exception(efuse_full):
    loop = asyncio.get_running_loop()
    exception_contexts = []
    loop.set_exception_handler(lambda _loop, context: exception_contexts.append(context))
    tx_started = threading.Event()
    tx_release = threading.Event()

    def failing_bulk_out(_ep, _pkt, timeout_ms):
        tx_started.set()
        tx_release.wait(2)
        raise usb.core.USBError("device removed", errno=errno.ENODEV)

    d = _driver(failing_bulk_out, efuse_full)
    tx = asyncio.create_task(d.inject_frame(_deauth(0x01)))
    await asyncio.to_thread(tx_started.wait)
    tx.cancel()
    await asyncio.sleep(0)
    tx_release.set()
    await asyncio.wait({tx})
    assert tx.cancelled()
    del tx
    gc.collect()
    await asyncio.sleep(0)
    loop.set_exception_handler(None)
    assert exception_contexts == []


async def test_close_waits_for_in_flight_tx_before_dispose(efuse_full):
    events = []
    tx_started = threading.Event()
    tx_release = threading.Event()

    def blocking_bulk_out(_ep, _pkt, timeout_ms):
        tx_started.set()
        tx_release.wait(2)
        events.append("tx end")

    d = _driver(blocking_bulk_out, efuse_full)
    d.transport.dispose = lambda: events.append("dispose")
    tx = asyncio.create_task(d.inject_frame(_deauth(0x01)))
    await asyncio.to_thread(tx_started.wait)
    closing = asyncio.create_task(d.close())
    await asyncio.sleep(0.05)
    assert events == []
    tx_release.set()
    await tx
    await closing
    assert events == ["tx end", "dispose"]


async def test_tx_completion_drains_stat_fifo_and_requeues_until_a_pass_reads_none(efuse_full):
    d = _driver(lambda _ep, _pkt, timeout_ms: None, efuse_full)
    fifo = [MT_TX_STAT_FIFO_VALID, MT_TX_STAT_FIFO_VALID, 0, 0]
    reads = []

    def read32(reg):
        reads.append(reg)
        return fifo.pop(0) if reg == MT_TX_STAT_FIFO else 0

    d.transport.read32 = read32
    await d.inject_frame(_deauth(0x01))
    await d._stat_work
    # two entries and an empty read, then the requeued pass reads empty
    assert reads == [MT_TX_STAT_FIFO_EXT, MT_TX_STAT_FIFO] * 4
    assert fifo == []


async def test_close_waits_for_a_stat_work_pass_running_in_its_thread(efuse_full):
    # cancel_work_sync waits for the running stat_work (usb.c:1038)
    events = []
    pass_started = threading.Event()
    pass_release = threading.Event()

    def read32(reg):
        if reg == MT_TX_STAT_FIFO:
            pass_started.set()
            pass_release.wait(2)
            events.append("pass end")
        return 0

    d = _driver(lambda _ep, _pkt, timeout_ms: None, efuse_full)
    d.transport.read32 = read32
    d.transport.dispose = lambda: events.append("dispose")
    await d.inject_frame(_deauth(0x01))
    assert await asyncio.to_thread(pass_started.wait, 2)
    closing = asyncio.create_task(d.close())
    await asyncio.sleep(0.05)
    assert events == []
    pass_release.set()
    await closing
    assert events == ["pass end", "dispose"]
    assert d._stat_work is None
