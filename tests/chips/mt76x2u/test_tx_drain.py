"""mt76x2u TX against a channel switch and close, and the TX status drain: mac80211.c:1037-1041,
usb_main.c:30 -> usb.c:1000, usb.c:791-819."""
import asyncio
import errno
import gc
import logging
import threading
from unittest.mock import AsyncMock, MagicMock

import usb.core

import wifit3.chips.mt76x2u.driver as driver_mod
from wifit3.chips.mt76x2u.constants import MT_TX_STAT_FIFO, MT_TX_STAT_FIFO_EXT, MT_TX_STAT_FIFO_VALID
from wifit3.chips.mt76x2u.driver import MT76x2UDriver

_DEAUTH = bytes([0xC0, 0x00]) + bytes(22)


async def _yield_to_tasks() -> None:
    for _ in range(5):
        await asyncio.sleep(0)


async def test_tx_submitted_during_set_channel_waits_for_the_tune(monkeypatch):
    events = []
    tune_started = asyncio.Event()
    tune_release = asyncio.Event()

    async def blocking_tune(*_a, **_kw):
        events.append("tune start")
        tune_started.set()
        await tune_release.wait()
        events.append("tune end")
        return True

    async def record_tx(_transport, _frame, ack, channel, asic_rev, chainmask):
        events.append(("tx", channel))

    monkeypatch.setattr(driver_mod, "set_channel_20mhz", blocking_tune)
    monkeypatch.setattr(driver_mod, "tx_inject_frame", record_tx)
    monkeypatch.setattr(driver_mod, "read_rate_power", lambda *_a, **_kw: None)
    monkeypatch.setattr(driver_mod, "read_power_info", lambda *_a, **_kw: None)
    monkeypatch.setattr(driver_mod, "channel_txpower_conf", lambda *_a: 0)
    monkeypatch.setattr(driver_mod, "mac_stop_txrx", lambda _t: None)
    monkeypatch.setattr(driver_mod, "mac_cc_reset", lambda _t: None)
    monkeypatch.setattr(driver_mod, "mac_resume", lambda _t: None)
    d = MT76x2UDriver(MagicMock(), MagicMock())
    d.transport.read32 = lambda _reg: 0   # MT_TX_STAT_FIFO empty
    d.asic_rev = 0
    monkeypatch.setattr(d, "_ext_pa_for", lambda _channel: False)
    monkeypatch.setattr(d, "_high_gain_for", lambda _channel: (0, 0))

    tune = asyncio.create_task(d.set_channel(36))
    await tune_started.wait()
    tx = asyncio.create_task(d.inject_frame(_DEAUTH))
    await _yield_to_tasks()
    assert events == ["tune start"]
    tune_release.set()
    await tune
    await tx
    assert events == ["tune start", "tune end", ("tx", 36)]


async def test_close_waits_for_in_flight_tx_before_release(monkeypatch):
    events = []
    tx_started = asyncio.Event()
    tx_release = asyncio.Event()

    async def blocking_tx(*_a, **_kw):
        events.append("tx start")
        tx_started.set()
        await tx_release.wait()
        events.append("tx end")

    monkeypatch.setattr(driver_mod, "tx_inject_frame", blocking_tx)
    monkeypatch.setattr(driver_mod.usb.util, "release_interface",
                        lambda _dev, _intf: events.append("release"))
    monkeypatch.setattr(driver_mod.usb.util, "dispose_resources", lambda _dev: None)
    d = MT76x2UDriver(MagicMock(), MagicMock())
    d.transport.read32 = lambda _reg: 0   # MT_TX_STAT_FIFO empty

    tx = asyncio.create_task(d.inject_frame(_DEAUTH))
    await tx_started.wait()
    closing = asyncio.create_task(d.close())
    await _yield_to_tasks()
    assert events == ["tx start"]
    tx_release.set()
    await tx
    await closing
    assert events == ["tx start", "tx end", "release"]


async def test_close_after_a_cancelled_inject_waits_for_the_write(monkeypatch):
    events = []
    tx_started = asyncio.Event()
    tx_release = asyncio.Event()

    async def blocking_tx(*_a, **_kw):
        events.append("tx start")
        tx_started.set()
        await tx_release.wait()
        events.append("tx end")

    monkeypatch.setattr(driver_mod, "tx_inject_frame", blocking_tx)
    monkeypatch.setattr(driver_mod.usb.util, "release_interface",
                        lambda _dev, _intf: events.append("release"))
    monkeypatch.setattr(driver_mod.usb.util, "dispose_resources",
                        lambda _dev: events.append("dispose"))
    d = MT76x2UDriver(MagicMock(), MagicMock())
    d.transport.read32 = lambda _reg: 0   # MT_TX_STAT_FIFO empty

    tx = asyncio.create_task(d.inject_frame(_DEAUTH))
    await tx_started.wait()
    tx.cancel()
    await _yield_to_tasks()
    closing = asyncio.create_task(d.close())
    await _yield_to_tasks()
    assert events == ["tx start"]
    tx_release.set()
    await closing
    assert tx.cancelled()
    assert events == ["tx start", "tx end", "release", "dispose"]


async def test_close_issues_no_control_transfers_after_the_tx_drain(monkeypatch, caplog):
    # mt76x2u_disconnect sets MT76_REMOVED first (mt76x2/usb.c:98): mac_stop returns -EIO (usb_mac.c:101)
    events = []
    tx_started = asyncio.Event()
    tx_release = asyncio.Event()

    async def blocking_tx(*_a, **_kw):
        tx_started.set()
        await tx_release.wait()
        events.append("tx end")

    monkeypatch.setattr(driver_mod, "tx_inject_frame", blocking_tx)
    monkeypatch.setattr(driver_mod.usb.util, "release_interface",
                        lambda _dev, _intf: events.append("release"))
    monkeypatch.setattr(driver_mod.usb.util, "dispose_resources",
                        lambda _dev: events.append("dispose"))
    d = MT76x2UDriver(MagicMock(), MagicMock())
    d.dev.ctrl_transfer.side_effect = lambda **_kw: events.append("ctrl_transfer") or bytes(4)
    d._rx_drainer = MagicMock(stop=AsyncMock(side_effect=lambda: events.append("rx stop")))

    tx = asyncio.create_task(d.inject_frame(_DEAUTH))
    await tx_started.wait()
    with caplog.at_level(logging.DEBUG):
        closing = asyncio.create_task(d.close())
        await _yield_to_tasks()
        tx_release.set()
        await tx
        await closing
    assert events == ["tx end", "rx stop", "release", "dispose"]
    assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []


async def test_a_cancelled_inject_whose_write_fails_leaves_no_unretrieved_exception(monkeypatch):
    loop = asyncio.get_running_loop()
    exception_contexts = []
    loop.set_exception_handler(lambda _loop, context: exception_contexts.append(context))
    tx_started = asyncio.Event()
    tx_release = asyncio.Event()

    async def failing_tx(*_a, **_kw):
        tx_started.set()
        await tx_release.wait()
        raise usb.core.USBError("device removed", errno=errno.ENODEV)

    monkeypatch.setattr(driver_mod, "tx_inject_frame", failing_tx)
    d = MT76x2UDriver(MagicMock(), MagicMock())
    d.transport.read32 = lambda _reg: 0   # MT_TX_STAT_FIFO empty
    tx = asyncio.create_task(d.inject_frame(_DEAUTH))
    await tx_started.wait()
    tx.cancel()
    await _yield_to_tasks()
    tx_release.set()
    await asyncio.wait({tx})
    await d._stat_work
    gc.collect()
    await _yield_to_tasks()
    loop.set_exception_handler(None)
    assert tx.cancelled()
    assert exception_contexts == []


async def _sent(*_a, **_kw):
    pass


def _one_entry_per_pass():
    """MT_TX_STAT_FIFO that refills between passes: valid, empty, valid, empty, ..."""
    fifo_reads = 0

    def read32(reg):
        nonlocal fifo_reads
        if reg != MT_TX_STAT_FIFO:
            return 0
        fifo_reads += 1
        return MT_TX_STAT_FIFO_VALID if fifo_reads % 2 else 0
    return read32


async def test_tx_completion_drains_stat_fifo_and_requeues_until_a_pass_reads_none(monkeypatch):
    monkeypatch.setattr(driver_mod, "tx_inject_frame", _sent)
    d = MT76x2UDriver(MagicMock(), MagicMock())
    fifo = [MT_TX_STAT_FIFO_VALID, MT_TX_STAT_FIFO_VALID, 0, 0]
    reads = []

    def read32(reg):
        reads.append(reg)
        return fifo.pop(0) if reg == MT_TX_STAT_FIFO else 0

    d.transport.read32 = read32
    await d.inject_frame(_DEAUTH)
    await d._stat_work
    # two entries and an empty read, then the requeued pass reads empty
    assert reads == [MT_TX_STAT_FIFO_EXT, MT_TX_STAT_FIFO] * 4
    assert fifo == []


async def test_tx_completion_while_stat_work_runs_queues_no_second_one(monkeypatch):
    monkeypatch.setattr(driver_mod, "tx_inject_frame", _sent)
    d = MT76x2UDriver(MagicMock(), MagicMock())
    d.transport.read32 = _one_entry_per_pass()
    await d.inject_frame(_DEAUTH)
    first = d._stat_work
    await d.inject_frame(_DEAUTH)
    assert d._stat_work is first
    first.cancel()
    await asyncio.wait({first})


async def test_close_cancels_stat_work_before_release(monkeypatch):
    events = []

    monkeypatch.setattr(driver_mod, "tx_inject_frame", _sent)
    monkeypatch.setattr(driver_mod.usb.util, "release_interface",
                        lambda _dev, _intf: events.append("release"))
    monkeypatch.setattr(driver_mod.usb.util, "dispose_resources", lambda _dev: None)
    d = MT76x2UDriver(MagicMock(), MagicMock())
    d.transport.read32 = _one_entry_per_pass()
    await d.inject_frame(_DEAUTH)
    stat_work = d._stat_work
    await _yield_to_tasks()
    assert not stat_work.done()          # every pass reads an entry, so it keeps requeueing
    await d.close()
    assert stat_work.cancelled()
    assert d._stat_work is None
    assert events == ["release"]


async def test_close_waits_for_a_stat_work_pass_running_in_its_thread(monkeypatch):
    # cancel_work_sync waits for the running stat_work (usb.c:1038)
    events = []
    pass_started = threading.Event()
    pass_release = threading.Event()

    def read32(reg):
        if reg == MT_TX_STAT_FIFO:
            pass_started.set()
            pass_release.wait()
            events.append("pass end")
        return 0

    monkeypatch.setattr(driver_mod, "tx_inject_frame", _sent)
    monkeypatch.setattr(driver_mod.usb.util, "release_interface",
                        lambda _dev, _intf: events.append("release"))
    monkeypatch.setattr(driver_mod.usb.util, "dispose_resources", lambda _dev: None)
    d = MT76x2UDriver(MagicMock(), MagicMock())
    d.transport.read32 = read32
    await d.inject_frame(_DEAUTH)
    await asyncio.get_running_loop().run_in_executor(None, pass_started.wait)
    closing = asyncio.create_task(d.close())
    try:
        await _yield_to_tasks()
        assert events == []
    finally:
        pass_release.set()
    await closing
    assert events == ["pass end", "release"]


async def test_a_cancelled_stat_work_whose_pass_fails_leaves_no_unretrieved_exception(monkeypatch):
    loop = asyncio.get_running_loop()
    exception_contexts = []
    loop.set_exception_handler(lambda _loop, context: exception_contexts.append(context))
    pass_started = threading.Event()
    pass_release = threading.Event()

    def read32(reg):
        if reg == MT_TX_STAT_FIFO:
            pass_started.set()
            pass_release.wait()
            raise usb.core.USBError("device removed", errno=errno.ENODEV)
        return 0

    monkeypatch.setattr(driver_mod, "tx_inject_frame", _sent)
    d = MT76x2UDriver(MagicMock(), MagicMock())
    d.transport.read32 = read32
    await d.inject_frame(_DEAUTH)
    stat_work = d._stat_work
    await loop.run_in_executor(None, pass_started.wait)
    stat_work.cancel()
    await _yield_to_tasks()
    pass_release.set()
    await asyncio.wait({stat_work})
    gc.collect()
    await _yield_to_tasks()
    loop.set_exception_handler(None)
    assert stat_work.cancelled()
    assert exception_contexts == []
