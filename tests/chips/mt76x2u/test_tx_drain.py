"""mt76x2u TX against a channel switch and close: mac80211.c:1037-1041, usb_main.c:30 -> usb.c:1000."""
import asyncio
from unittest.mock import MagicMock

import wifit3.chips.mt76x2u.driver as driver_mod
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

    async def record_tx(_transport, _frame, ack, channel):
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

    async def mac_stop(_t):
        return True

    monkeypatch.setattr(driver_mod, "tx_inject_frame", blocking_tx)
    monkeypatch.setattr(driver_mod, "mac_stop", mac_stop)
    monkeypatch.setattr(driver_mod.usb.util, "release_interface",
                        lambda _dev, _intf: events.append("release"))
    monkeypatch.setattr(driver_mod.usb.util, "dispose_resources", lambda _dev: None)
    d = MT76x2UDriver(MagicMock(), MagicMock())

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

    async def mac_stop(_t):
        return True

    monkeypatch.setattr(driver_mod, "tx_inject_frame", blocking_tx)
    monkeypatch.setattr(driver_mod, "mac_stop", mac_stop)
    monkeypatch.setattr(driver_mod.usb.util, "release_interface",
                        lambda _dev, _intf: events.append("release"))
    monkeypatch.setattr(driver_mod.usb.util, "dispose_resources",
                        lambda _dev: events.append("dispose"))
    d = MT76x2UDriver(MagicMock(), MagicMock())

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
