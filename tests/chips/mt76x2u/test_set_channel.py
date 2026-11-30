import asyncio
from unittest.mock import MagicMock

import pytest

import wifit3.chips.mt76x2u.chan as chan_mod
import wifit3.chips.mt76x2u.driver as driver_mod
from wifit3.chips.mt76x2u.driver import MT76x2UDriver
from wifit3.chips.mt76x2u.eeprom import read_power_info, read_rate_power
from wifit3.chips.mt76x2u.phy import Mt76x2CalState
from wifit3.errors import SetChannelError


async def test_set_channel_raises_when_the_mcu_switch_fails(monkeypatch):
    async def failing_set_channel_20mhz(*_a, **_kw):
        return False

    monkeypatch.setattr(driver_mod, "set_channel_20mhz", failing_set_channel_20mhz)
    monkeypatch.setattr(driver_mod, "read_rate_power", lambda *_a, **_kw: None)
    monkeypatch.setattr(driver_mod, "read_power_info", lambda *_a, **_kw: None)
    monkeypatch.setattr(driver_mod, "channel_txpower_conf", lambda *_a: 0)
    d = MT76x2UDriver(MagicMock(), MagicMock())
    d.asic_rev = 0
    d.chainmask = 0
    monkeypatch.setattr(d, "_ext_pa_for", lambda _channel: False)
    monkeypatch.setattr(d, "_high_gain_for", lambda _channel: False)
    with pytest.raises(SetChannelError):
        await d.set_channel(6)


async def test_set_channel_rejects_an_unsupported_channel():
    d = MT76x2UDriver(MagicMock(), MagicMock())
    with pytest.raises(SetChannelError):
        await d.set_channel(15)


async def test_cal_tick_reads_current_channel_under_the_cal_lock(monkeypatch):
    """usb_phy.c:13 reads chandef.chan inside mt76.mutex (:48): a tune that holds the lock wins."""
    seen = []

    async def record_channel(_transport, _mcu, ch, **_kw):
        seen.append(ch)
        raise asyncio.CancelledError

    monkeypatch.setattr(driver_mod, "MT_CALIBRATE_INTERVAL_S", 0)
    monkeypatch.setattr(driver_mod, "mt76x2u_phy_channel_calibrate", record_channel)
    d = MT76x2UDriver(MagicMock(), MagicMock())
    monkeypatch.setattr(d, "_high_gain_for", lambda _channel: (0, 0))
    d.current_channel = 1
    async with d._cal_lock:
        task = asyncio.create_task(d._periodic_calibrate())
        for _ in range(5):
            await asyncio.sleep(0)
        d.current_channel = 36
    await task
    assert seen == [36]


async def test_cal_tick_is_skipped_after_a_scan_tune_and_calibrates_after_a_non_scan_tune(monkeypatch):
    """Deviation from usb_phy.c:42-58: a scan tune leaves the cal tick with nothing to do."""
    calls = []

    async def tuned(*_a, **_kw):
        return True

    async def record_channel_calibrate(_transport, _mcu, ch, **_kw):
        calls.append(("channel_calibrate", ch))

    monkeypatch.setattr(driver_mod, "set_channel_20mhz", tuned)
    monkeypatch.setattr(driver_mod, "read_rate_power", lambda *_a, **_kw: None)
    monkeypatch.setattr(driver_mod, "read_power_info", lambda *_a, **_kw: None)
    monkeypatch.setattr(driver_mod, "channel_txpower_conf", lambda *_a: 0)
    monkeypatch.setattr(driver_mod, "mt76x2u_phy_channel_calibrate", record_channel_calibrate)
    monkeypatch.setattr(driver_mod, "update_channel_gain", lambda *_a, **_kw: calls.append("update_channel_gain"))
    monkeypatch.setattr(driver_mod, "has_ext_lna", lambda *_a: False)
    d = MT76x2UDriver(MagicMock(), MagicMock())
    d.transport = MagicMock()
    d.mcu = MagicMock()
    d.asic_rev = 0
    monkeypatch.setattr(d, "_ext_pa_for", lambda _channel: False)
    monkeypatch.setattr(d, "_high_gain_for", lambda _channel: (0, 0))

    await d.set_channel(6, scan=True)
    d.transport.reset_mock()
    d.mcu.reset_mock()
    async with d._cal_lock:
        await asyncio.wait_for(d._mt76x2u_phy_calibrate(), timeout=1)
    assert calls == []
    assert d.transport.mock_calls == []
    assert d.mcu.mock_calls == []

    await d.set_channel(36)
    await d._mt76x2u_phy_calibrate()
    assert calls == [("channel_calibrate", 36), "update_channel_gain"]


async def test_set_channel_20mhz_sends_init_gain_right_after_mcu_set_channel(monkeypatch):
    """usb_phy.c:137-141: no sleep between mt76x2_mcu_set_channel and mt76x2_mcu_init_gain."""
    events = []

    async def record_set_channel(*_a, **_kw):
        events.append("mcu_set_channel")
        return True

    async def record_init_gain(*_a, **_kw):
        events.append("mcu_init_gain")
        raise asyncio.CancelledError

    async def record_sleep(*_a, **_kw):
        events.append("sleep")

    monkeypatch.setattr(chan_mod, "mcu_set_channel", record_set_channel)
    monkeypatch.setattr(chan_mod, "mcu_init_gain", record_init_gain)
    monkeypatch.setattr(asyncio, "sleep", record_sleep)
    with pytest.raises(asyncio.CancelledError):
        await chan_mod.set_channel_20mhz(
            MagicMock(), MagicMock(), 6, 0, 0x0202,
            cal=Mt76x2CalState(), eeprom=bytes(512),
            rate_power=read_rate_power(bytes(512), band_2g=True),
            power_info=read_power_info(bytes(512), 6, band_2g=True, tssi_enabled=False),
        )
    assert events == ["mcu_set_channel", "mcu_init_gain"]
