from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import usb.core

import wifit3.chips.rt5572.driver as drv
from wifit3.chips.rt5572.driver import RT5572Driver
from wifit3.chips.rt5572.rx import RssiCal


def _driver_on_ch1() -> RT5572Driver:
    d = RT5572Driver(MagicMock())
    d.chip_id = SimpleNamespace(silicon_id=0x5592)
    d._eeprom = SimpleNamespace(rssi_bg_offset0=1, rssi_bg_offset1=2, rssi_bg_offset2=3, lna_gain_bg=4,
                                rssi_a_offset0=5, rssi_a_offset1=6, rssi_a_offset2=7, lna_gain_a=8,
                                lna_gain_a1=9, lna_gain_a2=10)
    d._rssi_cal = RssiCal(1, 2, 3, 4)
    d._channel_kwargs = lambda channel: {}
    return d


async def test_set_channel_stops_rx_across_lna_gain_survey_tune_and_band(monkeypatch):
    """rt2x00mac_config: stop_queue(RX), config_lna_gain, update_survey, config_channel, curr_band,
    start_queue(RX) (rt2x00mac.c:325-347, rt2800lib.c:5682-5691, rt2x00config.c:252)."""
    d = _driver_on_ch1()
    steps = []
    monkeypatch.setattr(drv, "toggle_rx", lambda _t, enable: steps.append(("toggle_rx", enable, d._rssi_cal)))
    monkeypatch.setattr(drv, "update_survey", lambda _t: steps.append(("update_survey", d._rssi_cal)))
    monkeypatch.setattr(drv, "reconfig_channel",
                        lambda _t, _sid, ch, **_kw: steps.append(("reconfig_channel", ch, d._rssi_cal)))
    await d.set_channel(36)
    assert steps == [
        ("toggle_rx", False, RssiCal(1, 2, 3, 4)),
        ("update_survey", RssiCal(1, 2, 3, 8)),
        ("reconfig_channel", 36, RssiCal(1, 2, 3, 8)),
        ("toggle_rx", True, RssiCal(5, 6, 7, 8)),
    ]
    assert d.current_channel == 36


async def test_set_channel_restarts_rx_when_the_tune_raises(monkeypatch):
    """rt2x00mac_config always turns RX back on (rt2x00mac.c:347)."""
    d = _driver_on_ch1()
    rx_toggles = []

    def failing_reconfig_channel(*_a, **_kw):
        raise usb.core.USBError("timeout")

    monkeypatch.setattr(drv, "toggle_rx", lambda _t, enable: rx_toggles.append(enable))
    monkeypatch.setattr(drv, "update_survey", lambda _t: None)
    monkeypatch.setattr(drv, "reconfig_channel", failing_reconfig_channel)
    with pytest.raises(usb.core.USBError):
        await d.set_channel(6)
    assert rx_toggles == [False, True]


async def test_set_channel_to_the_current_channel_writes_nothing():
    """mac80211 skips an identical chandef (cfg.c:1068-1070)."""
    dev = MagicMock()
    d = RT5572Driver(dev)
    d.chip_id = SimpleNamespace(silicon_id=0x5592)
    await d.set_channel(d.current_channel)
    dev.ctrl_transfer.assert_not_called()
