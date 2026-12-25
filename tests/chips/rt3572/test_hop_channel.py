from types import SimpleNamespace
from unittest.mock import MagicMock

import wifit3.chips.rt3572.driver as drv
from wifit3.chips.rt3572.driver import RT3572Driver
from wifit3.chips.rt3572.rx import RssiCal


def _driver_on_ch1() -> RT3572Driver:
    d = RT3572Driver(MagicMock())
    d.chip_id = SimpleNamespace(silicon_id=0x3572)
    d._eeprom = SimpleNamespace(rssi_bg_offset0=1, rssi_bg_offset1=2, rssi_bg_offset2=3, lna_gain_bg=4,
                                rssi_a_offset0=5, rssi_a_offset1=6, rssi_a_offset2=7, lna_gain_a=8,
                                lna_gain_a1=9, lna_gain_a2=10, txpath=1, rxpath=1)
    d._rssi_cal = RssiCal(1, 2, 3, 4)
    d._channel_kwargs = lambda channel: {}
    return d


async def test_set_channel_runs_rt2x00mac_config_with_rx_stopped(monkeypatch):
    """rt2x00mac_config: stop_queue(RX), config_lna_gain, update_survey, config_channel, curr_band,
    reset_tuner, config_ant, reset_tuner, start_queue(RX) (rt2x00mac.c:326-349, rt2800lib.c:5682-5691,
    rt2x00config.c:150-157, 252, 262-263, rt2800lib.c:5749-5750)."""
    d = _driver_on_ch1()
    steps = []
    monkeypatch.setattr(drv, "toggle_rx", lambda _t, enable: steps.append(("toggle_rx", enable, d._rssi_cal)))
    monkeypatch.setattr(drv, "update_survey", lambda _t: steps.append(("update_survey", d._rssi_cal)))
    monkeypatch.setattr(drv, "set_channel", lambda _t, _sid, ch, **_kw: steps.append(("set_channel", ch, d._rssi_cal)))
    monkeypatch.setattr(drv, "set_vgc", lambda _t, _sid, vgc, **_kw: steps.append(("set_vgc", vgc)))
    monkeypatch.setattr(drv, "config_ant", lambda _t, _sid, _ev, is_2g, *_a: steps.append(("config_ant", is_2g)))
    await d.set_channel(36)
    vgc = 0x32 + (8 * 5) // 3
    assert steps == [
        ("toggle_rx", False, RssiCal(1, 2, 3, 4)),
        ("update_survey", RssiCal(1, 2, 3, 8)),
        ("set_channel", 36, RssiCal(1, 2, 3, 8)),
        ("set_vgc", vgc),
        ("config_ant", False),
        ("set_vgc", vgc),
        ("toggle_rx", True, RssiCal(5, 6, 7, 8)),
    ]
    assert d.current_channel == 36


async def test_set_channel_to_the_current_channel_writes_nothing():
    """mac80211 skips an identical chandef (cfg.c:1068-1070)."""
    dev = MagicMock()
    d = RT3572Driver(dev)
    d.chip_id = SimpleNamespace(silicon_id=0x3572)
    await d.set_channel(d.current_channel)
    dev.ctrl_transfer.assert_not_called()
