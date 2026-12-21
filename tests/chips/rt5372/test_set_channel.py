from unittest.mock import MagicMock

import pytest

from wifit3.chips.rt5372 import chan, mac
from wifit3.chips.rt5372.constants import (
    RT5392,
    TX_PWR_CFG_0,
    TX_PWR_CFG_1,
    TX_PWR_CFG_2,
    TX_PWR_CFG_3,
    TX_PWR_CFG_4,
    ChipInfo,
)
from wifit3.chips.rt5372.driver import RT5372Driver
from wifit3.errors import SetChannelError


@pytest.mark.parametrize("lna_gain, bbp66_writes", [(0x72, []), (0xF2, []), (0x10, [(66, 0x3C), (66, 0x3C)])])
def test_set_channel_writes_bbp66_only_for_a_nonzero_u8_vgc(monkeypatch, lna_gain, bbp66_writes):
    """rt2x00link_reset_tuner zeroes qual->vgc_level (rt2x00link.c:269); rt2800_set_vgc writes BBP66
    only if the u8 0x1c + 2*lna_gain differs (rt2800lib.c:5737, 5761)."""
    monkeypatch.setattr(mac, "stop_queue_rx", lambda _t: None)
    monkeypatch.setattr(mac, "start_queue_rx", lambda _t: None)
    monkeypatch.setattr(chan, "update_survey", lambda _t: None)
    monkeypatch.setattr(chan, "config_channel", lambda _t, _chip, _ev, _channel, _lna_gain: None)
    monkeypatch.setattr(chan, "config_txpower", lambda _t, _chip, _ev: None)
    monkeypatch.setattr(chan, "config_ant", lambda _t, _chip, _ev: None)
    t = MagicMock()
    chan.set_channel(t, ChipInfo(rt=RT5392, rev=0x0223), MagicMock(lna_gain_bg=lna_gain), 6)
    assert [c.args for c in t.bbp_write.call_args_list] == bbp66_writes


async def test_set_channel_to_the_current_channel_does_not_tune(monkeypatch):
    """ieee80211_set_monitor_channel returns on an identical chandef (mac80211 cfg.c:1068-1070)."""
    tunes = []
    monkeypatch.setattr(chan, "set_channel", lambda _t, _chip, _ev, channel: tunes.append(channel))
    driver = RT5372Driver(MagicMock())
    driver._chip, driver._eeprom = MagicMock(), MagicMock()
    await driver.set_channel(6)
    await driver.set_channel(6)
    await driver.set_channel(1)
    assert tunes == [6, 1]


def test_set_channel_caps_tx_power_at_0xc_only(monkeypatch):
    """No regulatory domain: rt2800_compensate_txpower's reg_limit is 0 under CAPABILITY_POWER_LIMIT
    too, so each TX_PWR_CFG nibble is min(txpower + delta, 0xc) (rt2800lib.c:4795-4796)."""
    monkeypatch.setattr(mac, "stop_queue_rx", lambda _t: None)
    monkeypatch.setattr(mac, "start_queue_rx", lambda _t: None)
    monkeypatch.setattr(chan, "update_survey", lambda _t: None)
    monkeypatch.setattr(chan, "config_channel", lambda _t, _chip, _ev, _channel, _lna_gain: None)
    monkeypatch.setattr(chan, "config_ant", lambda _t, _chip, _ev: None)
    t = MagicMock()
    t.register_read.return_value = 0
    t.bbp_read.return_value = 0
    ev = MagicMock(lna_gain_bg=0x72)
    ev.word.return_value = 0x5F5F
    chan.set_channel(t, ChipInfo(rt=RT5392, rev=0x0223), ev, 6)
    tx_pwr_cfg = (TX_PWR_CFG_0, TX_PWR_CFG_1, TX_PWR_CFG_2, TX_PWR_CFG_3, TX_PWR_CFG_4)
    writes = [c.args for c in t.register_write.call_args_list if c.args[0] in tx_pwr_cfg]
    assert writes == [(offset, 0x5C5C5C5C) for offset in tx_pwr_cfg]


async def test_set_channel_before_connect_raises_set_channel_error():
    d = RT5372Driver(MagicMock())
    with pytest.raises(SetChannelError, match="rt5372: driver is not connected"):
        await d.set_channel(6)
