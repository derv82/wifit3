from unittest.mock import MagicMock

import pytest
import usb.core

from wifit3.chips.rt5372 import chan, mac
from wifit3.chips.rt5372.constants import RT5392, ChipInfo


def test_set_channel_restarts_rx_when_the_tune_raises(monkeypatch):
    """rt2x00mac_config always turns RX back on (rt2x00mac.c:349)."""
    rx_queue = []

    def failing_update_survey(_t):
        raise usb.core.USBError("timeout")

    monkeypatch.setattr(mac, "stop_queue_rx", lambda _t: rx_queue.append("stop"))
    monkeypatch.setattr(mac, "start_queue_rx", lambda _t: rx_queue.append("start"))
    monkeypatch.setattr(chan, "config_lna_gain", lambda _ev, _channel: 0)
    monkeypatch.setattr(chan, "update_survey", failing_update_survey)
    with pytest.raises(usb.core.USBError):
        chan.set_channel(MagicMock(), None, None, None, 6)
    assert rx_queue == ["stop", "start"]


@pytest.mark.parametrize("lna_gain, bbp66_writes", [(0x72, []), (0xF2, []), (0x10, [(66, 0x3C), (66, 0x3C)])])
def test_set_channel_writes_bbp66_only_for_a_nonzero_u8_vgc(monkeypatch, lna_gain, bbp66_writes):
    """rt2x00link_reset_tuner zeroes qual->vgc_level (rt2x00link.c:269); rt2800_set_vgc writes BBP66
    only if the u8 0x1c + 2*lna_gain differs (rt2800lib.c:5737, 5761)."""
    monkeypatch.setattr(mac, "stop_queue_rx", lambda _t: None)
    monkeypatch.setattr(mac, "start_queue_rx", lambda _t: None)
    monkeypatch.setattr(chan, "config_lna_gain", lambda _ev, _channel: lna_gain)
    monkeypatch.setattr(chan, "update_survey", lambda _t: None)
    monkeypatch.setattr(chan, "config_channel", lambda _t, _chip, _ev, _channel, _lna_gain: None)
    monkeypatch.setattr(chan, "config_txpower", lambda _t, _chip, _ev: None)
    monkeypatch.setattr(chan, "config_ant", lambda _t, _chip, _ev: None)
    t = MagicMock()
    chan.set_channel(t, ChipInfo(rt=RT5392, rev=0x0223), None, None, 6)
    assert [c.args for c in t.bbp_write.call_args_list] == bbp66_writes
