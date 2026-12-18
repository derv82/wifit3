from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import usb.core

import wifit3.chips.rt3572.driver as drv
from wifit3.errors import SetChannelError


def _connected_driver(monkeypatch) -> drv.RT3572Driver:
    d = drv.RT3572Driver(MagicMock())
    d.chip_id = MagicMock()
    d._eeprom = SimpleNamespace(rssi_bg_offset0=0, rssi_bg_offset1=0, rssi_bg_offset2=0, lna_gain_bg=0)
    monkeypatch.setattr(d, "_channel_kwargs", lambda _channel: {})
    monkeypatch.setattr(drv, "toggle_rx", lambda _t, _enable: None)
    monkeypatch.setattr(drv, "update_survey", lambda _t: None)
    return d


async def test_set_channel_propagates_a_usb_error(monkeypatch):
    def failing_set_channel(*_a, **_kw):
        raise usb.core.USBError("timeout")

    monkeypatch.setattr(drv, "set_channel", failing_set_channel)
    d = _connected_driver(monkeypatch)
    with pytest.raises(usb.core.USBError):
        await d.set_channel(6)
    assert d.current_channel != 6


async def test_set_channel_rejects_an_unsupported_channel_before_any_write(monkeypatch):
    tuned = []
    monkeypatch.setattr(drv, "set_channel", lambda *a, **kw: tuned.append(a))
    d = _connected_driver(monkeypatch)
    with pytest.raises(SetChannelError):
        await d.set_channel(144)
    assert tuned == []


async def test_set_channel_after_a_connect_that_failed_before_the_eeprom_read_raises_set_channel_error():
    d = drv.RT3572Driver(MagicMock())
    d.chip_id = MagicMock()
    with pytest.raises(SetChannelError, match="rt3572: driver is not connected"):
        await d.set_channel(6)
