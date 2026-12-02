import logging
from unittest.mock import MagicMock, call

import pytest

from wifit3.chips.rtl8821au_dkms import driver as driver_module
from wifit3.chips.rtl8821au_dkms.driver import Rtl8821auDkmsDriver
from wifit3.errors import SetChannelError


async def test_set_channel_rejects_an_unsupported_channel_before_any_write():
    drv = object.__new__(Rtl8821auDkmsDriver)     # skip __init__ (no USB device needed)
    drv.transport = MagicMock()
    with pytest.raises(SetChannelError):
        await drv.set_channel(200)
    assert drv.transport.method_calls == []


async def test_scan_hop_applies_tx_power(monkeypatch):
    for name in ("chan", "txpower"):
        monkeypatch.setattr(driver_module, name, MagicMock())
    drv = Rtl8821auDkmsDriver(MagicMock())
    await drv.set_channel(6, scan=True)
    await drv.set_channel(36, scan=True)
    driver_module.txpower.set_tx_power.assert_called_once_with(drv.transport, 6, drv._tx_power, drv.is_mp_chip,
                                                               drv.rf_calibrate_info)
    driver_module.txpower.set_tx_power_5g.assert_called_once_with(drv.transport, 36, drv._tx_power_5g,
                                                                  drv.is_mp_chip, drv.rf_calibrate_info)


async def test_bringup_continues_after_fwdl_failure(monkeypatch, caplog):
    for name in ("efuse", "mac", "bb", "rf", "chan", "txpower", "dig", "monitor", "RxReaderThread"):
        monkeypatch.setattr(driver_module, name, MagicMock())
    monkeypatch.setattr(driver_module, "_load_firmware", lambda: b"")
    firmware = MagicMock()
    firmware.bring_up.return_value = False
    monkeypatch.setattr(driver_module, "firmware", firmware)
    driver_module.efuse.read_chip_params.return_value.mac_address = "00:11:22:33:44:55"
    drv = Rtl8821auDkmsDriver(MagicMock())
    drv.enable_dig = False
    with caplog.at_level(logging.ERROR, logger=driver_module.__name__):
        assert await drv._bringup() is True
    assert drv.bFWReady is False
    assert "Download Firmware failed!!" in caplog.text
    driver_module.mac.hal_init_misc_post.assert_called_once()
    driver_module.monitor.enter_monitor.assert_called_once()


async def test_bringup_writes_efuse_mac_after_hal_init(monkeypatch):
    for name in ("efuse", "mac", "bb", "rf", "chan", "txpower", "dig", "monitor", "firmware", "RxReaderThread"):
        monkeypatch.setattr(driver_module, name, MagicMock())
    monkeypatch.setattr(driver_module, "_load_firmware", lambda: b"")
    driver_module.efuse.read_chip_params.return_value.mac_address = "00:11:22:33:44:55"
    order = MagicMock()
    order.attach_mock(driver_module.mac.hal_init_misc_post, "hal_init_misc_post")
    order.attach_mock(driver_module.monitor._write_mac_addr, "_write_mac_addr")
    order.attach_mock(driver_module.monitor.enter_monitor, "enter_monitor")
    drv = Rtl8821auDkmsDriver(MagicMock())
    drv.enable_dig = False
    await drv._bringup()
    assert [c[0] for c in order.mock_calls] == ["hal_init_misc_post", "_write_mac_addr", "enter_monitor"]
    driver_module.monitor._write_mac_addr.assert_called_once_with(drv.transport, bytes.fromhex("001122334455"))


async def test_bringup_runs_init_hw_mlme_ext_after_the_mac_write(monkeypatch):
    order = MagicMock()
    for name in ("efuse", "mac", "bb", "rf", "chan", "txpower", "dig", "firmware", "RxReaderThread"):
        monkeypatch.setattr(driver_module, name, getattr(order, name))
    monkeypatch.setattr(driver_module.monitor, "_write_mac_addr", order._write_mac_addr)
    monkeypatch.setattr(driver_module.monitor, "enter_monitor", order.enter_monitor)
    monkeypatch.setattr(driver_module, "_load_firmware", lambda: b"")
    order.efuse.read_chip_params.return_value.mac_address = "00:11:22:33:44:55"
    order.transport.read16.return_value = 0x0400
    drv = Rtl8821auDkmsDriver(order.transport)
    drv.enable_dig = False
    await drv._bringup()
    names = [c[0] for c in order.mock_calls]
    after_mac_write = [c for c in order.mock_calls[names.index("_write_mac_addr") + 1:]
                       if not c[0].startswith("RxReaderThread")]
    assert after_mac_write == [
        call.transport.read16(0x06A2),
        call.transport.write16(0x06A2, 0x0500),
        call.chan.set_channel_bw(order.transport, 1, True, True, drv._bb_swing_2g, drv._bb_swing_5g,
                                 drv._ext_lna_2g, drv.is_mp_chip, drv.drv_ant_band_switch, drv.dm_ra_table,
                                 drv.rf_table, drv.rf_calibrate_info),
        call.txpower.set_tx_power(order.transport, 1, drv._tx_power, drv.is_mp_chip, drv.rf_calibrate_info),
        call.enter_monitor(order.transport),
    ]


def _closing_driver(transport):
    drv = Rtl8821auDkmsDriver(transport)
    drv.bup = True
    drv.bFWReady = True
    return drv


async def test_close_runs_hal_deinit():
    transport = MagicMock(surprise_removed=False)
    transport.read8.side_effect = lambda a: 0x80 if a == 0x0080 else 0   # MCUFWDL RAM_DL_SEL
    transport.read16.return_value = 0
    drv = _closing_driver(transport)
    await drv.close()
    calls = transport.method_calls
    assert calls[:9] == [
        call.read16(0x0040), call.write16(0x0040, 0),
        call.write32(0x00B4, 0xFFFFFFFF), call.write32(0x00BC, 0xFFFFFFFF),
        call.write32(0x00B0, 0), call.write32(0x00B8, 0),
        call.read16(0x0004), call.write16(0x0004, 0), call.read8(0x04EC),
    ]
    assert call.write8(0x0522, 0xFF) in calls                 # LPS_ENTER flow
    assert call.write8(0x001D, 0x01) in calls                 # _8051Reset8812
    assert calls[-2:] == [call.write8(0x004A, 0x01), call.close()]   # CARD_DISABLE flow, then USB release
    assert transport.surprise_removed is True
    assert drv.bFWReady is False and drv.bup is False


async def test_close_after_unplug_writes_nothing():
    transport = MagicMock(surprise_removed=True)
    await _closing_driver(transport).close()
    assert transport.method_calls == [call.close()]


async def test_close_releases_usb_when_hal_deinit_fails():
    transport = MagicMock(surprise_removed=False)
    transport.read16.side_effect = OSError("No such device")
    await _closing_driver(transport).close()
    assert transport.method_calls[-1] == call.close()
