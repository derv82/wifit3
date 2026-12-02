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
        call.chan.set_channel_bw(order.transport, 1, drv._bb_swing_2g, drv._bb_swing_5g, drv._ext_lna_2g),
        call.txpower.set_tx_power(order.transport, 1, drv._tx_power),
        call.enter_monitor(order.transport),
    ]
