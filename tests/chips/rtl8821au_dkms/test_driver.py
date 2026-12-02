import logging
from unittest.mock import MagicMock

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
    drv = Rtl8821auDkmsDriver(MagicMock())
    drv.enable_dig = False
    with caplog.at_level(logging.ERROR, logger=driver_module.__name__):
        assert await drv._bringup() is True
    assert drv.bFWReady is False
    assert "Download Firmware failed!!" in caplog.text
    driver_module.mac.hal_init_misc_post.assert_called_once()
    driver_module.monitor.enter_monitor.assert_called_once()
