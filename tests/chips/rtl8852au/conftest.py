import pytest

from wifit3.chips.rtl8852au import driver as driver_module
from wifit3.chips.rx_reader import RxReaderThread


@pytest.fixture(autouse=True)
def rx_reader(monkeypatch):
    """The fake cards have no bulk-IN data: _bringup() must not leave a reader thread on them."""
    monkeypatch.setattr(RxReaderThread, "start", lambda reader: None)


@pytest.fixture(autouse=True)
def core_start(monkeypatch):
    """_bringup() ends after the probe; test_core_start.py puts rtw89_core_start back, and test_add_interface.py
    rtw89_ops_add_interface."""
    monkeypatch.setattr(driver_module, "rtw89_core_start", lambda rtwdev: 0)
    monkeypatch.setattr(driver_module, "rtw89_ops_add_interface", lambda rtwdev: 0)
