"""hal_read_mac_hidden_rpt timeout and rtl8821c_power_off card-disable failure, through connect()."""
import logging

import pytest

from tests.chips.rtl8821cu_dkms.test_no_bt_smoke import _drive, _efuse_phys_map, _FakeTransport
from wifit3.chips.rtl8821cu_dkms.driver import Rtl8821cuDkmsDriver


def _driver(t: _FakeTransport) -> Rtl8821cuDkmsDriver:
    driver = Rtl8821cuDkmsDriver(object())
    driver.transport = t
    return driver


def test_mac_hidden_rpt_timeout_acks_powers_off_then_fails(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr("time.sleep", lambda s: clock.__setitem__(0, clock[0] + s))
    monkeypatch.setattr("time.monotonic", lambda: clock[0])
    t = _FakeTransport(_efuse_phys_map())
    t._READS = {**t._READS, 0x01A0: 0x00}       # C2HEVT never reaches C2H_MAC_HIDDEN_RPT

    with pytest.raises(RuntimeError, match=r"Fail! \(80, 800ms\), id:0x00"):
        _drive(_driver(t).connect())

    # hal_com.c:1599-1611: C2H_DBG, then rtw_hal_power_off's card_dis_flow (0x93=0xC4 first row).
    defeature = t.writes.index(("W8", 0x01A0, 0xFD))
    tail = t.writes[defeature:]
    c2h_dbg = tail.index(("W8", 0x01A0, 0x00))
    assert ("W8", 0x0093, 0xC4) in tail[c2h_dbg:]


def test_card_dis_polling_timeout_logs_and_bringup_continues(monkeypatch, caplog):
    monkeypatch.setattr("time.sleep", lambda *a, **k: None)
    t = _FakeTransport(_efuse_phys_map())
    t._READS = {**t._READS, 0x0005: 0x02}       # ACT_TO_CARDEMU polls 0x05[1] == 0: never clears

    with caplog.at_level(logging.ERROR):
        assert _drive(_driver(t).connect()) is True
    assert "Power OFF Fail!!" in caplog.text
