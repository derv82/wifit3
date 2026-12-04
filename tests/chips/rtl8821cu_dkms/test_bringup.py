"""Probe failures (chip id, cut, EFUSE), the USB EFUSE mask, the hal_read_mac_hidden_rpt timeout and the
rtl8821c_power_off card-disable failure, through connect()."""
import logging

import pytest

from tests.chips.rtl8821cu_dkms.test_no_bt_smoke import _drive, _efuse_phys_map, _FakeTransport, _pack_block
from wifit3.chips.rtl8821cu_dkms import efuse
from wifit3.chips.rtl8821cu_dkms.driver import Rtl8821cuDkmsDriver
from wifit3.errors import BringUpError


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


@pytest.mark.parametrize("reads, stage", [
    ({0x00FC: 0x0A}, "chip-id"),    # halmac_api.c:525-541: SYS_CFG2 other than CHIP_ID_HW_DEF_8821C
    ({0x00F1: 0x60}, "chip-ver"),   # halmac_common_88xx.c:3203-3204: chip_ver 6 is past F-cut
])
def test_chip_id_or_cut_fails_probe_before_any_write(reads, stage):
    t = _FakeTransport(_efuse_phys_map())
    t._READS = {**t._READS, **reads}

    with pytest.raises(BringUpError) as err:
        _drive(_driver(t).connect())
    assert err.value.stage == stage
    assert t.writes == []


def test_autoload_fail_skips_efuse_dump_and_fails_probe():
    t = _FakeTransport(_efuse_phys_map())
    t._READS = {**t._READS, 0x000A: 0x00}       # AUTOLOAD_SUS clear: rtl8821c_ops.c:475 autoload fail

    with pytest.raises(BringUpError, match="Empty EFUSE with unknown REF type!!"):
        _drive(_driver(t).connect())
    # rtw_efuse.c:3213: no bank switch / 0x30 dump; the 0xFF map fails Hal_ReadRFEType (:404-409).
    assert t.writes == []


def test_unfused_rfe_byte_fails_probe_before_power_on():
    id_only = _pack_block(0, {0: (0x29, 0x81)})                 # valid map, 0xCA stays 0xFF
    t = _FakeTransport(id_only + b"\xff" * (efuse.EFUSE_SIZE_8821C - len(id_only)))

    with pytest.raises(BringUpError, match="Empty EFUSE with unknown REF type!!"):
        _drive(_driver(t).connect())
    assert ("W8", 0x01A0, 0xFD) not in t.writes                 # hal_read_mac_hidden_rpt never ran


def test_usb_efuse_mask_blanks_masked_logical_bytes(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda *a, **k: None)
    block = _pack_block(3, {1: (0x11, 0x22), 2: (0x33, 0x44)})   # logical 0x1A-0x1D
    t = _FakeTransport(block + _efuse_phys_map()[:-len(block)])
    driver = _driver(t)

    assert _drive(driver.connect()) is True
    # Array_MP_8821C_MUSB[1] = 0xF3: bit 0x02 (0x1A-0x1B) set keeps them, bit 0x04 (0x1C-0x1D) clear masks.
    assert driver.info.log_map[0x1A:0x1E] == bytes((0x11, 0x22, 0xFF, 0xFF))
