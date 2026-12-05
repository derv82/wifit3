"""Hardware-free regression for the connect() detected-config log.

The reference EFUSE burn is logged untagged; a burn that selects a ported-but-HW-untested branch
is tagged `[untested variant]`.
"""
import asyncio
import errno
import logging
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import usb.core

from wifit3.chips.rtl8821cu_dkms import driver as driver_mod
from wifit3.chips.rtl8821cu_dkms.efuse import EEPROM_MAC_ADDR_8821CU
from wifit3.chips.rtl8821cu_dkms.driver import Rtl8821cuDkmsDriver
from wifit3.errors import SetChannelError


def _info(**kw):
    base = dict(rfe_type=0x22, chip_ver=4, default_rf_set=0, single_ant_path=1, ant_num=1,
                phydm_package_type=1, crystal_cap=0x2E, bt_coexist=True)
    base.update(kw)
    return SimpleNamespace(**base)


def _log(info, caplog):
    drv = object.__new__(Rtl8821cuDkmsDriver)     # skip __init__ (no USB device needed)
    with caplog.at_level(logging.INFO, logger="wifit3.chips.rtl8821cu_dkms.driver"):
        drv._log_detected_config(info)
    return caplog.text


def test_reference_burn_is_untagged(caplog):
    txt = _log(_info(), caplog)
    assert "rfe_type=0x22" in txt and "rf_set=BTG" in txt
    assert "untested variant" not in txt


def test_non_reference_rfe_is_tagged(caplog):
    txt = _log(_info(rfe_type=0x02, default_rf_set=0), caplog)
    assert "[untested variant]" in txt


def test_non_reference_cut_is_tagged(caplog):
    txt = _log(_info(chip_ver=0), caplog)      # A-cut
    assert "[untested variant]" in txt


async def test_a_failed_tune_keeps_the_latched_band(monkeypatch):
    """need_switch_band never rolls current_band_type back (rtl8821c_phy.c:492-494)."""
    def failing_set_channel(t, _info, channel):
        t.current_band = 1
        raise usb.core.USBError("no device", errno=errno.ENODEV)

    monkeypatch.setattr(driver_mod.chan, "set_channel", failing_set_channel)
    d = Rtl8821cuDkmsDriver(MagicMock())
    d.transport = MagicMock()
    with pytest.raises(usb.core.USBError):
        await d.set_channel(36)
    assert d.transport.current_band == 1


async def test_set_channel_rejects_an_unsupported_channel():
    d = Rtl8821cuDkmsDriver(MagicMock())
    with pytest.raises(SetChannelError):
        await d.set_channel(15)


async def test_connect_starts_the_rx_reader_after_the_first_tune_and_sets_the_efuse_mac(monkeypatch):
    calls = []
    log_map = bytearray(0x200)
    log_map[EEPROM_MAC_ADDR_8821CU:EEPROM_MAC_ADDR_8821CU + 6] = bytes.fromhex("02000000AB01")
    info = SimpleNamespace(eeprom_thermal=0x1A, log_map=bytes(log_map))
    monkeypatch.setattr(driver_mod.bringup, "phase_chip_info", lambda t: info)
    for phase in ("phase_fw_caps", "phase_hal_init", "phase_iface", "phase_monitor"):
        monkeypatch.setattr(driver_mod.bringup, phase, lambda t, i, phase=phase: calls.append(phase) or MagicMock())
    monkeypatch.setattr(driver_mod.efuse, "thermal_offset", lambda i: 0)
    reader = MagicMock()
    reader.start.side_effect = lambda: calls.append("reader")
    monkeypatch.setattr(driver_mod, "RxReaderThread", MagicMock(return_value=reader))
    d = Rtl8821cuDkmsDriver(MagicMock())
    d._claim = lambda: None
    d.transport.usb_dvobj_init = lambda: None
    d._log_detected_config = lambda i: None
    await d.connect()
    d._watchdog_task.cancel()
    await asyncio.gather(d._watchdog_task, return_exceptions=True)
    assert calls == ["phase_fw_caps", "phase_hal_init", "phase_iface", "reader", "phase_monitor"]
    assert d.mac_address == "02:00:00:00:ab:01"
