"""Chipset and RF identification at probe: rt2800_probe_rt and rt2800_init_eeprom
(rt2800lib.c:11987-12024, 11179-11235)."""
from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from wifit3.chips.rt5572.bring_up import bring_up
from wifit3.chips.rt5572.constants import RT_RT3572, RT_RT5392, RT_RT5592
from wifit3.chips.rt5572.eeprom import (
    RF3022, RF3052, RF5392, RF5592, parse_eeprom, resolve_rf_chip,
)
from wifit3.chips.rt5572.transport import RT5572Transport
from wifit3.errors import BringUpError


def test_rf_type_decodes_nic_conf0_bits_11_8():
    """NIC_CONF0.RF_TYPE = FIELD16(0x0f00) — the RF-chip nibble a burned RT28xx/
    RT30xx EEPROM encodes (RF3052 = 0x9), independent of the antenna low byte."""
    buf = bytearray(0x200)
    # NIC_CONF0 word 0x1A → byte 0x34/0x35; RF3052 (0x9 high nibble) + 2T2R.
    buf[0x34] = 0x22   # txpath=2, rxpath=2
    buf[0x35] = 0x09   # RF_TYPE nibble = RF3052
    ee = parse_eeprom(bytes(buf))
    assert ee.rf_type == RF3052
    assert ee.txpath == 2 and ee.rxpath == 2


def test_chip_id_word_is_eeprom_word0():
    buf = bytearray(0x200)
    buf[0x00] = 0x92
    buf[0x01] = 0x53
    assert parse_eeprom(bytes(buf)).chip_id_word == 0x5392


def test_unknown_chipset_fails_probe_before_the_eeprom_read():
    dev = MagicMock()
    dev.ctrl_transfer.return_value = (0x12340001).to_bytes(4, "little")
    with pytest.raises(BringUpError, match="Invalid RT chipset 0x1234, rev 0001 detected"):
        bring_up(RT5572Transport(dev), lambda chip: None)
    assert dev.ctrl_transfer.call_count == 1


def test_resolve_rf_chip_rt5592_is_rf5592():
    assert resolve_rf_chip(RT_RT5592, parse_eeprom(bytes(0x200))) == RF5592


def test_resolve_rf_chip_rt5592_ignores_chip_id_word():
    buf = bytearray(0x200)
    buf[0x00] = 0x92
    buf[0x01] = 0x53
    assert resolve_rf_chip(RT_RT5592, parse_eeprom(bytes(buf))) == RF5592


def test_resolve_rf_chip_rt5392_reads_chip_id_word():
    buf = bytearray(0x200)
    buf[0x00] = 0x92   # EEPROM_CHIP_ID = 0x5392
    buf[0x01] = 0x53
    assert resolve_rf_chip(RT_RT5392, parse_eeprom(bytes(buf))) == RF5392


def test_resolve_rf_chip_rt3572_reads_rf_type():
    buf = bytearray(0x200)
    buf[0x34] = 0x22
    buf[0x35] = 0x09   # RF_TYPE = RF3052
    assert resolve_rf_chip(RT_RT3572, parse_eeprom(bytes(buf))) == RF3052
    buf[0x35] = 0x08   # RF_TYPE = RF3022
    assert resolve_rf_chip(RT_RT3572, parse_eeprom(bytes(buf))) == RF3022


@pytest.mark.parametrize("rf_type", [0x00, 0x0A])   # 0x0A = RF2853, not in the switch
def test_resolve_rf_chip_unknown_rf_fails_probe(rf_type):
    buf = bytearray(0x200)
    buf[0x34] = 0x22
    buf[0x35] = rf_type
    with pytest.raises(BringUpError, match=f"Invalid RF chipset 0x{rf_type:04x} detected"):
        resolve_rf_chip(RT_RT3572, parse_eeprom(bytes(buf)))
