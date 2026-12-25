"""rt2800_validate_eeprom (rt2800lib.c:11043-11102) on EEPROM words the captured card doesn't have."""
from __future__ import annotations

import pytest

from wifit3.chips.rt5572.eeprom import (
    EEPROM_OFFSET_FREQ, EEPROM_OFFSET_LED_ACT_CONF, EEPROM_OFFSET_LED_AG_CONF,
    EEPROM_OFFSET_LED_POLARITY, EEPROM_OFFSET_NIC_CONF0, EEPROM_OFFSET_NIC_CONF1, RF2820,
    parse_eeprom, validate_eeprom,
)

BURNED_MAC = bytes.fromhex("020000000001")


def _validated(**words: int):
    buf = bytearray(0x200)
    buf[4:10] = BURNED_MAC
    for offset, word in words.items():
        index = {"nic_conf0": EEPROM_OFFSET_NIC_CONF0, "nic_conf1": EEPROM_OFFSET_NIC_CONF1,
                 "freq": EEPROM_OFFSET_FREQ}[offset]
        buf[index * 2:index * 2 + 2] = word.to_bytes(2, "little")
    validate_eeprom(buf)
    return parse_eeprom(buf)


def test_nic_conf0_ffff_is_rx2_tx1_rf2820():
    ev = _validated(nic_conf0=0xFFFF)
    assert (ev.rxpath, ev.txpath, ev.rf_type) == (2, 1, RF2820)
    assert ev.nic_conf0 == 0xF112


@pytest.mark.parametrize("nic_conf0, txpath, rxpath", [(0x0000, 0, 0), (0x0F0F, 0, 15), (0xFF22, 2, 2)])
def test_nic_conf0_other_words_keep_the_raw_fields(nic_conf0, txpath, rxpath):
    ev = _validated(nic_conf0=nic_conf0)
    assert (ev.txpath, ev.rxpath) == (txpath, rxpath)


def test_nic_conf1_ffff_clears_every_field():
    ev = _validated(nic_conf1=0xFFFF)
    assert ev.nic_conf1 == 0x0000


def test_freq_low_byte_ff_is_offset_0_and_00_stays_0():
    assert _validated(freq=0x01FF).freq_offset == 0
    assert _validated(freq=0x0100).freq_offset == 0
    assert _validated(freq=0x0111).freq_offset == 0x11


def test_freq_high_byte_ff_sets_led_mode_1_and_the_led_words():
    ev = _validated(freq=0xFF11)
    assert ev.word(EEPROM_OFFSET_FREQ) == 0x8111
    assert ev.word(EEPROM_OFFSET_LED_AG_CONF) == 0x5555
    assert ev.word(EEPROM_OFFSET_LED_ACT_CONF) == 0x2221
    assert ev.word(EEPROM_OFFSET_LED_POLARITY) == 0xA9F8


def test_freq_ffff_clears_the_offset_then_sets_led_mode():
    assert _validated(freq=0xFFFF).word(EEPROM_OFFSET_FREQ) == 0x8100


@pytest.mark.parametrize("mac", [bytes(6), b"\xff" * 6, bytes.fromhex("010000000001")])
def test_invalid_mac_is_replaced_by_a_random_local_unicast_mac(mac):
    buf = bytearray(0x200)
    buf[4:10] = mac
    validate_eeprom(buf)
    ev = parse_eeprom(buf)
    assert ev.mac_address != mac
    assert ev.mac_address[0] & 0x03 == 0x02


def test_valid_mac_is_kept():
    assert _validated().mac_address == BURNED_MAC
