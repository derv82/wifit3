"""mt76x02_field_valid / mt76x02_sign_extend (mt76x02_eeprom.h:131-144) and their mt76x0 callers."""
from wifit3.chips.mt76x0u.constants import (
    MT76X0_EEPROM_SIZE,
    MT_EE_2G_TARGET_POWER,
    MT_EE_FREQ_OFFSET,
    MT_EE_NIC_CONF_0,
    MT_EE_TSSI_BOUND4,
)
from wifit3.chips.mt76x0u.eeprom import (
    EEPROMCache,
    _field_valid_u8,
    _sign_extend,
    decode_chip_cap,
    decode_freq_offset,
    decode_temp_offset,
)


def _cache(offsets: dict[int, int]) -> EEPROMCache:
    data = bytearray(MT76X0_EEPROM_SIZE)
    for offset, value in offsets.items():
        data[offset] = value
    return EEPROMCache(bytes(data))


def test_field_valid_rejects_0_and_0xff():
    assert (_field_valid_u8(0x00), _field_valid_u8(0xFF), _field_valid_u8(0x01)) == (False, False, True)


def test_sign_extend_is_sign_magnitude():
    assert _sign_extend(0x05, 6) == -5
    assert _sign_extend(0x25, 6) == 5
    assert _sign_extend(0x05, 8) == -5
    assert _sign_extend(0x85, 8) == 5


def test_temp_offset_0_is_minus_10():
    assert decode_temp_offset(_cache({MT_EE_2G_TARGET_POWER + 1: 0x00})) == -10
    assert decode_temp_offset(_cache({MT_EE_2G_TARGET_POWER + 1: 0x85})) == 5


def test_freq_offset_subtracts_sign_magnitude_comp():
    assert decode_freq_offset(_cache({MT_EE_FREQ_OFFSET: 0x40, MT_EE_TSSI_BOUND4 + 1: 0x05})) == 0x45
    assert decode_freq_offset(_cache({MT_EE_FREQ_OFFSET: 0x40, MT_EE_TSSI_BOUND4 + 1: 0x85})) == 0x3B


def test_chip_cap_path_warning_only_when_nic_conf0_high_byte_valid():
    two_rx_paths = 0x02
    unburned = decode_chip_cap(_cache({MT_EE_NIC_CONF_0: two_rx_paths, MT_EE_NIC_CONF_0 + 1: 0x00}))
    burned = decode_chip_cap(_cache({MT_EE_NIC_CONF_0: two_rx_paths, MT_EE_NIC_CONF_0 + 1: 0x01}))
    assert unburned["warnings"] == []
    assert burned["warnings"] == ["invalid tx-rx stream (tx=0, rx=2)"]
