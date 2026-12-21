"""RTL8822BU DKMS EFUSE decode: synthetic maps, no hardware."""
from unittest.mock import MagicMock, call

import pytest

from wifit3.chips.rtl8822bu_dkms import efuse as efuse_mod
from wifit3.chips.rtl8822bu_dkms.constants import (
    BIT_AUTOLOAD_SUS,
    EEPROM_2G_5G_PA_TYPE,
    EEPROM_2G_LNA_TYPE_GAIN_SEL_AB,
    EEPROM_5G_LNA_TYPE_GAIN_SEL_AB,
    EEPROM_CHANNEL_PLAN,
    EEPROM_COUNTRY_CODE,
    EEPROM_CUSTOM_ID,
    EEPROM_MAC_ADDR,
    EEPROM_PID,
    EEPROM_RF_BOARD_OPTION,
    EEPROM_RF_BT_SETTING,
    EEPROM_RFE_OPTION,
    EEPROM_USB_MODE,
    EEPROM_VID,
    EEPROM_SIZE_8822B,
    EEPROM_THERMAL_METER,
    EEPROM_VERSION,
    EEPROM_XTAL,
    EFUSE_PA_BIAS,
    EFUSE_SIZE_8822B,
    ODM_BOARD_BT,
    REG_LDO_EFUSE_CTRL,
    REG_SYS_EEPROM_CTRL,
    Ant_x2,
)
from wifit3.errors import BringUpError


def _logical(fields: dict[int, int] | None = None, *, valid_id: bool = True) -> bytes:
    data = bytearray(b"\xff" * EEPROM_SIZE_8822B)
    data[0:2] = b"\x29\x81" if valid_id else b"\x00\x00"
    data[EEPROM_RFE_OPTION] = 0x03
    if fields:
        for off, val in fields.items():
            data[off] = val
    return bytes(data)


def _read(logical: bytes, monkeypatch, *, autoload_ok: bool = True, pa_bias=(0xF0, 0xF0)):
    phy = bytearray(b"\xff" * EFUSE_SIZE_8822B)
    phy[EFUSE_PA_BIAS] = pa_bias[0]
    phy[EFUSE_PA_BIAS + 1] = pa_bias[1]
    monkeypatch.setattr(efuse_mod, "_read_hw_efuse", lambda _t, _offset, _size: bytes(phy))
    monkeypatch.setattr(efuse_mod, "_eeprom_parser", lambda _phy: logical)
    t = MagicMock()
    t.read8.return_value = BIT_AUTOLOAD_SUS if autoload_ok else 0
    return efuse_mod.read_efuse(t)


def test_scalar_board_bt_and_identity_fields(monkeypatch):
    logical = bytearray(_logical({
        EEPROM_XTAL: 0x2A,
        EEPROM_THERMAL_METER: 0x19,
        EEPROM_RFE_OPTION: 0x03,
        EEPROM_CHANNEL_PLAN: 0x7F,
        EEPROM_COUNTRY_CODE: ord("U"),
        EEPROM_COUNTRY_CODE + 1: ord("S"),
        EEPROM_VERSION: 0x22,
        EEPROM_CUSTOM_ID: 0xAB,
        EEPROM_RF_BOARD_OPTION: 0xE5,
        EEPROM_RF_BT_SETTING: 0x41,
        EEPROM_USB_MODE: 0x80,
        EEPROM_VID: 0x57,
        EEPROM_VID + 1: 0x23,
        EEPROM_PID: 0x15,
        EEPROM_PID + 1: 0x01,
    }))
    logical[EEPROM_MAC_ADDR:EEPROM_MAC_ADDR + 6] = bytes.fromhex("001122334455")

    e = _read(bytes(logical), monkeypatch, pa_bias=(0x12, 0x34))

    assert e.crystal_cap == 0x2A
    assert e.thermal_meter == 0x19
    assert e.rfe_type == 0x03
    assert e.channel_plan == 0x7F
    assert e.country_code == b"US"
    assert e.eeprom_version == 0x22
    assert e.customer_id == 0xAB
    assert e.eeprom_id_valid is True
    assert e.usb_mode_switch is True
    assert e.eeprom_vid == 0x2357
    assert e.eeprom_pid == 0x0115
    assert e.regulatory == 0x05
    assert e.interface_sel == 0x07
    assert e.bt_coexist is False
    assert e.bt_ant_num == 1
    assert e.bt_ant_path == 1
    assert e.mac_address == bytes.fromhex("001122334455")
    assert e.pa_bias == (0x12, 0x34)


def test_usb_keeps_raw_bt_fuse_but_disables_effective_coex_policy(monkeypatch):
    e = _read(_logical({EEPROM_RF_BOARD_OPTION: 0x20, EEPROM_RF_BT_SETTING: 0x00}), monkeypatch)

    assert e.interface_sel == 1
    assert e.bt_coexist_raw is True
    assert e.bt_coexist is False
    assert e.bt_ant_num == 0
    assert e.bt_ant_path == 0
    assert e.board_type & ODM_BOARD_BT == 0


def test_blank_board_option_disables_bt(monkeypatch):
    blank = _read(_logical({EEPROM_RF_BOARD_OPTION: 0xFF}), monkeypatch)

    assert blank.bt_coexist_raw is False
    assert blank.bt_coexist is False
    assert blank.board_type & ODM_BOARD_BT == 0


def test_blank_bt_setting_falls_back_to_ant_x2(monkeypatch):
    e = _read(_logical({EEPROM_RF_BT_SETTING: 0xFF}), monkeypatch)

    assert e.bt_ant_num == Ant_x2
    assert e.bt_ant_path == 0


def test_usb_efuse_mask_blanks_the_amplifier_bytes(monkeypatch):
    e = _read(_logical({
        EEPROM_2G_5G_PA_TYPE: 0x33,
        EEPROM_2G_LNA_TYPE_GAIN_SEL_AB: 0xDD,
        EEPROM_5G_LNA_TYPE_GAIN_SEL_AB: 0xDD,
        EEPROM_RF_BOARD_OPTION: 0x20,
    }), monkeypatch)

    assert e.log_map[EEPROM_2G_5G_PA_TYPE] == 0xFF
    assert e.log_map[EEPROM_2G_LNA_TYPE_GAIN_SEL_AB] == 0xFF
    assert e.log_map[EEPROM_5G_LNA_TYPE_GAIN_SEL_AB] == 0xFF
    assert (e.external_pa_2g, e.external_lna_2g, e.external_pa_5g, e.external_lna_5g) == (
        False, False, False, False)
    assert (e.type_gpa, e.type_apa, e.type_glna, e.type_alna) == (0, 0, 0, 0)
    assert e.bt_coexist_raw is True
    assert e.board_type == 0


@pytest.mark.parametrize("logical", [
    _logical({EEPROM_RFE_OPTION: 0xFF}),
    _logical({EEPROM_RFE_OPTION: 0x03}, valid_id=False),
])
def test_invalid_map_or_blank_rfe_fails_before_the_pa_bias_read(monkeypatch, logical):
    monkeypatch.setattr(efuse_mod, "_read_hw_efuse", lambda _t, _offset, _size: b"\xff" * EFUSE_SIZE_8822B)
    monkeypatch.setattr(efuse_mod, "_eeprom_parser", lambda _phy: logical)
    t = MagicMock()
    t.read8.return_value = BIT_AUTOLOAD_SUS

    with pytest.raises(BringUpError):
        efuse_mod.read_efuse(t)

    assert t.read8.call_args_list == [call(REG_SYS_EEPROM_CTRL), call(REG_LDO_EFUSE_CTRL + 1)]


def test_autoload_fail_skips_the_dump_and_fails_the_probe(monkeypatch):
    read_hw_efuse = MagicMock()
    monkeypatch.setattr(efuse_mod, "_read_hw_efuse", read_hw_efuse)
    t = MagicMock()
    t.read8.return_value = 0

    with pytest.raises(BringUpError):
        efuse_mod.read_efuse(t)

    read_hw_efuse.assert_not_called()
    assert t.read8.call_args_list == [call(REG_SYS_EEPROM_CTRL)]


def test_efuse_read_fail_leaves_the_map_0xff_and_fails_the_probe(monkeypatch):
    def read_hw_efuse(_t, _offset, _size):
        raise RuntimeError("HALMAC_RET_EFUSE_R_FAIL")
    monkeypatch.setattr(efuse_mod, "_read_hw_efuse", read_hw_efuse)
    t = MagicMock()
    t.read8.return_value = BIT_AUTOLOAD_SUS

    with pytest.raises(BringUpError, match="Empty EFUSE"):
        efuse_mod.read_efuse(t)


def test_efuse_parse_fail_leaves_the_map_0xff_and_fails_the_probe(monkeypatch):
    monkeypatch.setattr(efuse_mod, "_read_hw_efuse", lambda _t, _offset, _size: b"\x00" * EFUSE_SIZE_8822B)
    t = MagicMock()
    t.read8.return_value = BIT_AUTOLOAD_SUS

    with pytest.raises(BringUpError, match="Empty EFUSE"):
        efuse_mod.read_efuse(t)


def test_physical_map_reads_blank_the_reserved_protected_bytes():
    phy = bytes(range(256)) * 4
    t = MagicMock()
    t.read8.return_value = 0

    assert efuse_mod.efuse_one_byte_read(t, phy, 0x39F) == phy[0x39F]
    assert efuse_mod.efuse_one_byte_read(t, phy, 0x3A0) == 0xFF
    assert efuse_mod.efuse_one_byte_read(t, phy, 0x3B7) == 0xFF
    assert efuse_mod.efuse_one_byte_read(t, phy, 0x3B8) == phy[0x3B8]
    assert efuse_mod.efuse_one_byte_read(t, phy, 0x3EF) == phy[0x3EF]
    assert efuse_mod.efuse_one_byte_read(t, phy, 0x3F0) == 0xFF
    assert efuse_mod.efuse_one_byte_read(t, phy, 0x3FF) == 0xFF


def test_physical_read_sequence_keeps_halmac_shape(monkeypatch):
    monkeypatch.setattr(efuse_mod, "_read_hw_efuse", MagicMock(return_value=b"\xff" * EFUSE_SIZE_8822B))
    monkeypatch.setattr(efuse_mod, "_eeprom_parser", lambda _phy: _logical())
    t = MagicMock()
    t.read8.return_value = BIT_AUTOLOAD_SUS

    efuse_mod.read_efuse(t)

    efuse_mod._read_hw_efuse.assert_called_once_with(t, 0, EFUSE_SIZE_8822B)


@pytest.mark.parametrize("fused", ["00ffffffffff", "010203040506", "020203040506", "000000000000"])
def test_hal_config_macaddr_rejects_ft_multicast_local_and_null(fused, monkeypatch):
    logical = bytearray(_logical())
    logical[EEPROM_MAC_ADDR:EEPROM_MAC_ADDR + 6] = bytes.fromhex(fused)

    e = _read(bytes(logical), monkeypatch)

    assert e.mac_address == bytes(6)
