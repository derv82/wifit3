"""Hardware-free regression for the EFUSE-derived branch selectors.

The reference AWUS036ACS burns blank amplifier bytes (0x00 -> all flags off), so the
generalized decode must reproduce the reference (board_type 0 / ext_lna_2g False) while
lighting the right ODM board bits for an external-PA/LNA card. Also pins that board_type
actually changes which phy_cond rows a card walks (the whole point of threading it).
"""
from types import SimpleNamespace

from wifit3.chips.rtl8821au_dkms import efuse
from wifit3.chips.rtl8821au_dkms.phy_cond import JaguarParams, apply_table


def _map(pa=0x00, lna2g=0x00, lna5g=0x00, valid_id=True):
    """512 B logical efuse map with key parser bytes set (rest unburned = 0xFF)."""
    m = bytearray(b"\xFF" * 512)
    if valid_id:
        m[0:2] = efuse.C.RTL_EEPROM_ID.to_bytes(2, "little")
    m[efuse.C.EEPROM_PA_TYPE_8821AU] = pa
    m[efuse.C.EEPROM_LNA_TYPE_2G_8821AU] = lna2g
    m[efuse.C.EEPROM_LNA_TYPE_5G_8821AU] = lna5g
    return bytes(m)


def test_reference_all_internal():
    # AWUS036ACS reads 0x00 across the amplifier bytes -> every external flag off.
    assert efuse._ext_amplifier_flags(_map(), autoload_fail=False) == (0, 0, 0, 0, False, False, False, False)
    assert efuse._parse_board_type((0, 0, 0, 0, False, False, False, False)) == 0


def test_autoload_fail_forces_internal():
    # An autoload-fail efuse takes the registry-AUTO else path -> all flags 0.
    assert efuse._ext_amplifier_flags(_map(pa=0xFF, lna2g=0xFF, lna5g=0xFF),
                                      autoload_fail=True) == (0, 0, 0, 0, False, False, False, False)


def test_blank_bytes_default_zero():
    # 0xFF (unburned) bytes decode to 0, same as internal.
    assert efuse._ext_amplifier_flags(_map(pa=0xFF, lna2g=0xFF, lna5g=0xFF),
                                      autoload_fail=False) == (0, 0, 0, 0, False, False, False, False)


def test_ext_lna_2g_single_bit():
    # ExternalLNA_2G keys on LNAType_2G[3] only.
    assert efuse._ext_amplifier_flags(_map(lna2g=0x08), autoload_fail=False)[5] is True
    assert efuse._ext_amplifier_flags(_map(lna2g=0x04), autoload_fail=False)[5] is False


def test_ext_flags_full_decode():
    # PA[4]=ext_pa_2g, PA[0]=ext_pa_5g (both from 0xBC); LNA2G[3]; LNA5G[3].
    flags = efuse._ext_amplifier_flags(_map(pa=0x11, lna2g=0x08, lna5g=0x08), autoload_fail=False)
    assert flags == (0x11, 0x08, 0x11, 0x08, True, True, True, True)


class _EfuseWire:
    """Records ops; EFUSE_CTRL serves `physical_efuse` (default 0xFF) at the address in EFUSE_CTRL+1/+2."""

    def __init__(self, physical_efuse=None, multi_func_ctrl=0x80001804, ready=True, sys_cfg=0):
        self.physical_efuse = physical_efuse or {}
        self.multi_func_ctrl = multi_func_ctrl
        self.sys_cfg = sys_cfg
        self.ready = ready
        self.regs = {efuse.C.REG_EFUSE_CTRL + 2: 0x60}
        self.ops = []

    def _addr(self):
        return self.regs.get(efuse.C.REG_EFUSE_CTRL + 1, 0) | ((self.regs[efuse.C.REG_EFUSE_CTRL + 2] & 0x3) << 8)

    def read8(self, a):
        if a == efuse.C.REG_EFUSE_CTRL:
            v = self.physical_efuse.get(self._addr(), 0xFF)
        elif a == efuse.C.REG_EFUSE_CTRL + 3:
            v = 0x90 if self.ready else 0x10
        else:
            v = self.regs.get(a, 0)
        self.ops.append(("R", a, v))
        return v

    def read16(self, a):
        v = self.regs.get(a, 0)
        self.ops.append(("R", a, v))
        return v

    def read32(self, a):
        if a == efuse.C.REG_EFUSE_CTRL:
            v = (0x90 if self.ready else 0x10) << 24 | self.physical_efuse.get(self._addr(), 0xFF)
        else:
            v = {efuse.C.REG_MULTI_FUNC_CTRL: self.multi_func_ctrl, efuse.C.REG_SYS_CFG: self.sys_cfg}.get(a, 0)
        self.ops.append(("R", a, v))
        return v

    def write16(self, a, v):
        self.regs[a] = v
        self.ops.append(("W16", a, v))

    def write8(self, a, v):
        self.regs[a] = v
        self.ops.append(("W", a, v))


def test_bt_coexist_policy_rereads_multi_func_ctrl_for_8821():
    m = bytearray(_map())
    m[efuse.C.EEPROM_RF_BOARD_OPTION_8821AU] = 0x00
    m[efuse.C.EEPROM_RF_BT_SETTING_8821] = 0x01

    assert efuse._parse_bt_coexist(_EfuseWire(multi_func_ctrl=efuse.C.BIT_BT_FUNC_EN), bytes(m),
                                   autoload_fail=False) == (True, 1)
    assert efuse._parse_bt_coexist(_EfuseWire(multi_func_ctrl=0), bytes(m), autoload_fail=False) == (False, 1)


def test_autoload_fail_bt_ant_num():
    t = _EfuseWire(multi_func_ctrl=efuse.C.BIT_BT_FUNC_EN)
    assert efuse._parse_bt_coexist(t, _map(), autoload_fail=True) == (False, efuse.C.Ant_x2)
    assert t.ops == []


def test_idcode_controls_autoload_defaults():
    m = bytearray(_map(valid_id=True))
    m[efuse.C.EEPROM_XTAL] = 0x2A
    m[efuse.C.EEPROM_VERSION_8821] = 0x03
    m[efuse.C.EEPROM_THERMAL_METER_8821] = 0x1A

    assert efuse._eeprom_id_valid(bytes(m)) is True
    assert efuse._parse_crystal_cap(bytes(m), autoload_fail=False) == 0x2A
    assert efuse._parse_eeprom_version(bytes(m), autoload_fail=False) == 0x03
    assert efuse._parse_thermal_meter(bytes(m), autoload_fail=False) == (0x1A, False)
    assert efuse._eeprom_id_valid(_map(valid_id=False)) is False
    assert efuse._parse_crystal_cap(bytes(m), autoload_fail=True) == efuse.C.EEPROM_DEFAULT_CRYSTAL_CAP
    assert efuse._parse_eeprom_version(bytes(m), autoload_fail=True) == efuse.C.EEPROM_DEFAULT_VERSION
    assert efuse._parse_thermal_meter(bytes(m), autoload_fail=True) == (0xFF, True)


def test_ids_and_customer_overrides():
    m = bytearray(_map())
    m[efuse.C.EEPROM_VID_8821AU:efuse.C.EEPROM_VID_8821AU + 2] = (0x2001).to_bytes(2, "little")
    m[efuse.C.EEPROM_PID_8821AU:efuse.C.EEPROM_PID_8821AU + 2] = (0x3314).to_bytes(2, "little")
    m[efuse.C.EEPROM_CUSTOM_ID_8812] = efuse.C.EEPROM_CID_DEFAULT

    assert efuse._parse_ids(bytes(m), autoload_fail=False) == (
        0x2001, 0x3314, efuse.C.EEPROM_CID_DEFAULT, efuse.C.EEPROM_DEFAULT_SUBCUSTOMER_ID,
        efuse.C.RT_CID_DLINK)
    assert efuse._parse_ids(bytes(m), autoload_fail=True) == (
        efuse.C.EEPROM_DEFAULT_VID, efuse.C.EEPROM_DEFAULT_PID,
        efuse.C.EEPROM_DEFAULT_CUSTOMER_ID, efuse.C.EEPROM_DEFAULT_SUBCUSTOMER_ID,
        efuse.C.RT_CID_DEFAULT)


def test_customer_id_alpha_dlink():
    m = bytearray(_map())
    m[efuse.C.EEPROM_VID_8821AU:efuse.C.EEPROM_VID_8821AU + 2] = (0x2001).to_bytes(2, "little")
    m[efuse.C.EEPROM_PID_8821AU:efuse.C.EEPROM_PID_8821AU + 2] = (0x330E).to_bytes(2, "little")
    m[efuse.C.EEPROM_CUSTOM_ID_8812] = efuse.C.EEPROM_CID_DEFAULT

    # rtw_eeprom.h:96 RT_CID_819x_ALPHA_Dlink = 44
    assert efuse._parse_ids(bytes(m), autoload_fail=False)[4] == 44


def test_board_option_country_usb_and_mac_parsers():
    m = bytearray(_map())
    m[efuse.C.EEPROM_RF_BOARD_OPTION_8821AU] = 0xA5
    m[efuse.C.EEPROM_COUNTRY_CODE_8812:efuse.C.EEPROM_COUNTRY_CODE_8812 + 2] = b"US"
    m[efuse.C.EEPROM_USB_OPTIONAL_FUNCTION0_8811AU] = efuse.C.BIT1
    m[efuse.C.EEPROM_USB_MODE_8812] = efuse.C.BIT1
    m[efuse.C.EEPROM_MAC_ADDR_8821AU:efuse.C.EEPROM_MAC_ADDR_8821AU + 6] = b"\x00\x11\x22\x33\x44\x55"

    assert efuse._parse_regulatory(bytes(m), autoload_fail=False) == 0x05
    assert efuse._parse_interface_sel(bytes(m), autoload_fail=False) == 0x05
    assert efuse._parse_country_code(bytes(m)) == "US"
    assert efuse._parse_remote_wakeup(bytes(m), autoload_fail=False) is True
    assert efuse._parse_usb_mode_switch(bytes(m), autoload_fail=False) is True
    assert efuse._parse_mac_address(bytes(m), autoload_fail=False) == "00:11:22:33:44:55"


def test_invalid_mac_gets_random_00e04c():
    offset = efuse.C.EEPROM_MAC_ADDR_8821AU
    for burned in (bytes(6), b"\xff" * 6, b"\x01\x11\x22\x33\x44\x55", b"\x02\x11\x22\x33\x44\x55"):
        m = bytearray(_map())
        m[offset:offset + 6] = burned
        assert efuse._parse_mac_address(bytes(m), autoload_fail=False,
                                        rtw_random32=lambda: 0xAABBCCDD) == "00:e0:4c:cc:bb:aa"
    m = bytearray(_map())
    m[offset:offset + 6] = b"\x00\x11\x22\x33\x44\x55"
    assert efuse._parse_mac_address(bytes(m), autoload_fail=True,
                                    rtw_random32=lambda: 0xAABBCCDD) == "00:e0:4c:cc:bb:aa"


# PG header 0x0E: section 0 word 0 = RTL_EEPROM_ID; then end of stream
_PG_EEPROM_ID = [0x0E, *efuse.C.RTL_EEPROM_ID.to_bytes(2, "little"), 0xFF]

_TSMC = efuse.HAL_VERSION(efuse.C.NORMAL_CHIP, efuse.C.CHIP_VENDOR_TSMC, 0)


def _efuse_addrs_read(ops):
    return [v | ((ops[i + 2][2] & 0x3) << 8) for i, (rw, a, v) in enumerate(ops)
            if rw == "W" and a == efuse.C.REG_EFUSE_CTRL + 1]


def test_hal_ReadUsbType_8812AU_stops_at_first_nonzero_field():
    t = _EfuseWire(physical_efuse={1019: 0x04, 1021: 0x08})

    assert efuse.hal_ReadUsbType_8812AU(t, _TSMC) == (2, 2, True)
    assert _efuse_addrs_read(t.ops) == [1019, 1021]


def test_efuse_OneByteRead_ops():
    t = _EfuseWire(physical_efuse={1019: 0x5A})

    assert efuse.efuse_OneByteRead(t, 1019, _TSMC) == 0x5A
    ctrl = efuse.C.REG_EFUSE_CTRL
    assert t.ops == [("W", ctrl + 1, 0xFB), ("R", ctrl + 2, 0x60), ("W", ctrl + 2, 0x63),
                     ("R", ctrl + 3, 0x90), ("W", ctrl + 3, 0x10), ("R", ctrl + 3, 0x90),
                     ("R", ctrl, 0x5A)]


def test_efuse_OneByteRead_returns_ff_after_100_polls():
    t = _EfuseWire(physical_efuse={1019: 0x5A}, ready=False)
    sleeps = []

    assert efuse.efuse_OneByteRead(t, 1019, _TSMC, delay=sleeps.append) == 0xFF
    assert len(sleeps) == 1000


def test_smic_clears_0x34_bit11():
    t = _EfuseWire(physical_efuse={1019: 0x5A})
    t.regs[0x34] = 0x0F00
    smic = efuse.HAL_VERSION(efuse.C.NORMAL_CHIP, efuse.C.CHIP_VENDOR_SMIC, 0)

    assert efuse.efuse_OneByteRead(t, 1019, smic) == 0x5A
    assert t.ops[:2] == [("R", 0x34, 0x0F00), ("W16", 0x34, 0x0700)]


def test_chip_version_decode():
    cases = [
        (0x00000000, (efuse.C.NORMAL_CHIP, efuse.C.CHIP_VENDOR_TSMC, 0)),
        (0x00841000, (efuse.C.TEST_CHIP, efuse.C.CHIP_VENDOR_SMIC, 1)),
        (0x00083000, (efuse.C.NORMAL_CHIP, efuse.C.CHIP_VENDOR_UMC, 3)),
        (0x000CF000, (efuse.C.NORMAL_CHIP, 3, 15)),
    ]
    for sys_cfg, expected in cases:
        t = _EfuseWire(sys_cfg=sys_cfg)
        assert efuse.read_chip_version(t) == expected
        assert t.ops == [("R", efuse.C.REG_SYS_CFG, sys_cfg),
                         ("R", efuse.C.REG_MULTI_FUNC_CTRL, 0x80001804)]


def test_read_chip_params_hidden_reads_after_access_off():
    t = _EfuseWire(physical_efuse=dict(enumerate(_PG_EEPROM_ID)))
    t.regs[efuse.C.REG_9346CR] = efuse.C.EEPROM_EN

    efuse.read_chip_params(t)

    off = t.ops.index(("W", efuse.C.REG_EFUSE_ACCESS, efuse.C.EFUSE_ACCESS_OFF))
    after = t.ops[off + 1:]
    assert after[0] == ("R", efuse.C.REG_MULTI_FUNC_CTRL, 0x80001804)
    assert _efuse_addrs_read(after) == [1019, 1021]
    assert 1019 not in _efuse_addrs_read(t.ops[:off])


def test_eeprom_en_clear_skips_physical_read():
    for ee, map_byte in ((0x00, 0xFF), (efuse.C.BOOT_FROM_EEPROM, 0x00),
                         (efuse.C.BOOT_FROM_EEPROM | efuse.C.EEPROM_EN, 0x00)):
        t = _EfuseWire()
        t.regs[efuse.C.REG_9346CR] = ee

        params = efuse.read_chip_params(t)

        assert ("W", efuse.C.REG_EFUSE_ACCESS, efuse.C.EFUSE_ACCESS_ON) not in t.ops
        assert _efuse_addrs_read(t.ops) == [1019, 1021]
        assert params.autoload_fail is True
        assert params.channel_plan == map_byte


def test_efuse_power_on_sets_loader_bits():
    t = _EfuseWire()
    t.regs[efuse.C.REG_9346CR] = efuse.C.EEPROM_EN
    t.regs[efuse.C.REG_SYS_FUNC_EN] = 0x0001
    t.regs[efuse.C.REG_SYS_CLKR] = efuse.C.ANA8M

    efuse.read_chip_params(t)

    on = t.ops.index(("W", efuse.C.REG_EFUSE_ACCESS, efuse.C.EFUSE_ACCESS_ON))
    assert t.ops[on + 1:on + 6] == [
        ("R", efuse.C.REG_SYS_ISO_CTRL, 0),
        ("R", efuse.C.REG_SYS_FUNC_EN, 0x0001),
        ("W16", efuse.C.REG_SYS_FUNC_EN, 0x0001 | efuse.C.FEN_ELDR),
        ("R", efuse.C.REG_SYS_CLKR, efuse.C.ANA8M),
        ("W16", efuse.C.REG_SYS_CLKR, efuse.C.ANA8M | efuse.C.LOADER_CLK_EN),
    ]

    t = _EfuseWire()
    t.regs[efuse.C.REG_9346CR] = efuse.C.EEPROM_EN
    t.regs[efuse.C.REG_SYS_FUNC_EN] = efuse.C.FEN_ELDR
    t.regs[efuse.C.REG_SYS_CLKR] = efuse.C.ANA8M | efuse.C.LOADER_CLK_EN

    efuse.read_chip_params(t)

    assert not [op for op in t.ops if op[0] == "W16"]



def test_board_type_bits():
    bt = efuse._parse_board_type((0, 0, 0, 0, True, True, True, True), bt_coexist=True)
    assert bt == (efuse.ODM_BOARD_BT | efuse.ODM_BOARD_EXT_PA_2G | efuse.ODM_BOARD_EXT_LNA_2G
                  | efuse.ODM_BOARD_EXT_PA_5G | efuse.ODM_BOARD_EXT_LNA_5G)
    assert efuse._parse_board_type((0, 0, 0, 0, False, True, False, False)) == efuse.ODM_BOARD_EXT_LNA_2G


def _read_logical_map_from(raw):
    return efuse._read_logical_map(_EfuseWire(physical_efuse=dict(enumerate(raw))))


def test_logical_map_continues_after_disabled_extended_header():
    m = _read_logical_map_from([0x0F, 0x0F, 0x2E, 0x34, 0x12, 0xFF])

    assert m[0x10:0x12] == b"\x34\x12"


def test_ext_header_ff_continues():
    m = _read_logical_map_from([0x0F, 0xFF, 0x2E, 0x34, 0x12, 0xFF])

    assert m[0x10:0x12] == b"\x34\x12"


def test_invalid_offset_skip_quirk():
    junk = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x11, 0x22, 0x33]
    m = _read_logical_map_from([0x0F, 0x8E, *junk, 0x1E, 0x78, 0x56, 0xFF])
    assert m[0x08:0x0A] == b"\x78\x56"

    m = _read_logical_map_from([0x0F, 0x81, 0x1E, 0x78, 0x56, 0xFF])
    assert m[0x08:0x0A] == b"\x78\x56"


def test_blank_efuse_leaves_zero_map():
    assert _read_logical_map_from([0xFF]) == bytes(512)

    t = _EfuseWire()
    t.regs[efuse.C.REG_9346CR] = efuse.C.EEPROM_EN
    p = efuse.read_chip_params(t)

    assert p.autoload_fail is True
    assert p.channel_plan == 0x00
    assert p.tx_power.cck_base[0] == 0x00


def test_mask_map_read_8821a_usb():
    m = efuse.rtw_mask_map_read(bytes(512))

    kept = (0x00, 0x0F, 0x10, 0x1B, 0x22, 0x30, 0x36, 0xB8, 0xBF, 0xC0, 0xCB, 0x100, 0x106, 0x107, 0x13F, 0x140)
    masked = (0x1C, 0x1F, 0x20, 0x21, 0x32, 0x38, 0x40, 0xAF, 0xB0, 0xB7, 0xCC, 0x104, 0x105, 0x144, 0x1FF)
    assert [m[i] for i in kept] == [0x00] * len(kept)
    assert [m[i] for i in masked] == [0xFF] * len(masked)


def test_read_chip_params_masks_efuse_map():
    # ext header 0x0F 0x4B: section 0x20 word 2 = logical 0x104 (EEPROM_USB_OPTIONAL_FUNCTION0_8811AU) burned 0x00
    t = _EfuseWire(physical_efuse=dict(enumerate([*_PG_EEPROM_ID[:-1], 0x0F, 0x4B, 0x00, 0x00, 0xFF])))
    t.regs[efuse.C.REG_9346CR] = efuse.C.EEPROM_EN

    assert efuse.read_chip_params(t).remote_wakeup is True


def test_build_jaguar_params_threads_board_type():
    jp = efuse.build_jaguar_params(SimpleNamespace(
        board_type=0x98, version_id=efuse.HAL_VERSION(efuse.C.NORMAL_CHIP, efuse.C.CHIP_VENDOR_TSMC, 2)))
    assert jp.board_type == 0x98
    assert jp.cut_version == 2
    assert (jp.support_interface, jp.support_platform) == (0x02, 0x04)   # USB / CE defaults
    assert (jp.type_glna, jp.type_gpa, jp.type_alna, jp.type_apa) == (0, 0, 0, 0)


# A synthetic phy_cond block gated exactly like the real 8821a AGC row 0x8000020c:
# taken only when the USB interface AND the ALNA|APA (5 GHz ext PA+LNA) board bits are set.
_BOARD_GATED = [
    0x8000020C, 0x00000000,   # IF: interface-USB + ALNA(bit2) + APA(bit3)
    0x40000000, 0x00000000,   # paired negative-condition row (type_* all 0)
    0x00000100, 0x0000AAAA,   # data row — only emitted when the IF matches
    0xB0000000, 0x00000000,   # ENDIF
]


def _collect(table, params):
    out = []
    apply_table(table, lambda a, v: out.append((a, v)), params)
    return out


def test_board_type_gates_walker_row():
    # Reference (board_type 0): the ALNA|APA-gated row is skipped.
    assert _collect(_BOARD_GATED, JaguarParams(board_type=0)) == []
    # Ext 5 GHz PA+LNA card (APA|ALNA): the same row is now walked.
    variant = efuse.ODM_BOARD_EXT_PA_5G | efuse.ODM_BOARD_EXT_LNA_5G
    assert _collect(_BOARD_GATED, JaguarParams(board_type=variant)) == [(0x100, 0xAAAA)]


def test_blank_pg_uses_8821a_defaults():
    # hal_com_phycfg.c:1004-1063: bases > txgi_max refill from rtl8821a_pg_txpwr_def_info; diffs stay PG.
    m = bytearray(b"\xFF" * 512)
    m[0x10] = 0x3F                 # CCK G0: txgi_max is valid
    m[0x16] = 0x40                 # BW40 G0: txgi_max + 1 is invalid
    m[0x22] = 0x20                 # 5G BW40 G0
    m = bytes(m)
    p2 = efuse._parse_tx_power(m)
    p5 = efuse._parse_tx_power_5g(m)
    assert p2.cck_base == (0x3F,) + (0x2D,) * 5
    assert p2.bw40_base == (0x2D,) * 5
    assert (p2.ofdm_diff[0], p2.bw20_diff[0]) == (-1, -1)
    assert p5.bw40_base == (0x20,) + (0x2A,) * 13
    assert (p5.ofdm_diff[0], p5.bw20_diff[0]) == (-1, -1)

    blank = b"\xFF" * 0xB8
    assert efuse._load_pg_txpwr_base(m, 0x16, rtl8821a_pg_txpwr_def_info=blank) == 0x2D   # generic table
    assert efuse._load_pg_txpwr_base(m, 0x16, rtl8821a_pg_txpwr_def_info=blank,
                                     pg_txpwr_def_info=blank) == efuse.C.PG_TXPWR_INVALID_BASE


def test_bb_swing_autoload_fail():
    # rtl8812a_phycfg.c:895-930: registry 0xFF takes the default arms; 5 GHz is -3 dB on the 8821.
    m = _map()
    assert efuse._parse_bb_swing(m, True, band_5g=False, external_pa_2g=False) == (0x200, 0x200)
    assert efuse._parse_bb_swing(m, True, band_5g=False, external_pa_2g=True) == (0x16A, 0x16A)
    assert efuse._parse_bb_swing(m, True, band_5g=True, external_pa_2g=False) == (0x16A, 0x16A)
    assert efuse._parse_bb_swing(m, False, band_5g=True, external_pa_2g=False) == (0x200, 0x200)   # 0xFF -> 0


def test_bb_swing_per_path_nibbles():
    # rtl8812a_phycfg.c:972-975: path A 0xC6/0xC7[1:0], path B [3:2].
    m = bytearray(_map())
    m[efuse.C.EEPROM_TX_BBSWING_2G] = 0x0E           # A=2, B=3
    m[efuse.C.EEPROM_TX_BBSWING_5G] = 0x01           # A=1, B=0
    assert efuse._parse_bb_swing(bytes(m), False, band_5g=False, external_pa_2g=False) == (0x101, 0x0B6)
    assert efuse._parse_bb_swing(bytes(m), False, band_5g=True, external_pa_2g=False) == (0x16A, 0x200)
