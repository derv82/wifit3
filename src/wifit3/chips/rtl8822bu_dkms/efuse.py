"""RTL8822BU EFUSE read — HALMAC physical-map dump + 8822b logical parse.

The chip-info probe reads the EFUSE *up front*, before MAC power-on:
``rtl8822b_read_efuse`` -> ``EFUSE_ShadowMapUpdate`` -> the HALMAC driver-side dump
(no FW yet, so the AUTO path falls to ``dump_efuse_drv_88xx``). The physical read is
the only part that touches the wire; the PG-header parse and field decode are pure
computation on the bytes read back.

Wire sequence (de-mirrored):
  R 0x0A            REG_SYS_EEPROM_CTRL — autoload / eeprom-sel flags
  R 0x35            switch_efuse_bank(WIFI): REG_LDO_EFUSE_CTRL+1; bank already 0 -> no write
  R 0x37; W 0x37    cfg_ldo25(0): clear BIT(7) of REG_LDO_EFUSE_CTRL+3 (read needs no 2.5V LDO)
  R 0x30            initial REG_EFUSE_CTRL (preserves the upper command bits across the loop)
  for addr 0..1023: W 0x30 (addr<<8, EF_FLAG clear) ; R 0x30 (poll until EF_FLAG, data = byte)

Ported from:
  [SRC] hal/rtl8822b/rtl8822b_ops.c:616                       rtl8822b_read_efuse
  [SRC] hal/halmac/halmac_88xx/halmac_efuse_88xx.c:1507       dump_efuse_drv_88xx
  [SRC] hal/halmac/halmac_88xx/halmac_efuse_88xx.c:1089       read_hw_efuse_88xx
  [SRC] hal/halmac/halmac_88xx/halmac_efuse_88xx.c:995        switch_efuse_bank_88xx
  [SRC] hal/halmac/halmac_88xx/halmac_8822b/halmac_common_8822b.c:159  cfg_ldo25_8822b
  [SRC] hal/halmac/halmac_88xx/halmac_efuse_88xx.c:1198       eeprom_parser_88xx
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field

from wifit3.errors import BringUpError

from .constants import (
    Ant_x2,
    Array_MP_8822B_MUSB,
    BIT_AUTOLOAD_SUS,
    BIT_EERPOMSEL,
    BIT_EF_FLAG,
    BIT_MASK_EF_ADDR,
    BIT_MASK_EF_DATA,
    BIT_SHIFT_EF_ADDR,
    BITS_EF_ADDR,
    EEPROM_2G_5G_PA_TYPE,
    EEPROM_2G_LNA_TYPE_GAIN_SEL_AB,
    EEPROM_5G_LNA_TYPE_GAIN_SEL_AB,
    EEPROM_CHANNEL_PLAN,
    EEPROM_COUNTRY_CODE,
    EEPROM_CUSTOM_ID,
    EEPROM_DEFAULT_BOARD_OPTION,
    EEPROM_DEFAULT_CRYSTAL_CAP,
    EEPROM_DEFAULT_THERMAL_METER,
    EEPROM_DEFAULT_PID,
    EEPROM_DEFAULT_VID,
    EEPROM_MAC_ADDR,
    EEPROM_PID,
    EEPROM_RF_BOARD_OPTION,
    EEPROM_RF_BT_SETTING,
    EEPROM_RFE_OPTION,
    EEPROM_USB_MODE,
    EEPROM_VID,
    EEPROM_SIZE_8822B,
    ETH_ALEN,
    EEPROM_THERMAL_METER,
    EEPROM_VERSION,
    EEPROM_XTAL,
    EFUSE_PA_BIAS,
    EFUSE_SIZE_8822B,
    HALMAC_EFUSE_BANK_WIFI,
    KFREE_BAND_NUM,
    KFREE_FLAG_ON,
    KFREE_FLAG_ON_2G,
    KFREE_FLAG_ON_5G,
    KFREE_FLAG_THERMAL_K_ON,
    ODM_BOARD_BT,
    ODM_BOARD_EXT_LNA,
    ODM_BOARD_EXT_LNA_5G,
    ODM_BOARD_EXT_PA,
    ODM_BOARD_EXT_PA_5G,
    PPG_2G_TXAB_22B,
    PPG_5GH1_TXA_22B,
    PPG_5GH1_TXB_22B,
    PPG_5GL1_TXA_22B,
    PPG_5GL1_TXB_22B,
    PPG_5GL2_TXA_22B,
    PPG_5GL2_TXB_22B,
    PPG_5GM1_TXA_22B,
    PPG_5GM1_TXB_22B,
    PPG_5GM2_TXA_22B,
    PPG_5GM2_TXB_22B,
    PPG_THERMAL_OFFSET_22B,
    PRTCT_EFUSE_SIZE_8822B,
    REG_EFUSE_CTRL,
    REG_LDO_EFUSE_CTRL,
    REG_SYS_EEPROM_CTRL,
    RF_PATH_MAX,
    RSVD_CS_EFUSE_SIZE,
    RSVD_EFUSE_SIZE,
    RTL_EEPROM_ID,
)

logger = logging.getLogger(__name__)


@dataclass
class Efuse8822b:
    phy_map: bytes          # the 1024-byte physical EFUSE (raw read order), halmac adapter->efuse_map
    log_map: bytes          # the 768-byte logical map (PG-header decoded, USB efuse mask applied)
    autoload_fail: bool     # final vendor bautoload_fail_flag after Hal_EfuseParseIDCode
    eeprom_or_efuse: bool   # BIT_EERPOMSEL — true => external EEPROM, false => on-chip eFuse
    eeprom_id_valid: bool   # Hal_EfuseParseIDCode: logical 0x00..0x01 == RTL_EEPROM_ID
    # Decoded scalar fields (BB/RF/calibration inputs). The PG tx-power block is decoded
    # at the tx-power milestone, where each value can be checked against the writes it drives.
    crystal_cap: int        # [SRC] rtl8822b_ops.c:322 Hal_EfuseParseXtal
    rfe_type: int           # [SRC] rtl8822b_ops.c:515 Hal_ReadRFEType (RF front-end variant)
    thermal_meter: int      # [SRC] rtl8822b_ops.c:335 Hal_EfuseParseThermalMeter
    channel_plan: int       # [SRC] rtl8822b_ops.c:310 (raw efuse byte; plan resolution is registry work)
    country_code: bytes     # [SRC] rtl8822b_ops.c:310 Hal_EfuseParseChnlPlan
    eeprom_version: int     # [SRC] rtl8822b_ops.c:236 Hal_EfuseParseEEPROMVer
    customer_id: int        # [SRC] rtl8822b_ops.c:387 Hal_EfuseParseCustomerID
    regulatory: int         # [SRC] rtl8822b_ops.c:249 Hal_EfuseParseTxPowerInfo
    interface_sel: int      # [SRC] rtl8822b_ops.c:262 Hal_EfuseParseBoardType
    usb_mode_switch: bool   # [SRC] rtl8822b_ops.c:576 Hal_ReadUsbModeSwitch, 0x06[7]
    eeprom_vid: int         # [SRC] rtl8822b_ops.c:589 hal_read_usb_pid_vid
    eeprom_pid: int         # [SRC] rtl8822b_ops.c:589 hal_read_usb_pid_vid
    bt_coexist_raw: bool    # [SRC] rtl8822b_ops.c:275 Hal_EfuseParseBTCoexistInfo
    bt_coexist: bool        # USB hal_spec disables runtime BT-coex before PHYDM board policy
    bt_ant_num: int         # EEPROMBluetoothAntNum: Ant_x2 = 0, Ant_x1 = 1 (hal_pg.h:963-966)
    bt_ant_path: int        # 0 -> RF_PATH_A, 1 -> RF_PATH_B
    external_pa_2g: bool
    external_lna_2g: bool
    external_pa_5g: bool
    external_lna_5g: bool
    type_gpa: int
    type_apa: int
    type_glna: int
    type_alna: int
    board_type: int         # ODM board type bitmap passed to PHYDM
    mac_address: bytes      # EEPROMMACAddr, hal_config_macaddr (rtl8822b_ops.c:655); zeroed on _FAIL
    pa_bias: tuple          # efuse[0x3D7], efuse[0x3D8] (PA bias) [SRC] rtl8822b_ops.c:553


def _switch_efuse_bank_wifi(t) -> None:
    """[SRC] halmac_efuse_88xx.c:995 switch_efuse_bank_88xx(WIFI).

    Reads REG_LDO_EFUSE_CTRL+1; the bank lives in bits[1:0]. WIFI is bank 0, and the
    chip powers up on bank 0, so the read matches and the function returns without the
    bank write (which is why the wire shows only one R 0x35 here, no W)."""
    reg = t.read8(REG_LDO_EFUSE_CTRL + 1)
    if (reg & 0x3) == HALMAC_EFUSE_BANK_WIFI:
        return
    reg = (reg & ~0x3) | HALMAC_EFUSE_BANK_WIFI
    t.write8(REG_LDO_EFUSE_CTRL + 1, reg)
    if (t.read8(REG_LDO_EFUSE_CTRL + 1) & 0x3) != HALMAC_EFUSE_BANK_WIFI:
        raise RuntimeError("RTL8822BU: efuse bank switch to WIFI failed")


def _cfg_ldo25(t, enable: bool) -> None:
    """[SRC] halmac_common_8822b.c:159 cfg_ldo25_8822b — toggle the 2.5V EFUSE LDO
    (BIT(7) of REG_LDO_EFUSE_CTRL+3). Reads need no 2.5V LDO, so the read path clears it."""
    v = t.read8(REG_LDO_EFUSE_CTRL + 3)
    v = (v | 0x80) if enable else (v & ~0x80)
    t.write8(REG_LDO_EFUSE_CTRL + 3, v & 0xFF)


def _read_hw_efuse(t, offset: int, size: int) -> bytes:
    """[SRC] halmac_efuse_88xx.c:1089 read_hw_efuse_88xx — the physical byte loop.

    Disable the 2.5V LDO (reads don't need it), latch the initial REG_EFUSE_CTRL so its
    upper command bits carry across the loop, then per byte: write the address with EF_FLAG
    cleared, poll REG_EFUSE_CTRL until EF_FLAG is set, take the low byte as data."""
    _cfg_ldo25(t, enable=False)
    value32 = t.read32(REG_EFUSE_CTRL)
    out = bytearray(size)
    for addr in range(offset, offset + size):
        value32 &= ~(BIT_MASK_EF_DATA | BITS_EF_ADDR)
        value32 |= (addr & BIT_MASK_EF_ADDR) << BIT_SHIFT_EF_ADDR
        t.write32(REG_EFUSE_CTRL, value32 & ~BIT_EF_FLAG)
        cnt = 1000000
        while True:
            tmp32 = t.read32(REG_EFUSE_CTRL)
            cnt -= 1
            if cnt == 0:
                raise RuntimeError("RTL8822BU: efuse read failed (HALMAC_RET_EFUSE_R_FAIL)")
            if tmp32 & BIT_EF_FLAG:
                break
        out[addr - offset] = tmp32 & BIT_MASK_EF_DATA
    return bytes(out)


def _eeprom_parser(phy_map: bytes) -> bytes:
    """[SRC] halmac_efuse_88xx.c:1198 eeprom_parser_88xx — PG-header physical -> logical.

    The physical map is a sequence of PG blocks. Each block has a 1- or 2-byte header
    (the 2-byte extended form when hdr[4:0]==0x0f) giving a block index and a 4-bit
    word-enable mask; each *enabled* word copies two bytes to logical offset
    (blk_idx<<3)+(word<<1). A 0xFF header ends the walk. The walk is bounded by
    efuse_size - prtct_efuse_size to mirror the source's overrun guards."""
    log = bytearray(b"\xff" * EEPROM_SIZE_8822B)
    efuse_idx = 0
    while True:
        hdr = phy_map[efuse_idx]
        if (hdr & 0x1F) == 0x0F:
            efuse_idx += 1
            hdr2 = phy_map[efuse_idx]
            if hdr2 == 0xFF:
                break
            blk_idx = ((hdr2 & 0xF0) >> 1) | ((hdr >> 5) & 0x07)
            word_en = hdr2 & 0x0F
        else:
            blk_idx = (hdr & 0xF0) >> 4
            word_en = hdr & 0x0F
        if hdr == 0xFF:
            break
        efuse_idx += 1
        if efuse_idx >= EFUSE_SIZE_8822B - PRTCT_EFUSE_SIZE_8822B - 1:
            raise ValueError("RTL8822BU: efuse PG parse failed (HALMAC_RET_EEPROM_PARSING_FAIL)")
        for i in range(4):
            valid = (~(word_en >> i)) & 0x1
            if valid == 1:
                eeprom_idx = (blk_idx << 3) + (i << 1)
                if eeprom_idx + 1 > EEPROM_SIZE_8822B:
                    raise ValueError("RTL8822BU: efuse PG parse failed (HALMAC_RET_EEPROM_PARSING_FAIL)")
                log[eeprom_idx] = phy_map[efuse_idx]
                eeprom_idx += 1
                efuse_idx += 1
                if efuse_idx > EFUSE_SIZE_8822B - PRTCT_EFUSE_SIZE_8822B - 1:
                    raise ValueError("RTL8822BU: efuse PG parse failed (HALMAC_RET_EEPROM_PARSING_FAIL)")
                log[eeprom_idx] = phy_map[efuse_idx]
                efuse_idx += 1
                if efuse_idx > EFUSE_SIZE_8822B - PRTCT_EFUSE_SIZE_8822B:
                    raise ValueError("RTL8822BU: efuse PG parse failed (HALMAC_RET_EEPROM_PARSING_FAIL)")
    return bytes(log)


def EFUSE_IsAddressMasked_MP_8822B_MUSB(Offset: int) -> bool:
    """HalEfuseMask8822B_USB.c:87-99, the 8822B USB arm of efuse_IsMasked (rtw_efuse.c:210-212)."""
    r = Offset // 16
    c = (Offset % 16) // 2
    if c < 4:
        result = Array_MP_8822B_MUSB[r] & (0x10 << c)
    else:
        result = Array_MP_8822B_MUSB[r] & (0x01 << (c - 4))
    return not result > 0


def _rtw_mask_map_read(data: bytes) -> bytes:
    """rtw_mask_map_read rtw_efuse.c:667-686 over the whole logical map (rtw_efuse.c:3270), with
    rtw_OffEfuseMask = rtw_FileMaskEfuse = 0 (os_intfs.c:747, :751)."""
    out = bytearray(data)
    for i in range(len(out)):
        if EFUSE_IsAddressMasked_MP_8822B_MUSB(i):
            out[i] = 0xFF
    return bytes(out)


def _dump_efuse_map(t, efuse_map: bytes) -> bytes:
    """[SRC] halmac_efuse_88xx.c:132 dump_efuse_map_88xx with the map cached (efuse_map_valid): the WIFI
    bank switch, then the copy handed to callers, 0xFF over the reserved protected bytes (:186-200)."""
    _switch_efuse_bank_wifi(t)
    efuse_size = EFUSE_SIZE_8822B
    prtct_efuse_size = PRTCT_EFUSE_SIZE_8822B
    out = bytearray(b"\xff" * efuse_size)
    out[0:efuse_size - prtct_efuse_size] = efuse_map[0:efuse_size - prtct_efuse_size]
    start = efuse_size - prtct_efuse_size + RSVD_CS_EFUSE_SIZE
    size = prtct_efuse_size - RSVD_EFUSE_SIZE - RSVD_CS_EFUSE_SIZE
    out[start:start + size] = efuse_map[start:start + size]
    return bytes(out)


def _scalar(log_map: bytes, off: int, default: int, valid: bool) -> int:
    """Efuse byte with the vendor's blank/invalid-map fallback (0xFF or !valid -> default).
    [SRC] rtl8822b_ops.c Hal_EfuseParseXtal/ThermalMeter pattern."""
    v = log_map[off]
    return v if (valid and v != 0xFF) else default


def _u16le(log_map: bytes, off: int) -> int:
    return log_map[off] | (log_map[off + 1] << 8)


def rtw_check_invalid_mac_address(mac_addr: bytes, check_local_bit: bool) -> bool:
    """rtw_ieee80211.c:1714-1744: True if the address is invalid."""
    null_mac_addr = bytes([0, 0, 0, 0, 0, 0])
    multi_mac_addr = bytes([0xff, 0xff, 0xff, 0xff, 0xff, 0xff])
    if mac_addr == null_mac_addr:
        return True
    if mac_addr == multi_mac_addr:
        return True
    if mac_addr[0] & (1 << 0):
        return True
    if check_local_bit:
        if mac_addr[0] & (1 << 1):
            return True
    return False


def hal_config_macaddr(log_map: bytes, autoload_fail: bool) -> bytes:
    """hal_com.c:14753-14808, 8822B USB without CONFIG_EFUSE_CONFIG_FILE: EEPROMMACAddr, zeroed on _FAIL."""
    ft_mac_addr = bytes([0x00, 0xff, 0xff, 0xff, 0xff, 0xff])
    if not autoload_fail:
        hw_addr = bytearray(log_map[EEPROM_MAC_ADDR:EEPROM_MAC_ADDR + ETH_ALEN])
        if hw_addr == ft_mac_addr:
            hw_addr[0] = 0xff
        if not rtw_check_invalid_mac_address(bytes(hw_addr), True):
            return bytes(hw_addr)
    return bytes(ETH_ALEN)


def rtw_macaddr_cfg(hw_mac_addr: bytes) -> bytes:
    """rtw_ieee80211.c:1752-1800 with rtw_initmac NULL (os_intfs.c:519), DEFAULT_RANDOM_MACADDR 1."""
    mac = bytearray(hw_mac_addr)
    if rtw_check_invalid_mac_address(bytes(mac), True):
        logger.error("invalid mac addr:%s, assign random MAC", mac.hex(":"))
        mac[2:6] = os.urandom(4)            # *((u32 *)(&mac[2])) = rtw_random32()
        mac[0] = 0x00
        mac[1] = 0xe0
        mac[2] = 0x4c
    return bytes(mac)


def _board_option(log_map: bytes, valid: bool) -> int:
    v = log_map[EEPROM_RF_BOARD_OPTION]
    return v if (valid and v != 0xFF) else EEPROM_DEFAULT_BOARD_OPTION


def _bt_info(log_map: bytes, valid: bool, board_option: int) -> tuple[bool, bool, int, int]:
    raw = valid and log_map[EEPROM_RF_BOARD_OPTION] != 0xFF and ((board_option & 0xE0) >> 5) == 0x01
    bt_coexist = False
    setting = log_map[EEPROM_RF_BT_SETTING]
    if valid and setting != 0xFF:
        return raw, bt_coexist, setting & 0x1, 1 if (setting & 0x40) else 0
    return raw, bt_coexist, Ant_x2, 0


def _amplifier(log_map: bytes, valid: bool) -> tuple[bool, bool, bool, bool, int, int, int, int]:
    if valid:
        pa_type = log_map[EEPROM_2G_5G_PA_TYPE]
        lna_2g = log_map[EEPROM_2G_LNA_TYPE_GAIN_SEL_AB]
        lna_5g = log_map[EEPROM_5G_LNA_TYPE_GAIN_SEL_AB]
        pa_type = 0 if pa_type == 0xFF else pa_type
        lna_2g = 0 if lna_2g == 0xFF else lna_2g
        lna_5g = 0 if lna_5g == 0xFF else lna_5g
    else:
        pa_type = lna_2g = lna_5g = 0

    external_pa_2g = bool(pa_type & 0x10)
    external_lna_2g = bool(lna_2g & 0x08)
    external_pa_5g = bool(pa_type & 0x01)
    external_lna_5g = bool(lna_5g & 0x08)
    type_gpa = (((lna_2g & 0x40) >> 6) << 2) | ((lna_2g & 0x04) >> 2) if (pa_type & 0x30) == 0x30 else 0
    type_apa = (((lna_5g & 0x40) >> 6) << 2) | ((lna_5g & 0x04) >> 2) if (pa_type & 0x03) == 0x03 else 0
    type_glna = (((lna_2g & 0x30) >> 4) << 2) | (lna_2g & 0x03) if (lna_2g & 0x88) == 0x88 else 0
    type_alna = (((lna_5g & 0x30) >> 4) << 2) | (lna_5g & 0x03) if (lna_5g & 0x88) == 0x88 else 0
    return (external_pa_2g, external_lna_2g, external_pa_5g, external_lna_5g,
            type_gpa, type_apa, type_glna, type_alna)


def _odm_board_type(external_pa_2g: bool, external_lna_2g: bool, external_pa_5g: bool,
                    external_lna_5g: bool, bt_coexist: bool) -> int:
    board_type = 0
    if external_lna_2g:
        board_type |= ODM_BOARD_EXT_LNA
    if external_lna_5g:
        board_type |= ODM_BOARD_EXT_LNA_5G
    if external_pa_2g:
        board_type |= ODM_BOARD_EXT_PA
    if external_pa_5g:
        board_type |= ODM_BOARD_EXT_PA_5G
    if bt_coexist:
        board_type |= ODM_BOARD_BT
    return board_type


@dataclass
class OdmPowerTrimData:
    """struct odm_power_trim_data [SRC] halrf_kfree.h:255-265, the fields the 8822B reads."""
    flag: int = 0
    bb_gain: list = field(default_factory=lambda: [[0] * RF_PATH_MAX for _ in range(KFREE_BAND_NUM)])
    thermal: int = 0


def phydm_get_thermal_trim_offset_8822b(t, phy_map: bytes) -> None:
    """halrf_kfree.c:255-280."""
    power_trim_info = t.power_trim_data
    pg_therm = efuse_one_byte_read(t, phy_map, PPG_THERMAL_OFFSET_22B)
    if pg_therm != 0xFF:
        pg_therm = pg_therm & 0x1F
        if (pg_therm & 1) == 0:
            power_trim_info.thermal = -1 * (pg_therm >> 1)
        else:
            power_trim_info.thermal = pg_therm >> 1
        power_trim_info.flag |= KFREE_FLAG_THERMAL_K_ON


def phydm_get_power_trim_offset_8822b(t, phy_map: bytes) -> None:
    """halrf_kfree.c:282-347. bb_gain keeps the u8 PG byte; the C's s8 store converts back to u8 at
    phydm_set_kfree_to_rf (halrf_kfree.c:3661)."""
    power_trim_info = t.power_trim_data
    pg_power = efuse_one_byte_read(t, phy_map, PPG_2G_TXAB_22B)
    if pg_power != 0xFF:
        pg_power = efuse_one_byte_read(t, phy_map, PPG_2G_TXAB_22B)          # Path A
        power_trim_info.bb_gain[0][0] = pg_power & 0xF
        pg_power = efuse_one_byte_read(t, phy_map, PPG_2G_TXAB_22B)          # Path B
        power_trim_info.bb_gain[0][1] = (pg_power & 0xF0) >> 4
        power_trim_info.flag |= KFREE_FLAG_ON_2G
        power_trim_info.flag |= KFREE_FLAG_ON

    pg_power = efuse_one_byte_read(t, phy_map, PPG_5GL1_TXA_22B)
    if pg_power != 0xFF:
        # Path A
        power_trim_info.bb_gain[1][0] = efuse_one_byte_read(t, phy_map, PPG_5GL1_TXA_22B)
        power_trim_info.bb_gain[2][0] = efuse_one_byte_read(t, phy_map, PPG_5GL2_TXA_22B)
        power_trim_info.bb_gain[3][0] = efuse_one_byte_read(t, phy_map, PPG_5GM1_TXA_22B)
        power_trim_info.bb_gain[4][0] = efuse_one_byte_read(t, phy_map, PPG_5GM2_TXA_22B)
        power_trim_info.bb_gain[5][0] = efuse_one_byte_read(t, phy_map, PPG_5GH1_TXA_22B)
        # Path B
        power_trim_info.bb_gain[1][1] = efuse_one_byte_read(t, phy_map, PPG_5GL1_TXB_22B)
        power_trim_info.bb_gain[2][1] = efuse_one_byte_read(t, phy_map, PPG_5GL2_TXB_22B)
        power_trim_info.bb_gain[3][1] = efuse_one_byte_read(t, phy_map, PPG_5GM1_TXB_22B)
        power_trim_info.bb_gain[4][1] = efuse_one_byte_read(t, phy_map, PPG_5GM2_TXB_22B)
        power_trim_info.bb_gain[5][1] = efuse_one_byte_read(t, phy_map, PPG_5GH1_TXB_22B)
        power_trim_info.flag |= KFREE_FLAG_ON_5G
        power_trim_info.flag |= KFREE_FLAG_ON


def rtw_phydm_read_efuse(t, phy_map: bytes) -> None:
    """hal_dm.c:1832-1841, called at the tail of rtl8822b_read_efuse (rtl8822b_ops.c:692)."""
    phydm_get_thermal_trim_offset_8822b(t, phy_map)
    phydm_get_power_trim_offset_8822b(t, phy_map)


def efuse_one_byte_read(t, phy_map: bytes, addr: int) -> int:
    """[SRC] odm_efuse_one_byte_read -> efuse_OneByteRead (rtw_efuse.c:2049) -> rtw_halmac_read_physical_efuse
    -> dump_efuse_map_88xx: one R 0x35 bank switch, the byte from the cached map."""
    return _dump_efuse_map(t, phy_map)[addr]


def read_efuse(t) -> Efuse8822b:
    """rtl8822b_read_efuse: autoload-flag read + the HALMAC driver-side physical dump,
    then PG-header decode to the logical map and the scalar field decode.
    [SRC] rtl8822b_ops.c:616."""
    val8 = t.read8(REG_SYS_EEPROM_CTRL)              # R 0x0A
    eeprom_or_efuse = bool(val8 & BIT_EERPOMSEL)
    bautoload_fail_flag = not (val8 & BIT_AUTOLOAD_SUS)

    # EFUSE_ShadowMapUpdate (rtw_efuse.c:3226-3270): the map stays 0xFF unless autoload succeeded
    # and rtw_halmac_read_logical_efuse_map succeeds (rtw_efuse.c:3243-3246, halmac_efuse_88xx.c:563-588).
    phy_map = b""
    log_map = b"\xff" * EEPROM_SIZE_8822B
    if not bautoload_fail_flag:
        try:
            _switch_efuse_bank_wifi(t)
            phy_map = _read_hw_efuse(t, 0, EFUSE_SIZE_8822B)
            log_map = _eeprom_parser(phy_map)
        except (RuntimeError, ValueError):
            pass
    log_map = _rtw_mask_map_read(log_map)
    eeprom_id_valid = _u16le(log_map, 0) == RTL_EEPROM_ID
    autoload_fail = not eeprom_id_valid

    valid = eeprom_id_valid
    board_option = _board_option(log_map, valid)
    bt_coexist_raw, bt_coexist, bt_ant_num, bt_ant_path = _bt_info(log_map, valid, board_option)
    amp = _amplifier(log_map, valid)
    external_pa_2g, external_lna_2g, external_pa_5g, external_lna_5g, type_gpa, type_apa, type_glna, type_alna = amp
    # Hal_ReadRFEType rtl8822b_ops.c:515-543 (rtw_RFE_type = CONFIG_RTW_RFE_TYPE): an invalid map or an
    # unfused 0xCA fails rtl8822b_read_efuse (:666-667) and the probe (usb_intf.c:1163-1164).
    rfe = log_map[EEPROM_RFE_OPTION]
    if not (valid and rfe != 0xFF):
        raise BringUpError("efuse", "Empty EFUSE with unknown REF type!!")
    rfe_type = rfe
    # Hal_EfuseParsePABias rtl8822b_ops.c:553: rtw_efuse_access -> rtw_halmac_read_physical_efuse.
    efuse_map = _dump_efuse_map(t, phy_map)
    pa_bias = (efuse_map[EFUSE_PA_BIAS], efuse_map[EFUSE_PA_BIAS + 1])
    return Efuse8822b(
        phy_map=phy_map, log_map=log_map,
        autoload_fail=autoload_fail, eeprom_or_efuse=eeprom_or_efuse,
        eeprom_id_valid=eeprom_id_valid,
        crystal_cap=_scalar(log_map, EEPROM_XTAL, EEPROM_DEFAULT_CRYSTAL_CAP, valid),
        rfe_type=rfe_type,
        thermal_meter=_scalar(log_map, EEPROM_THERMAL_METER, EEPROM_DEFAULT_THERMAL_METER, valid),
        channel_plan=log_map[EEPROM_CHANNEL_PLAN] if valid else 0xFF,
        country_code=bytes(log_map[EEPROM_COUNTRY_CODE:EEPROM_COUNTRY_CODE + 2]) if valid else b"\xff\xff",
        eeprom_version=log_map[EEPROM_VERSION] if valid else 1,
        customer_id=log_map[EEPROM_CUSTOM_ID] if valid else 0,
        regulatory=board_option & 0x07,
        interface_sel=(board_option & 0xE0) >> 5,
        usb_mode_switch=bool(log_map[EEPROM_USB_MODE] & 0x80) if valid else False,
        eeprom_vid=_u16le(log_map, EEPROM_VID) if valid else EEPROM_DEFAULT_VID,
        eeprom_pid=_u16le(log_map, EEPROM_PID) if valid else EEPROM_DEFAULT_PID,
        bt_coexist_raw=bt_coexist_raw,
        bt_coexist=bt_coexist,
        bt_ant_num=bt_ant_num,
        bt_ant_path=bt_ant_path,
        external_pa_2g=external_pa_2g,
        external_lna_2g=external_lna_2g,
        external_pa_5g=external_pa_5g,
        external_lna_5g=external_lna_5g,
        type_gpa=type_gpa,
        type_apa=type_apa,
        type_glna=type_glna,
        type_alna=type_alna,
        board_type=_odm_board_type(external_pa_2g, external_lna_2g, external_pa_5g, external_lna_5g,
                                   bt_coexist),
        mac_address=hal_config_macaddr(log_map, autoload_fail),
        pa_bias=pa_bias,
    )
