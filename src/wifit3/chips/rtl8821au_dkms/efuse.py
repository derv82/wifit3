"""RTL8821AU EFUSE read + chip-param decode — vendor port.

The probe phase reads the burned-in efuse to recover per-card parameters: the
``crystal_cap`` (AFE trim, replaces the M3 hardcode), the ``mac_address``, and the
per-rate-group 2.4 GHz TX-power base + nTX diffs that feed the M-TXPWR txagc sweep.
Vendor path: ReadAdapterInfo8812AU -> hal_ReadPROMContent_8812A ->
Hal_EfuseParseTxPowerInfo_8812A, over efuse_ReadEFuse + ReadEFuseByte.

Mechanism ([SRC] ReadEFuseByte rtw_efuse.c:2209 + the PG-block format; [WIRE] cap1
frames 65..2475, device 39):

  * Physical read: each byte writes the 10-bit address (EFUSE_CTRL+1 / +2), clears
    EFUSE_CTRL+3 bit7 to trigger, polls EFUSE_CTRL bit31 for ready, then takes the low
    byte of the 32-bit EFUSE_CTRL.
  * Header unpacking: the physical efuse is a stream of PG blocks (header = section
    offset + 4-bit word-enable, or an EXT_HEADER); enabled words flatten into a 512 B
    logical map (``section*8 + word*2``). Identical PG format to the rtl8814au_dkms
    sibling.
  * Parse: crystal_cap / mac / TX-power read at fixed logical offsets (path A, 1T1R).

Gated by REG_EFUSE_ACCESS (0x69 on, 0x00 off). The 8821au is 1T1R, so only path A's
PG TX-power block (starting at pg_txpwr_saddr=0x10) is decoded.
"""
from __future__ import annotations

import logging
import random
import time
from typing import Callable, NamedTuple

from . import constants as C
from .phy_cond import JaguarParams

logger = logging.getLogger(__name__)

# ODM board_type bitfield [SRC] hal_dm.c:382-405 — the GLNA/GPA/ALNA/APA/BT bits the
# JaguarSeries phy_cond walker matches against.
ODM_BOARD_BT = 1 << 2
ODM_BOARD_EXT_PA_2G = 1 << 3      # ODM_BOARD_EXT_PA  (2G PA)
ODM_BOARD_EXT_LNA_2G = 1 << 4     # ODM_BOARD_EXT_LNA (2G LNA)
ODM_BOARD_EXT_PA_5G = 1 << 6
ODM_BOARD_EXT_LNA_5G = 1 << 7


class PathTxPwr(NamedTuple):
    """Per-RF-path 2.4 GHz TX-power base + nTX diffs (efuse PG data)."""
    cck_base: tuple    # 6 channel groups
    bw40_base: tuple   # 5 channel groups (also the OFDM/HT/VHT base)
    cck_diff: tuple    # [1TX, 2TX, 3TX]  (1TX has no efuse byte -> 0)
    ofdm_diff: tuple
    bw20_diff: tuple


class HAL_VERSION(NamedTuple):
    """HalVerDef.h:87-94, the fields read_chip_version_8812a decodes for the 8821."""
    ChipType: int
    VendorType: int
    CUTVersion: int


class ChipParams(NamedTuple):
    crystal_cap: int
    mac_address: str
    version_id: HAL_VERSION
    autoload_fail: bool
    eeprom_id_valid: bool
    eeprom_version: int
    eeprom_vid: int
    eeprom_pid: int
    eeprom_customer_id: int
    eeprom_subcustomer_id: int
    customer_id: int
    regulatory: int
    interface_sel: int
    channel_plan: int
    country_code: str
    thermal_meter: int
    thermal_meter_ignore: bool
    remote_wakeup: bool
    usb_mode_switch: bool
    usb_type_antenna: int
    usb_type_wmode: int
    usb_type_disable_11ac: bool
    pa_type_2g: int
    lna_type_2g: int
    pa_type_5g: int
    lna_type_5g: int
    external_pa_2g: bool
    external_lna_2g: bool
    external_pa_5g: bool
    external_lna_5g: bool
    bt_coexist: bool         # EEPROMBluetoothCoexist — ODM_BOARD_BT policy bit
    bt_ant_num: int
    tx_power: PathTxPwr      # path A, 2.4 GHz
    tx_power_5g: PathTxPwr   # path A, 5 GHz (bw40_base = 14 UNII groups; no CCK)
    bb_swing_2g: tuple[int, int]   # TxScale (0xC1C, 0xE1C [31:21]) per RF path, 2.4 GHz
    bb_swing_5g: tuple[int, int]   # same, 5 GHz
    ext_lna_2g: bool         # ExternalLNA_2G — gates the phy_SetRFEReg8821 2.4 GHz pinmux
    board_type: int          # ODM ext-LNA/PA/BT bitfield — the phy_cond walker's board input


def ReadEFuseByte(t, addr: int) -> int:
    """[SRC] ReadEFuseByte (rtw_efuse.c:2209) — one physical efuse byte.

    Write the 10-bit address (EFUSE_CTRL+1 low, +2 high preserving the top 6 bits),
    clear EFUSE_CTRL+3 bit7 to trigger, poll EFUSE_CTRL bit31 (ready), take the low byte.
    """
    t.write8(C.REG_EFUSE_CTRL + 1, addr & 0xFF)
    v = t.read8(C.REG_EFUSE_CTRL + 2)
    t.write8(C.REG_EFUSE_CTRL + 2, ((addr >> 8) & 0x03) | (v & 0xFC))
    v = t.read8(C.REG_EFUSE_CTRL + 3)
    t.write8(C.REG_EFUSE_CTRL + 3, v & 0x7F)
    value32 = t.read32(C.REG_EFUSE_CTRL)
    retry = 0
    while not ((value32 >> 24) & 0x80) and retry < 10000:
        value32 = t.read32(C.REG_EFUSE_CTRL)
        retry += 1
    value32 = t.read32(C.REG_EFUSE_CTRL)   # re-read after the HW settle delay
    return value32 & 0xFF


def efuse_OneByteRead(t, addr: int, version_id: HAL_VERSION, delay=time.sleep) -> int:
    """rtw_efuse.c:2314-2377; 0xFF when the ready poll reaches 100."""
    if version_id.VendorType == C.CHIP_VENDOR_SMIC:
        # TODO: verify, untested here, needs an SMIC-fab 8821A
        t.write16(0x34, t.read16(0x34) & ~C.BIT(11))
    t.write8(C.REG_EFUSE_CTRL + 1, addr & 0xFF)
    t.write8(C.REG_EFUSE_CTRL + 2, ((addr >> 8) & 0x03) | (t.read8(C.REG_EFUSE_CTRL + 2) & 0xFC))
    readbyte = t.read8(C.REG_EFUSE_CTRL + 3)
    t.write8(C.REG_EFUSE_CTRL + 3, readbyte & 0x7F)
    tmpidx = 0
    while not (0x80 & t.read8(C.REG_EFUSE_CTRL + 3)) and tmpidx < 1000:
        delay(0.001)
        tmpidx += 1
    if tmpidx < 100:
        return t.read8(C.REG_EFUSE_CTRL)
    logger.info("efuse_OneByteRead: addr=0x%x time out, EFUSE_CTRL=0x%08x",
                addr, t.read32(C.REG_EFUSE_CTRL))
    return 0xFF


def _read_logical_map(t) -> bytes:
    """Hal_EfuseReadEFuse8812A (rtl8812a_hal_init.c:1577-1758): physical PG stream -> 512 B logical map."""
    word = [[0xFFFF] * C.EFUSE_MAX_WORD_UNIT for _ in range(C.EFUSE_MAX_SECTION_JAGUAR)]
    addr = 0

    header = ReadEFuseByte(t, addr)
    addr += 1
    if header == 0xFF:
        return bytes(C.EFUSE_MAP_LEN_JAGUAR)       # goto exit: efuse_eeprom_data stays rtw_zvmalloc zeros (hal_intf.c:143)

    while header != 0xFF and addr < C.EFUSE_REAL_CONTENT_LEN_JAGUAR:
        if (header & 0x1F) == 0x0F:               # EXT_HEADER
            offset_2_0 = (header & 0xE0) >> 5
            ext = ReadEFuseByte(t, addr)
            if (ext & 0x0F) == 0x0F:              # ALL_WORDS_DISABLED, also ext == 0xFF
                addr += 1
                header = ReadEFuseByte(t, addr)
                if header != 0xFF and addr < C.EFUSE_REAL_CONTENT_LEN_JAGUAR:
                    addr += 1
                continue
            offset = ((ext & 0xF0) >> 1) | offset_2_0
            wden = ext & 0x0F
            addr += 1
        else:
            offset = (header >> 4) & 0x0F
            wden = header & 0x0F

        if offset < C.EFUSE_MAX_SECTION_JAGUAR:
            for i in range(C.EFUSE_MAX_WORD_UNIT):
                if wden & (1 << i):               # word disabled
                    continue
                data = ReadEFuseByte(t, addr)
                addr += 1
                word[offset][i] = data & 0xFF
                if addr >= C.EFUSE_REAL_CONTENT_LEN_JAGUAR:
                    break
                data = ReadEFuseByte(t, addr)
                addr += 1
                word[offset][i] |= (data << 8) & 0xFF00
                if addr >= C.EFUSE_REAL_CONTENT_LEN_JAGUAR:
                    break
        else:                                     # invalid offset: the C never shifts wren here
            for i in range(C.EFUSE_MAX_WORD_UNIT):
                if wden & 0x01:
                    continue
                addr += 1
                if addr >= C.EFUSE_REAL_CONTENT_LEN_JAGUAR:
                    break
                addr += 1
                if addr >= C.EFUSE_REAL_CONTENT_LEN_JAGUAR:
                    break

        header = ReadEFuseByte(t, addr)
        if header != 0xFF and addr < C.EFUSE_REAL_CONTENT_LEN_JAGUAR:
            addr += 1

    tbl = bytearray(b"\xFF" * C.EFUSE_MAP_LEN_JAGUAR)
    for i in range(C.EFUSE_MAX_SECTION_JAGUAR):
        for j in range(C.EFUSE_MAX_WORD_UNIT):
            tbl[i * 8 + j * 2] = word[i][j] & 0xFF
            tbl[i * 8 + j * 2 + 1] = (word[i][j] >> 8) & 0xFF
    return bytes(tbl)


def EFUSE_IsAddressMasked_MP_8821A_MUSB(Offset: int) -> bool:
    """HalEfuseMask8821A_USB.c:81-93, the 8821 USB arm of efuse_IsMasked (rtw_efuse.c:133-154)."""
    r = Offset // 16
    c = (Offset % 16) // 2
    if c < 4:
        result = C.Array_MP_8821A_MUSB[r] & (0x10 << c)
    else:
        result = C.Array_MP_8821A_MUSB[r] & (0x01 << (c - 4))
    return not result > 0


def rtw_mask_map_read(data: bytes) -> bytes:
    """rtw_efuse.c:637-656 with boffefusemask and bFileMaskEfuse at their default 0 (os_intfs.c:747, 751)."""
    return bytes(0xFF if EFUSE_IsAddressMasked_MP_8821A_MUSB(i) else b for i, b in enumerate(data))


def _le16(m: bytes, off: int) -> int:
    return m[off] | (m[off + 1] << 8)


def _eeprom_id_valid(m: bytes) -> bool:
    """[SRC] Hal_EfuseParseIDCode8812A — logical bytes 0..1 must be 0x8129."""
    return _le16(m, 0) == C.RTL_EEPROM_ID


def _parse_crystal_cap(m: bytes, autoload_fail: bool) -> int:
    """[SRC] Hal_EfuseParseXtal_8812A — efuse 0xB9, else default 0x20."""
    if autoload_fail:
        return C.EEPROM_DEFAULT_CRYSTAL_CAP
    v = m[C.EEPROM_XTAL]
    return C.EEPROM_DEFAULT_CRYSTAL_CAP if v == 0xFF else v


def _parse_eeprom_version(m: bytes, autoload_fail: bool) -> int:
    """[SRC] Hal_ReadPROMVersion8812A — 8821 version byte 0xC4."""
    if autoload_fail:
        return C.EEPROM_DEFAULT_VERSION
    v = m[C.EEPROM_VERSION_8821]
    return C.EEPROM_DEFAULT_VERSION if v == 0xFF else v


def _customer_id_from_ids(vid: int, pid: int) -> int:
    if (vid, pid) == (0x050D, 0x1106):
        return C.RT_CID_819X_SERCOMM_BELKIN
    if (vid, pid) == (0x0846, 0x9051):
        return C.RT_CID_819X_SERCOMM_NETGEAR
    if (vid, pid) == (0x2001, 0x330E):
        return C.RT_CID_819X_ALPHA_DLINK
    if (vid, pid) == (0x0B05, 0x17D2):
        return C.RT_CID_819X_EDIMAX_ASUS
    if (vid, pid) == (0x0846, 0x9052):
        return C.RT_CID_NETGEAR
    if vid == 0x0411 and pid in (0x0242, 0x025D):
        return C.RT_CID_DNI_BUFFALO
    if (vid, pid) in ((0x2001, 0x3314), (0x20F4, 0x804B), (0x20F4, 0x805B),
                      (0x2001, 0x3315), (0x2001, 0x3316)):
        return C.RT_CID_DLINK
    return C.RT_CID_DEFAULT


def _customized_customer_id(vid: int, pid: int, eeprom_customer_id: int, base_id: int) -> int:
    """[SRC] hal_CustomizeByCustomerID_8812AU — resolved CustomerID for LED/customer policy."""
    resolved = base_id
    if (vid, pid) == (0x103C, 0x1629):
        resolved = C.RT_CID_819X_HP
    elif (vid, pid) == (0x9846, 0x9041):
        resolved = C.RT_CID_NETGEAR
    elif (vid, pid) == (0x2019, 0x1201):
        resolved = C.RT_CID_PLANEX
    elif (vid, pid) == (0x0BDA, 0x5088):
        resolved = C.RT_CID_CC_C
    elif vid == 0x0411 and pid in (0x0242, 0x025D):
        resolved = C.RT_CID_DNI_BUFFALO
    elif (vid, pid) in ((0x2001, 0x3314), (0x20F4, 0x804B), (0x20F4, 0x805B),
                        (0x2001, 0x3315), (0x2001, 0x3316)):
        resolved = C.RT_CID_DLINK

    if eeprom_customer_id == C.EEPROM_CID_DEFAULT:
        if vid == 0x2001 and pid in (0x3308, 0x3309, 0x330A):
            return C.RT_CID_DLINK
        if (vid, pid) == (0x0BFF, 0x8160):
            return C.RT_CID_CHINA_MOBILE
        if (vid, pid) == (0x0BDA, 0x5088):
            return C.RT_CID_CC_C
        if (vid, pid) == (0x0846, 0x9052):
            return C.RT_CID_NETGEAR
        if vid == 0x0411 and pid in (0x0242, 0x025D):
            return C.RT_CID_DNI_BUFFALO
        if (vid, pid) in ((0x2001, 0x3314), (0x20F4, 0x804B), (0x20F4, 0x805B),
                          (0x2001, 0x3315), (0x2001, 0x3316)):
            return C.RT_CID_DLINK
        return resolved
    if eeprom_customer_id == C.EEPROM_CID_WHQL:
        return resolved
    return C.RT_CID_DEFAULT


def _parse_ids(m: bytes, autoload_fail: bool) -> tuple[int, int, int, int, int]:
    """[SRC] hal_ReadIDs_8812AU + hal_CustomizeByCustomerID_8812AU."""
    if autoload_fail:
        return (C.EEPROM_DEFAULT_VID, C.EEPROM_DEFAULT_PID, C.EEPROM_DEFAULT_CUSTOMER_ID,
                C.EEPROM_DEFAULT_SUBCUSTOMER_ID, C.RT_CID_DEFAULT)
    vid = _le16(m, C.EEPROM_VID_8821AU)
    pid = _le16(m, C.EEPROM_PID_8821AU)
    customer = m[C.EEPROM_CUSTOM_ID_8812]
    subcustomer = C.EEPROM_DEFAULT_SUBCUSTOMER_ID
    return vid, pid, customer, subcustomer, _customized_customer_id(
        vid, pid, customer, _customer_id_from_ids(vid, pid))


def _parse_regulatory(m: bytes, autoload_fail: bool) -> int:
    """[SRC] Hal_ReadTxPowerInfo8812A — board-option bits [2:0]."""
    if autoload_fail:
        return 0
    board = m[C.EEPROM_RF_BOARD_OPTION_8821AU]
    if board == 0xFF:
        board = C.EEPROM_DEFAULT_BOARD_OPTION
    return board & 0x7


def _parse_interface_sel(m: bytes, autoload_fail: bool) -> int:
    """[SRC] Hal_ReadBoardType8812A — board-option bits [7:5]."""
    if autoload_fail:
        return 0
    board = m[C.EEPROM_RF_BOARD_OPTION_8821AU]
    if board == 0xFF:
        board = C.EEPROM_DEFAULT_BOARD_OPTION
    return (board & 0xE0) >> 5


def _parse_country_code(m: bytes) -> str:
    raw = m[C.EEPROM_COUNTRY_CODE_8812:C.EEPROM_COUNTRY_CODE_8812 + 2]
    if len(raw) != 2 or raw in (b"\xff\xff", b"\x00\x00"):
        return ""
    return raw.decode("ascii", errors="replace")


def _parse_thermal_meter(m: bytes, autoload_fail: bool) -> tuple[int, bool]:
    """[SRC] Hal_ReadThermalMeter_8812A — blank/fail means ignore and report 0xFF."""
    v = C.EEPROM_DEFAULT_THERMAL_METER_8812 if autoload_fail else m[C.EEPROM_THERMAL_METER_8821]
    if v == 0xFF or autoload_fail:
        return 0xFF, True
    return v, False


def _s4(n: int) -> int:
    """Signed 4-bit nibble -> int (PG_TXPWR_*_DIFF_TO_S8BIT)."""
    return n - 16 if (n & 0x8) else n


def _load_pg_txpwr_base(m: bytes, offset: int,
                        rtl8821a_pg_txpwr_def_info: bytes = C.rtl8821a_pg_txpwr_def_info,
                        pg_txpwr_def_info: bytes = C.pg_txpwr_def_info) -> int:
    """hal_load_pg_txpwr_info (hal_com_phycfg.c:1004-1063): an invalid base (> txgi_max) is refilled from the
    IC default, then the generic default. Diffs are 4-bit nibbles, never invalid, so they always come from PG."""
    for txpwr_map in (m, rtl8821a_pg_txpwr_def_info, pg_txpwr_def_info):
        if txpwr_map[offset] <= C.txgi_max:
            return txpwr_map[offset]
    return C.PG_TXPWR_INVALID_BASE


def _parse_tx_power(m: bytes) -> PathTxPwr:
    """hal_load_pg_txpwr_info_path_2g, path A: 6 CCK bases, 5 BW40 bases, then the diff nibbles."""
    base = C.PG_TXPWR_SADDR
    cck_base = tuple(_load_pg_txpwr_base(m, base + i) for i in range(6))
    bw40_base = tuple(_load_pg_txpwr_base(m, base + 6 + i) for i in range(5))
    d = [m[base + 11 + i] for i in range(7)]
    bw20_diff = (_s4(d[0] >> 4), _s4(d[1] & 0xF), _s4(d[3] & 0xF))
    ofdm_diff = (_s4(d[0] & 0xF), _s4(d[2] >> 4), _s4(d[4] >> 4))
    cck_diff = (0, _s4(d[2] & 0xF), _s4(d[4] & 0xF))
    return PathTxPwr(cck_base, bw40_base, cck_diff, ofdm_diff, bw20_diff)


def _parse_tx_power_5g(m: bytes) -> PathTxPwr:
    """hal_load_pg_txpwr_info_path_5g, path A: 14 BW40 bases after the 18-byte 2.4G block, then the diffs."""
    b5 = C.PG_TXPWR_SADDR + 18
    bw40_base = tuple(_load_pg_txpwr_base(m, b5 + i) for i in range(14))
    b14, b18 = m[b5 + 14], m[b5 + 18]
    ofdm_diff = (_s4(b14 & 0xF), _s4(b18 >> 4), _s4(b18 & 0xF))   # 1T, 2T, 3T
    bw20_diff = (_s4(b14 >> 4), _s4(m[b5 + 15] & 0xF), _s4(m[b5 + 16] & 0xF))
    return PathTxPwr((), bw40_base, (), ofdm_diff, bw20_diff)


_BB_SWING = {0: 0x200, 1: 0x16A, 2: 0x101, 3: 0x0B6}   # onePathSwing -> out, rtl8812a_phycfg.c:972-1001


def _parse_bb_swing(m: bytes, autoload_fail: bool, band_5g: bool, external_pa_2g: bool) -> tuple[int, int]:
    """phy_get_tx_bb_swing_8812a (rtl8812a_phycfg.c:878-1006) for (RF_PATH_A, RF_PATH_B), registry TxBBSwing 0xFF
    (os_intfs.c:739-745, 1438): bbSwing is 1, so autoload fail takes the default arms."""
    if autoload_fail:
        if not band_5g:
            out = 0x16A if external_pa_2g else 0x200
        else:
            out = 0x16A                          # external_pa_5g || IS_HARDWARE_TYPE_8821, :926
        return out, out
    swing = m[C.EEPROM_TX_BBSWING_5G if band_5g else C.EEPROM_TX_BBSWING_2G]
    swing = 0x00 if swing == 0xFF else swing
    return _BB_SWING[(swing & 0x3) >> 0], _BB_SWING[(swing & 0xC) >> 2]


def _ext_amplifier_flags(m: bytes, autoload_fail: bool) -> tuple[int, int, int, int, bool, bool, bool, bool]:
    """[SRC] Hal_ReadPAType_8821A — raw PA/LNA type bytes and the four external flags."""
    if autoload_fail:
        return 0, 0, 0, 0, False, False, False, False
    pa = m[C.EEPROM_PA_TYPE_8821AU]
    lna_2g = m[C.EEPROM_LNA_TYPE_2G_8821AU]
    lna_5g = m[C.EEPROM_LNA_TYPE_5G_8821AU]
    if pa == 0xFF:
        pa = 0
    if lna_2g == 0xFF:
        lna_2g = 0
    if lna_5g == 0xFF:
        lna_5g = 0
    ext_pa_2g = bool(pa & C.BIT(4))
    ext_lna_2g = bool(lna_2g & C.BIT(3))
    ext_pa_5g = bool(pa & C.BIT0)
    ext_lna_5g = bool(lna_5g & C.BIT(3))
    return pa, lna_2g, pa, lna_5g, ext_pa_2g, ext_lna_2g, ext_pa_5g, ext_lna_5g


def _parse_bt_coexist(t, m: bytes, autoload_fail: bool) -> tuple[bool, int]:
    """Hal_EfuseParseBTCoexistInfo8812A, 8821 arm (rtl8812a_hal_init.c:831-846)."""
    if autoload_fail:
        return False, C.Ant_x2
    tmp_u32 = t.read32(C.REG_MULTI_FUNC_CTRL)
    return bool(tmp_u32 & C.BIT_BT_FUNC_EN), m[C.EEPROM_RF_BT_SETTING_8821] & 0x1


def _parse_board_type(ext: tuple, bt_coexist: bool = False) -> int:
    """[SRC] hal_dm.c:382-405 — assemble the ODM board_type from EFUSE policy flags."""
    ext_pa_2g, ext_lna_2g, ext_pa_5g, ext_lna_5g = ext[4:]
    board_type = ODM_BOARD_BT if bt_coexist else 0
    if ext_lna_2g:
        board_type |= ODM_BOARD_EXT_LNA_2G
    if ext_lna_5g:
        board_type |= ODM_BOARD_EXT_LNA_5G
    if ext_pa_2g:
        board_type |= ODM_BOARD_EXT_PA_2G
    if ext_pa_5g:
        board_type |= ODM_BOARD_EXT_PA_5G
    return board_type


def _parse_remote_wakeup(m: bytes, autoload_fail: bool) -> bool:
    """[SRC] Hal_ReadRemoteWakeup_8812A — 8821U optional function byte 0x104 bit1."""
    return False if autoload_fail else bool(m[C.EEPROM_USB_OPTIONAL_FUNCTION0_8811AU] & C.BIT1)


def _parse_usb_mode_switch(m: bytes, autoload_fail: bool) -> bool:
    """[SRC] hal_ReadUsbModeSwitch_8812AU — EEPROM_USB_MODE_8812 bit1."""
    return False if autoload_fail else bool((m[C.EEPROM_USB_MODE_8812] & C.BIT1) >> 1)


def hal_ReadUsbType_8812AU(t, version_id: HAL_VERSION) -> tuple[int, int, bool]:
    """rtl8812a_hal_init.c:1437-1517; returns (antenna, wmode, PROTO_CAP_11AC cleared)."""
    antenna = 0
    wmode = 0
    for i in range(2):
        reg_tmp = efuse_OneByteRead(t, 1019 - i, version_id)
        if ((reg_tmp >> 5) & 0x7) != 0:
            antenna = (reg_tmp >> 5) & 0x7
            break
        elif ((reg_tmp >> 1) & 0x07) != 0:
            antenna = (reg_tmp >> 1) & 0x07
            break
    for i in range(2):
        reg_tmp = efuse_OneByteRead(t, 1021 - i, version_id)
        if ((reg_tmp >> 2) & 0x3) != 0:
            wmode = (reg_tmp >> 2) & 0x3
            break
    return antenna, wmode, antenna == 2 and wmode == 2


def _parse_mac_address(m: bytes, autoload_fail: bool, rtw_random32: Callable[[], int] = lambda: random.getrandbits(32)) -> str:
    """hal_config_macaddr (hal_com.c:14617-14667), then rtw_macaddr_cfg (rtw_ieee80211.c:1752-1800)."""
    mac = bytes(6) if autoload_fail else m[C.EEPROM_MAC_ADDR_8821AU:C.EEPROM_MAC_ADDR_8821AU + 6]
    # rtw_check_invalid_mac_address(mac, _TRUE), rtw_ieee80211.c:1714-1745
    if mac == bytes(6) or mac == b"\xff" * 6 or mac[0] & C.BIT0 or mac[0] & C.BIT1:
        logger.error("invalid mac addr:%s, assign random MAC", mac.hex(":"))
        mac = bytes([0x00, 0xE0, 0x4C]) + (rtw_random32() >> 8).to_bytes(3, "little")
    return mac.hex(":")


def read_chip_version(t) -> HAL_VERSION:
    """read_chip_version_8812a (rtl8812a_hal_init.c:3343-3392), 8821 arms."""
    value32 = t.read32(C.REG_SYS_CFG)
    ChipType = C.TEST_CHIP if value32 & C.RTL_ID else C.NORMAL_CHIP
    vendor = (value32 & C.EXT_VENDOR_ID) >> C.EXT_VENDOR_ID_SHIFT
    if vendor == 0:
        vendor = C.CHIP_VENDOR_TSMC
    elif vendor == 1:
        vendor = C.CHIP_VENDOR_SMIC
    elif vendor == 2:
        vendor = C.CHIP_VENDOR_UMC
    CUTVersion = (value32 & C.CHIP_VER_RTL_MASK) >> C.CHIP_VER_RTL_SHIFT
    t.read32(C.REG_MULTI_FUNC_CTRL)                # MultiFunc / PolarityCtl, unused
    return HAL_VERSION(ChipType, vendor, CUTVersion)


def read_chip_params(t) -> ChipParams:
    """read_chip_version_8812a, Hal_ReadPROMContent_8812A (usb_halinit.c:2290-2305): hal_InitPGData_8812A,
    then the parsers in InitAdapterVariablesByPROM_8812AU order (usb_halinit.c:2241-2288)."""
    version_id = read_chip_version(t)
    eeValue = t.read8(C.REG_9346CR)
    EepromOrEfuse = bool(eeValue & C.BOOT_FROM_EEPROM)
    autoload_fail = not (eeValue & C.EEPROM_EN)

    # hal_InitPGData_8812A (usb_halinit.c:1997-2053), non-8812AU arms
    if EepromOrEfuse:
        # TODO: verify, untested here, needs an EEPROM-boot board
        m = bytes(C.EFUSE_MAP_LEN_JAGUAR)          # efuse_eeprom_data left as rtw_zvmalloc zeros (hal_intf.c:143)
    elif autoload_fail:
        # TODO: verify, untested here, needs a card with 9346CR EEPROM_EN clear
        m = b"\xFF" * C.EFUSE_MAP_LEN_JAGUAR       # EFUSE_ShadowMapUpdate (rtw_efuse.c:3221-3222)
    else:
        # Efuse_ReadAllMap; Hal_EfusePowerSwitch8812A (rtl8812a_hal_init.c:1533-1555)
        t.write8(C.REG_EFUSE_ACCESS, C.EFUSE_ACCESS_ON)
        t.read16(C.REG_SYS_ISO_CTRL)               # PWC_EV12V: the C's write is commented out
        tmpV16 = t.read16(C.REG_SYS_FUNC_EN)
        if not (tmpV16 & C.FEN_ELDR):
            tmpV16 |= C.FEN_ELDR
            t.write16(C.REG_SYS_FUNC_EN, tmpV16)
        tmpV16 = t.read16(C.REG_SYS_CLKR)
        if not (tmpV16 & C.LOADER_CLK_EN) or not (tmpV16 & C.ANA8M):
            tmpV16 |= C.LOADER_CLK_EN | C.ANA8M
            t.write16(C.REG_SYS_CLKR, tmpV16)
        m = _read_logical_map(t)
        t.write8(C.REG_EFUSE_ACCESS, C.EFUSE_ACCESS_OFF)
        m = rtw_mask_map_read(m)                   # EFUSE_ShadowMapUpdate (rtw_efuse.c:3247)

    eeprom_id_valid = _eeprom_id_valid(m)           # Hal_EfuseParseIDCode8812A
    autoload_fail = not eeprom_id_valid
    eeprom_vid, eeprom_pid, eeprom_customer_id, eeprom_subcustomer_id, customer_id = _parse_ids(
        m, autoload_fail)
    bt_coexist, bt_ant_num = _parse_bt_coexist(t, m, autoload_fail)
    thermal_meter, thermal_meter_ignore = _parse_thermal_meter(m, autoload_fail)
    ext = _ext_amplifier_flags(m, autoload_fail)   # Hal_ReadPAType_8821A
    usb_type_antenna, usb_type_wmode, usb_type_disable_11ac = hal_ReadUsbType_8812AU(t, version_id)
    return ChipParams(
        crystal_cap=_parse_crystal_cap(m, autoload_fail),
        mac_address=_parse_mac_address(m, autoload_fail),
        version_id=version_id,
        autoload_fail=autoload_fail,
        eeprom_id_valid=eeprom_id_valid,
        eeprom_version=_parse_eeprom_version(m, autoload_fail),
        eeprom_vid=eeprom_vid,
        eeprom_pid=eeprom_pid,
        eeprom_customer_id=eeprom_customer_id,
        eeprom_subcustomer_id=eeprom_subcustomer_id,
        customer_id=customer_id,
        regulatory=_parse_regulatory(m, autoload_fail),
        interface_sel=_parse_interface_sel(m, autoload_fail),
        channel_plan=m[C.EEPROM_CHANNEL_PLAN_8821],
        country_code=_parse_country_code(m),
        thermal_meter=thermal_meter,
        thermal_meter_ignore=thermal_meter_ignore,
        remote_wakeup=_parse_remote_wakeup(m, autoload_fail),
        usb_mode_switch=_parse_usb_mode_switch(m, autoload_fail),
        usb_type_antenna=usb_type_antenna,
        usb_type_wmode=usb_type_wmode,
        usb_type_disable_11ac=usb_type_disable_11ac,
        pa_type_2g=ext[0],
        lna_type_2g=ext[1],
        pa_type_5g=ext[2],
        lna_type_5g=ext[3],
        external_pa_2g=ext[4],
        external_lna_2g=ext[5],
        external_pa_5g=ext[6],
        external_lna_5g=ext[7],
        bt_coexist=bt_coexist,
        bt_ant_num=bt_ant_num,
        tx_power=_parse_tx_power(m),
        tx_power_5g=_parse_tx_power_5g(m),
        bb_swing_2g=_parse_bb_swing(m, autoload_fail, band_5g=False, external_pa_2g=ext[4]),
        bb_swing_5g=_parse_bb_swing(m, autoload_fail, band_5g=True, external_pa_2g=ext[4]),
        ext_lna_2g=ext[5],
        board_type=_parse_board_type(ext, bt_coexist),
    )


def build_jaguar_params(params: ChipParams) -> JaguarParams:
    """phy_cond inputs: board_type (hal_dm.c:382-405), cut_version (rtl8812a_dm.c:210)."""
    return JaguarParams(cut_version=params.version_id.CUTVersion, board_type=params.board_type)
