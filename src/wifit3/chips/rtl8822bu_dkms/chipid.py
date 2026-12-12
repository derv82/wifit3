"""RTL8822BU M0 — chip identification (the bring-up's opening reads).

Two reads in two layers, both at probe time:
- ``get_chip_info`` — HALMAC's chip-id/cut detection, the very first register IO
  (REG_SYS_CFG2 -> chip_id, REG_SYS_CFG1+1>>4 -> cut). [SRC] halmac_api.c:517-521
- ``read_chip_version`` — the rtw-core chip-info read (three 32-bit reads). [SRC] rtl8822b_ops.c:173
Then the RF path the C derives from its RFType and the MAC-hidden report: c2h_mac_hidden_rpt_hdl,
rtw_hal_rfpath_init, rtw_hal_runtime_trx_path_decision, rtw_hal_get_trx_path.
"""
from __future__ import annotations

from dataclasses import dataclass

from .cal import BB_PATH_A, BB_PATH_AB
from .constants import (
    BIT_MASK_CHIP_VER,
    BIT_RF_TYPE_ID,
    BIT_SHIFT_CHIP_VER,
    REG_SYS_CFG1,
    REG_SYS_CFG2,
    REG_SYS_STATUS1,
    REG_WL_BT_PWR_CTRL,
    RF_1T1R,
    RF_1T2R,
    RF_1T3R,
    RF_1T4R,
    RF_2T1R,
    RF_2T2R,
    RF_2T3R,
    RF_2T4R,
    RF_3T1R,
    RF_3T2R,
    RF_3T3R,
    RF_3T4R,
    RF_4T1R,
    RF_4T2R,
    RF_4T3R,
    RF_4T4R,
    RF_PATH_MAX,
    RF_TYPE_1T1R,
    RF_TYPE_2T2R,
    RF_TYPE_MAX,
)

# [SRC] halmac_api.c:55-76 enum chip_id_hw_def
CHIP_ID_HW_DEF_8821C = 0x09
CHIP_ID_HW_DEF_8822B = 0x0A
CHIP_ID_HW_DEF_8197F = 0x0E
CHIP_ID_HW_DEF_8814B = 0x11
CHIP_ID_HW_DEF_8822C = 0x13
CHIP_ID_HW_DEF_8812F = 0x14
# [SRC] halmac_type.h:563-572 — HALMAC_CHIP_VER_*_CUT (A=0..). This card is D-cut.
CHIP_VER_D_CUT = 0x03


@dataclass
class ChipInfo:
    chip_id: int           # REG_SYS_CFG2 (raw); 0x0A == 8822B
    chip_ver: int          # REG_SYS_CFG1+1 >> 4; 0x03 == D-cut


def get_chip_info(t) -> ChipInfo:
    """HALMAC get_chip_info (USB branch) — the first register IO of the bring-up.
    [SRC] hal/halmac/halmac_api.c:517-543."""
    chip_id = t.read8(REG_SYS_CFG2)               # 0xFC
    chip_ver = t.read8(REG_SYS_CFG1 + 1) >> 4     # 0xF1
    if chip_id not in (CHIP_ID_HW_DEF_8822B, CHIP_ID_HW_DEF_8821C, CHIP_ID_HW_DEF_8814B,
                       CHIP_ID_HW_DEF_8197F, CHIP_ID_HW_DEF_8822C, CHIP_ID_HW_DEF_8812F):
        raise RuntimeError(f"RTL8822BU: chip id 0x{chip_id:02x} is undefined (HALMAC_RET_CHIP_NOT_SUPPORT)")
    return ChipInfo(chip_id=chip_id, chip_ver=chip_ver)


@dataclass
class ChipVersion:
    """The hal->version_id fields the port reads."""
    CUTVersion: int
    RFType: int


def read_chip_version(t) -> ChipVersion:
    """read_chip_version [SRC] rtl8822b_ops.c:173-212. ChipType, VendorType, RegulatorMode, ROMVer, MultiFunc and
    PolarityCtl have no reader in the port."""
    value32 = t.read32(REG_SYS_CFG1)
    CUTVersion = (value32 >> BIT_SHIFT_CHIP_VER) & BIT_MASK_CHIP_VER
    RFType = RF_TYPE_2T2R if value32 & BIT_RF_TYPE_ID else RF_TYPE_1T1R
    t.read32(REG_SYS_STATUS1)
    t.read32(REG_WL_BT_PWR_CTRL)
    return ChipVersion(CUTVersion, RFType)


@dataclass
class HalSpec:
    """The hal_spec_t fields the port reads, as rtl8822b_init_hal_spec sets them [SRC] rtl8822b_halinit.c:37-64."""
    rfpath_num_2g: int = 2
    rfpath_num_5g: int = 2
    rf_reg_path_num: int = 2
    rf_reg_path_avail_num: int = 2
    rf_reg_trx_path_bmp: int = 0x33
    max_tx_cnt: int = 2
    txgi_max: int = 63
    pg_txpwr_saddr: int = 0x10
    pg_txgi_diff_factor: int = 1


# [SRC] core/rtw_rf.c:1396-1432
_rf_type_to_rf_tx_cnt = {
    RF_1T1R: 1, RF_1T2R: 1, RF_1T3R: 1, RF_1T4R: 1, RF_2T1R: 2, RF_2T2R: 2, RF_2T3R: 2, RF_2T4R: 2,
    RF_3T1R: 3, RF_3T2R: 3, RF_3T3R: 3, RF_3T4R: 3, RF_4T1R: 4, RF_4T2R: 4, RF_4T3R: 4, RF_4T4R: 4,
}
_rf_type_to_rf_rx_cnt = {
    RF_1T1R: 1, RF_1T2R: 2, RF_1T3R: 3, RF_1T4R: 4, RF_2T1R: 1, RF_2T2R: 2, RF_2T3R: 3, RF_2T4R: 4,
    RF_3T1R: 1, RF_3T2R: 2, RF_3T3R: 3, RF_3T4R: 4, RF_4T1R: 1, RF_4T2R: 2, RF_4T3R: 3, RF_4T4R: 4,
}
# [SRC] core/rtw_rf.c:1466-1471
_trx_num_to_rf_type = [
    [RF_1T1R, RF_1T2R, RF_1T3R, RF_1T4R],
    [RF_2T1R, RF_2T2R, RF_2T3R, RF_2T4R],
    [RF_3T1R, RF_3T2R, RF_3T3R, RF_3T4R],
    [RF_4T1R, RF_4T2R, RF_4T3R, RF_4T4R],
]


def rf_type_to_rf_tx_cnt(rf_type: int) -> int:
    """[SRC] include/rtw_rf.h:211"""
    return _rf_type_to_rf_tx_cnt[rf_type] if rf_type < RF_TYPE_MAX else 0


def rf_type_to_rf_rx_cnt(rf_type: int) -> int:
    """[SRC] include/rtw_rf.h:214"""
    return _rf_type_to_rf_rx_cnt[rf_type] if rf_type < RF_TYPE_MAX else 0


def rf_type_to_default_trx_bmp(rf: int) -> tuple[int, int]:
    """[SRC] core/rtw_rf.c:1453-1464; returns (tx, rx)."""
    tx = 0
    rx = 0
    for i in range(rf_type_to_rf_tx_cnt(rf)):
        tx |= 1 << i
    for i in range(rf_type_to_rf_rx_cnt(rf)):
        rx |= 1 << i
    return tx, rx


def trx_num_to_rf_type(tx_num: int, rx_num: int) -> int:
    """[SRC] core/rtw_rf.c:1473-1478"""
    if 0 < tx_num <= RF_PATH_MAX and 0 < rx_num <= RF_PATH_MAX:
        return _trx_num_to_rf_type[tx_num - 1][rx_num - 1]
    return RF_TYPE_MAX


def trx_bmp_to_rf_type(tx_bmp: int, rx_bmp: int) -> int:
    """[SRC] core/rtw_rf.c:1481-1495"""
    tx_num = 0
    rx_num = 0
    for i in range(RF_PATH_MAX):
        if tx_bmp >> i & 1:
            tx_num += 1
        if rx_bmp >> i & 1:
            rx_num += 1
    return trx_num_to_rf_type(tx_num, rx_num)


def _rtw_path_bmp_limit_from_higher(bmp: int, bmp_bit_cnt: int, bit_cnt_lmt: int) -> tuple[int, int]:
    """[SRC] core/rtw_rf.c:1503-1513; returns (bmp, bmp_bit_cnt)."""
    i = RF_PATH_MAX - 1
    while bmp_bit_cnt > bit_cnt_lmt and i >= 0:
        if bmp & (1 << i):
            bmp &= ~(1 << i)
            bmp_bit_cnt -= 1
        i -= 1
    return bmp, bmp_bit_cnt


def rtw_restrict_trx_path_bmp_by_trx_num_lmt(trx_path_bmp: int, tx_num_lmt: int,
                                              rx_num_lmt: int) -> tuple[int, int, int]:
    """[SRC] core/rtw_rf.c:1515-1554; returns (trx_path_bmp, tx_num, rx_num), (0, 0, 0) on failure."""
    bmp_tx = (trx_path_bmp & 0xF0) >> 4
    bmp_rx = trx_path_bmp & 0x0F
    bmp_tx_num = 0
    bmp_rx_num = 0
    for i in range(RF_PATH_MAX):
        if bmp_tx & (1 << i):
            bmp_tx_num += 1
        if bmp_rx & (1 << i):
            bmp_rx_num += 1

    if tx_num_lmt:
        bmp_tx, bmp_tx_num = _rtw_path_bmp_limit_from_higher(bmp_tx, bmp_tx_num, tx_num_lmt)
    if rx_num_lmt:
        bmp_rx, bmp_rx_num = _rtw_path_bmp_limit_from_higher(bmp_rx, bmp_rx_num, rx_num_lmt)

    for j in range(bmp_rx_num, 0, -1):
        for i in range(bmp_tx_num, 0, -1):
            if trx_num_to_rf_type(i, j) < RF_TYPE_MAX:
                bmp_tx, bmp_tx_num = _rtw_path_bmp_limit_from_higher(bmp_tx, bmp_tx_num, i)
                bmp_rx, bmp_rx_num = _rtw_path_bmp_limit_from_higher(bmp_rx, bmp_rx_num, j)
                return (bmp_tx << 4) | bmp_rx, bmp_tx_num, bmp_rx_num
    return 0, 0, 0


def rtw_chip_rftype_to_hal_rftype(version_id: ChipVersion) -> int:
    """rtw_chip_rftype_to_hal_rftype(adapter, 0) [SRC] hal/hal_intf.c:198-236; read_chip_version only yields
    RF_TYPE_1T1R or RF_TYPE_2T2R."""
    tx_num = 0
    rx_num = 0
    if version_id.RFType == RF_TYPE_1T1R:
        tx_num = 1
        rx_num = 1
    elif version_id.RFType == RF_TYPE_2T2R:
        tx_num = 2
        rx_num = 2
    return trx_num_to_rf_type(tx_num, rx_num)


def c2h_mac_hidden_rpt_hdl(t, data: bytes) -> None:
    """c2h_mac_hidden_rpt_hdl [SRC] hal/hal_com.c:1365-1491 (8822C/8814B branches compiled out). hci_type, wl_func,
    bw, protocol and the tx/rx nss limits have no reader in the port."""
    hal_spec = t.hal_spec
    package_type = (data[4] >> 4) & 0x7          # GET_C2H_MAC_HIDDEN_RPT_PACKAGE_TYPE, hal_com.c:1351
    ant_num = (data[6] >> 5) & 0x7               # GET_C2H_MAC_HIDDEN_RPT_ANT_NUM, hal_com.c:1356

    t.PackageType = package_type

    rf_type = rtw_chip_rftype_to_hal_rftype(t.version_id)
    if rf_type >= RF_TYPE_MAX:
        return
    hal_spec.rf_reg_path_avail_num = min(hal_spec.rf_reg_path_num, ant_num)
    tx_path_num = min(rf_type_to_rf_tx_cnt(rf_type), hal_spec.rf_reg_path_avail_num)
    rx_path_num = min(rf_type_to_rf_rx_cnt(rf_type), hal_spec.rf_reg_path_avail_num)
    hal_spec.rf_reg_trx_path_bmp, tx_path_num, rx_path_num = rtw_restrict_trx_path_bmp_by_trx_num_lmt(
        hal_spec.rf_reg_trx_path_bmp, tx_path_num, rx_path_num)
    if not hal_spec.rf_reg_trx_path_bmp:
        return
    hal_spec.rf_reg_path_avail_num = max(tx_path_num, rx_path_num)

    hal_spec.max_tx_cnt = min(hal_spec.max_tx_cnt, tx_path_num)


def rtw_hal_rfpath_init(t) -> None:
    """rtw_hal_rfpath_init [SRC] hal/hal_intf.c:297-372. registrypriv trx_path_bmp / tx_path_lmt / rx_path_lmt
    (os_intfs.c:354,368-369) and the never-set eeprom_trx_path_bmp / eeprom_max_tx_cnt are 0."""
    trx_path_bmp, tx_path_num, rx_path_num = rtw_restrict_trx_path_bmp_by_trx_num_lmt(
        t.hal_spec.rf_reg_trx_path_bmp, 0, 0)
    if not trx_path_bmp:
        raise RuntimeError("RTL8822BU: rtw_hal_rfpath_init: rtw_restrict_trx_path_bmp_by_trx_num_lmt failed")
    t.trx_path_bmp = trx_path_bmp
    t.rf_type = trx_bmp_to_rf_type((trx_path_bmp & 0xF0) >> 4, trx_path_bmp & 0x0F)

    t.max_tx_cnt = t.hal_spec.max_tx_cnt
    t.max_tx_cnt = min(t.max_tx_cnt, tx_path_num)


def rtw_hal_get_trx_path(t) -> tuple[int, int, int]:
    """rtw_hal_get_trx_path [SRC] hal/hal_com.c:16456-16478; returns (rf_type, tx, rx)."""
    tx_bmp = (t.trx_path_bmp & 0xF0) >> 4
    rx_bmp = t.trx_path_bmp & 0x0F
    if not tx_bmp and not rx_bmp:
        tx, rx = rf_type_to_default_trx_bmp(t.rf_type)
    else:
        tx, rx = tx_bmp, rx_bmp
    return t.rf_type, tx, rx


def tx_path_nss_set_default(txpath_nss: list[int], txpath_num_nss: list[int], txpath: int) -> None:
    """tx_path_nss_set_default [SRC] core/rtw_rf.c:1562-1580."""
    for i in range(4, 0, -1):
        cnt = 0
        txpath_nss[i - 1] = 0
        for j in range(RF_PATH_MAX):
            if txpath & (1 << j):
                txpath_nss[i - 1] |= 1 << j
                cnt += 1
                if cnt == i:
                    break
        txpath_num_nss[i - 1] = i


def rtw_hal_runtime_trx_path_decision(t) -> None:
    """rtw_hal_runtime_trx_path_decision [SRC] hal/hal_dm.c:1444-1537 (CONFIG_RTW_TX_NPATH_EN and CONFIG_RTW_PATH_DIV
    off, so txpath_1ss is never BB_PATH_AUTO)."""
    _, txpath, rxpath = rtw_hal_get_trx_path(t)
    if not txpath:
        raise RuntimeError("RTL8822BU: rtw_hal_runtime_trx_path_decision tx_path_bmp is empty")
    if not rxpath:
        raise RuntimeError("RTL8822BU: rtw_hal_runtime_trx_path_decision rx_path_bmp is empty")

    tx_path_nss_set_default(t.txpath_nss, t.txpath_num_nss, (t.trx_path_bmp & 0xF0) >> 4)   # GET_HAL_TX_PATH_BMP

    if txpath == BB_PATH_AB:
        if t.max_tx_cnt == 2:
            txpath_1ss = BB_PATH_A
        elif t.max_tx_cnt == 1:
            txpath = txpath_1ss = BB_PATH_A
        else:
            raise RuntimeError(f"RTL8822BU: rtw_hal_runtime_trx_path_decision invalid max_tx_cnt:{t.max_tx_cnt}")
    else:
        txpath_1ss = txpath

    if t.txpath_nss[0] != txpath_1ss:
        t.txpath_nss[0] = txpath_1ss
        t.txpath_num_nss[0] = 0
        for i in range(RF_PATH_MAX):
            if txpath_1ss & (1 << i):
                t.txpath_num_nss[0] += 1

    t.txpath = txpath
    t.rxpath = rxpath
