"""rtl8812_InitHalDm (rtl8812a_dm.c:213) and the rtw_dynamic_chk_wk_hdl watchdog tick
(rtw_cmd.c:2992-3040), 8821A no-link path."""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import NamedTuple, Optional

from . import txpower
from .efuse import PathTxPwr
from .mac import REG_RCR, REG_RXDMA_AGG_PG_TH, REG_RXDMA_STATUS
from .rf import RF_PATH_A, RFREG_WRITE_MASK, query_bb, query_rf_reg, set_bb, set_rf_reg
from .txpowertrack_usb_tbl import tx_scaling_table_jaguar

logger = logging.getLogger(__name__)

_REG_IGI = 0x0C50          # ODM_REG(IGI_A) — initial-gain, field mask 0x7F
_IGI_MASK = 0x7F
REG_TXDMA_STATUS = 0x0210  # hal_com_reg.h:175
REG_RA_TRY_RATE_AGG_LMT = 0x04CF   # hal_com_reg.h:305
REG_PWED_TH_JAGUAR = 0x0830        # Hal8812PhyReg.h:31
REG_BW_INDICATION_JAGUAR = 0x0834  # Hal8812PhyReg.h:34


# ---------------------------------------------------------------------------
# InitHalDm seed (odm_dm_init order; deterministic steps verified byte-for-byte)
# ---------------------------------------------------------------------------

def _init_gpio(t) -> None:
    """[SRC] dm_InitGPIOSetting — clear GPIOSEL_ENBT (BIT5) of REG_GPIO_MUXCFG."""
    v = t.read8(0x0040)
    t.write8(0x0040, v & ~(1 << 5))


def _common_info_self_init(t) -> None:
    """[SRC] phydm_common_info_self_init / phydm_init_cck_setting — cached BB reads.

    Reads the CCK report format (0x804) and ODM_REG(BB_RX_PATH)=0x808 (rf_path_rx).
    The driver caches these for its own state; wifit3 ignores the values, but the
    two reads are on the cold-boot wire so they are emitted for the byte-exact diff.
    """
    t.read32(0x0804)
    t.read32(0x0808)


@dataclass
class phydm_dig_struct:
    """The phydm_dig_struct (dm->dm_dig_table) field the no-link DIG uses."""
    cur_ig_value: int = 0


def _dig_init(t, dig_t: phydm_dig_struct) -> None:
    """phydm_dig.c:994: cur_ig_value from the AGC-default IGI (no write at init)."""
    dig_t.cur_ig_value = t.read32(_REG_IGI) & _IGI_MASK


R_0xa0a = 0x0A0A                   # phydm_regtable.h:729

# phydm_cck_pd.h:37, 86-92
CCK_FA_MA_RESET = 0xFFFFFFFF
CCK_PD_LV_INIT = 0xFF
CCK_PD_LV_0 = 0
CCK_PD_LV_1 = 1
CCK_PD_LV_2 = 2
CCK_PD_LV_3 = 3
CCK_PD_LV_4 = 4


@dataclass
class phydm_cckpd_struct:
    """The phydm_cckpd_struct (dm->dm_cckpd_table) fields CCK-PD type1 uses."""
    cck_pd_lv: int = CCK_PD_LV_INIT
    cck_fa_ma: int = CCK_FA_MA_RESET
    cur_cck_cca_thres: int = 0


def phydm_write_cck_pd_type1(t, cckpd_t: phydm_cckpd_struct, cca_th: int) -> None:
    t.write8(R_0xa0a, cca_th)
    cckpd_t.cur_cck_cca_thres = cca_th


def phydm_set_cckpd_lv_type1(t, cckpd_t: phydm_cckpd_struct, lv: int) -> None:
    if cckpd_t.cck_pd_lv == lv:
        return
    cckpd_t.cck_pd_lv = lv
    cckpd_t.cck_fa_ma = CCK_FA_MA_RESET
    pd_th = 0
    if lv == CCK_PD_LV_4:
        pd_th = 0xED
    elif lv == CCK_PD_LV_3:
        pd_th = 0xDD
    elif lv == CCK_PD_LV_2:
        pd_th = 0xCD
    elif lv == CCK_PD_LV_1:
        pd_th = 0x83
    elif lv == CCK_PD_LV_0:
        pd_th = 0x40
    phydm_write_cck_pd_type1(t, cckpd_t, pd_th)


def phydm_cckpd_type1(t, cckpd_t: phydm_cckpd_struct) -> None:
    """phydm_cck_pd.c:78-152, no-link arm (:112-119)."""
    lv = CCK_PD_LV_INIT
    is_update = True
    if cckpd_t.cck_fa_ma > 1000:
        lv = CCK_PD_LV_1
    elif cckpd_t.cck_fa_ma < 500:
        lv = CCK_PD_LV_0
    else:
        is_update = False
    if is_update:
        phydm_set_cckpd_lv_type1(t, cckpd_t, lv)


def phydm_cck_pd_th(t, fa_t: phydm_fa_struct, cckpd_t: phydm_cckpd_struct) -> None:
    """phydm_cck_pd.c:1617-1684; phydm_stop_cck_pd_th (:1589-1615) stops only when linked above channel 36."""
    cck_fa = fa_t.cnt_cck_fail
    if cckpd_t.cck_fa_ma == CCK_FA_MA_RESET:
        cckpd_t.cck_fa_ma = cck_fa
    else:
        cckpd_t.cck_fa_ma = (cckpd_t.cck_fa_ma * 3 + cck_fa) >> 2
    phydm_cckpd_type1(t, cckpd_t)


def phydm_cck_pd_init(t, cckpd_t: phydm_cckpd_struct) -> None:
    """phydm_cck_pd.c:1686-1718, type1 (CCK_PD_IC_TYPE1)."""
    cckpd_t.cck_pd_lv = CCK_PD_LV_INIT
    phydm_set_cckpd_lv_type1(t, cckpd_t, CCK_PD_LV_1)


# phydm_types.h:388-394
MASKBYTE0 = 0x000000FF
MASKHWORD = 0xFFFF0000
MASKLWORD = 0x0000FFFF
MASKDWORD = 0xFFFFFFFF
# phydm_regtable.h:709-713, 1005-1009
R_0x990 = 0x0990
R_0x994 = 0x0994
R_0x998 = 0x0998
R_0x99c = 0x099C
R_0x9a0 = 0x09A0
R_0xfa4 = 0x0FA4
R_0xfa8 = 0x0FA8
R_0xfac = 0x0FAC
R_0xfb0 = 0x0FB0
R_0xfb4 = 0x0FB4
# phydm_ccx.h:40-46
MS_TO_4US_RATIO = 250
CCA_CAP = 14
CLM_PERIOD_MAX = 65535
NHM_PERIOD_MAX = 65534
NHM_TH_NUM = 11
# phydm_ccx.h:68-124
CLM_RELEASE = 0
CLM_LV_1 = 1
NHM_RELEASE = 0
NHM_LV_1 = 1
NHM_CNT_ALL = 0
NHM_CNT_INIT = 2
NHM_EXCLUDE_CCA = 0
NHM_CCA_INIT = 2
NHM_EXCLUDE_TXON = 0
NHM_TXON_INIT = 2


def IGI_2_NHM_TH(igi: int) -> int:
    return igi << 1


def BYTE_2_DWORD(B3: int, B2: int, B1: int, B0: int) -> int:
    return (B3 << 24) | (B2 << 16) | (B1 << 8) | B0


def BIT_2_BYTE(B3: int, B2: int, B1: int, B0: int) -> int:
    return (B3 << 3) | (B2 << 2) | (B1 << 1) | B0


@dataclass
class ccx_info:
    """The ccx_info (dm->dm_ccx_info) fields the background NHM/CLM monitor uses, phydm_ccx.h."""
    nhm_th: list[int] = field(default_factory=lambda: [0] * NHM_TH_NUM)
    nhm_period: int = 0
    nhm_include_cca: int = 0
    nhm_include_txon: int = 0
    nhm_divider_opt: int = 0
    nhm_igi: int = 0
    nhm_set_lv: int = NHM_RELEASE
    nhm_ongoing: bool = False
    clm_period: int = 0
    clm_set_lv: int = CLM_RELEASE
    clm_ongoing: bool = False


def phydm_get_igi(t) -> int:
    """phydm_dig.c:578-626, BB_PATH_A."""
    return query_bb(t, _REG_IGI, _IGI_MASK)


def phydm_ccx_hw_restart(t) -> None:
    set_bb(t, R_0x994, 0x7, 0x0)
    set_bb(t, R_0x994, 1 << 8, 0x0)
    set_bb(t, R_0x994, 1 << 8, 0x1)


def phydm_nhm_racing_release(ccx: ccx_info) -> None:
    """phydm_ccx.c:775-793; nhm_app is always NHM_BACKGROUND here, so DIG is never resumed."""
    ccx.nhm_ongoing = False
    ccx.nhm_set_lv = NHM_RELEASE


def phydm_nhm_racing_ctrl(t, ccx: ccx_info, nhm_lv: int) -> bool:
    if ccx.nhm_ongoing:
        if nhm_lv <= ccx.nhm_set_lv:
            return False
        phydm_ccx_hw_restart(t)
        ccx.nhm_ongoing = False
    ccx.nhm_set_lv = nhm_lv
    return True


def phydm_nhm_trigger(t, ccx: ccx_info) -> None:
    set_bb(t, R_0x994, 1 << 1, 0)
    set_bb(t, R_0x994, 1 << 1, 1)
    ccx.nhm_ongoing = True


def phydm_nhm_check_rdy(t) -> bool:
    return bool(query_bb(t, R_0xfb4, 1 << 16))


def phydm_nhm_get_result(t, ccx: ccx_info) -> None:
    """phydm_ccx.c:993-1099, 11AC arm. The report feeds only phydm_nhm_get_utility, whose ratios go to ACS and
    11k reports (hal_dm_acs.c, rtw_rm.c), so it is read and dropped."""
    set_bb(t, R_0x994, 1 << 1, 0)
    if not phydm_nhm_check_rdy(t):
        phydm_nhm_racing_release(ccx)
        return
    t.read32(R_0xfa8)
    t.read32(R_0xfac)
    t.read32(R_0xfb0)
    t.read32(R_0xfb4)
    phydm_nhm_racing_release(ccx)


def phydm_nhm_set_th_reg(t, ccx: ccx_info) -> None:
    nhm_th = ccx.nhm_th
    set_bb(t, R_0x998, MASKDWORD, BYTE_2_DWORD(nhm_th[3], nhm_th[2], nhm_th[1], nhm_th[0]))
    set_bb(t, R_0x99c, MASKDWORD, BYTE_2_DWORD(nhm_th[7], nhm_th[6], nhm_th[5], nhm_th[4]))
    set_bb(t, R_0x9a0, MASKBYTE0, nhm_th[8])
    set_bb(t, R_0x994, 0xFFFF0000, BYTE_2_DWORD(0, 0, nhm_th[10], nhm_th[9]))


def phydm_nhm_th_update_chk(t, ccx: ccx_info, nhm_th: list[int]) -> Optional[int]:
    """phydm_ccx.c:1152-1264, NHM_BACKGROUND arm (the only nhm_app set here). Fills nhm_th and returns igi_new,
    or None when there is nothing to update."""
    igi_curr = phydm_get_igi(t)
    th_tmp = (igi_curr - CCA_CAP) & 0xFF
    th_step = 2
    if igi_curr < 0x10:
        return None
    if ccx.nhm_igi == igi_curr:
        return None
    nhm_th[0] = IGI_2_NHM_TH(th_tmp) & 0xFF
    for i in range(1, 11):
        nhm_th[i] = (nhm_th[0] + IGI_2_NHM_TH(th_step * i)) & 0xFF
    return igi_curr


def phydm_nhm_set(t, ccx: ccx_info, include_tx: int, include_cca: int, divi_opt: int, period: int) -> None:
    """phydm_ccx.c:1266-1349, nhm_app NHM_BACKGROUND (DIG free run, no pause)."""
    if include_tx != ccx.nhm_include_txon or include_cca != ccx.nhm_include_cca \
            or divi_opt != ccx.nhm_divider_opt:
        set_bb(t, R_0x994, 0xF00, BIT_2_BYTE(divi_opt, include_tx, include_cca, 1))
        ccx.nhm_include_txon = include_tx
        ccx.nhm_include_cca = include_cca
        ccx.nhm_divider_opt = divi_opt
    if period != ccx.nhm_period:
        set_bb(t, R_0x990, MASKHWORD, period)
        ccx.nhm_period = period
    nhm_th = [0] * NHM_TH_NUM
    igi = phydm_nhm_th_update_chk(t, ccx, nhm_th)
    if igi is not None:
        ccx.nhm_igi = igi
        ccx.nhm_th = nhm_th
        phydm_nhm_set_th_reg(t, ccx)


def phydm_nhm_mntr_set(t, ccx: ccx_info, mntr_time: int) -> bool:
    """phydm_ccx.c:1352-1380 with the nhm_para of phydm_nhm_mntr_chk (phydm_ccx.c:1549-1555)."""
    if not phydm_nhm_racing_ctrl(t, ccx, NHM_LV_1):
        return False
    if mntr_time >= 262:
        nhm_time = NHM_PERIOD_MAX
    else:
        nhm_time = mntr_time * MS_TO_4US_RATIO
    phydm_nhm_set(t, ccx, NHM_EXCLUDE_TXON, NHM_EXCLUDE_CCA, NHM_CNT_ALL, nhm_time)
    return True


def phydm_nhm_mntr_chk(t, ccx: ccx_info, monitor_time: int) -> bool:
    """phydm_ccx.c:1505-1567. nhm_manual_ctrl is set only from the debug shell, and nhm_app is always
    NHM_BACKGROUND, so neither early return fires."""
    phydm_nhm_get_result(t, ccx)
    return phydm_nhm_mntr_set(t, ccx, monitor_time)


def phydm_nhm_init(t, ccx: ccx_info) -> None:
    ccx.nhm_igi = 0xFF
    ccx.nhm_ongoing = False
    ccx.nhm_set_lv = NHM_RELEASE
    igi = phydm_nhm_th_update_chk(t, ccx, ccx.nhm_th)
    if igi is not None:
        ccx.nhm_igi = igi
        phydm_nhm_set_th_reg(t, ccx)
    ccx.nhm_period = 0
    ccx.nhm_include_cca = NHM_CCA_INIT
    ccx.nhm_include_txon = NHM_TXON_INIT
    ccx.nhm_divider_opt = NHM_CNT_INIT


def phydm_clm_racing_release(ccx: ccx_info) -> None:
    ccx.clm_ongoing = False
    ccx.clm_set_lv = CLM_RELEASE


def phydm_clm_racing_ctrl(t, ccx: ccx_info, clm_lv: int) -> bool:
    if ccx.clm_ongoing:
        if clm_lv <= ccx.clm_set_lv:
            return False
        phydm_ccx_hw_restart(t)
        ccx.clm_ongoing = False
    ccx.clm_set_lv = clm_lv
    return True


def phydm_clm_setting(t, ccx: ccx_info, clm_period: int) -> None:
    if ccx.clm_period != clm_period:
        set_bb(t, R_0x990, MASKLWORD, clm_period)
        ccx.clm_period = clm_period


def phydm_clm_trigger(t, ccx: ccx_info) -> None:
    set_bb(t, R_0x994, 1 << 0, 0x0)
    set_bb(t, R_0x994, 1 << 0, 0x1)
    ccx.clm_ongoing = True


def phydm_clm_check_rdy(t) -> bool:
    return bool(query_bb(t, R_0xfa4, 1 << 16))


def phydm_clm_get_result(t, ccx: ccx_info) -> None:
    """phydm_ccx.c:1960-2001, 11AC arm. clm_result feeds only phydm_clm_get_utility (ACS and 11k reports), so it
    is read and dropped."""
    set_bb(t, R_0x994, 1 << 0, 0x0)
    if not phydm_clm_check_rdy(t):
        phydm_clm_racing_release(ccx)
        return
    query_bb(t, R_0xfa4, MASKLWORD)
    phydm_clm_racing_release(ccx)


def phydm_clm_mntr_set(t, ccx: ccx_info, mntr_time: int) -> bool:
    """phydm_ccx.c:2034-2063 with the clm_para of phydm_clm_mntr_chk (phydm_ccx.c:2089-2091)."""
    if not phydm_clm_racing_ctrl(t, ccx, CLM_LV_1):
        return False
    if mntr_time >= 262:
        clm_period = CLM_PERIOD_MAX
    else:
        clm_period = mntr_time * MS_TO_4US_RATIO
    phydm_clm_setting(t, ccx, clm_period)
    return True


def phydm_clm_mntr_chk(t, ccx: ccx_info, monitor_time: int) -> bool:
    """phydm_ccx.c:2065-2111, CLM_DRIVER_MNTR (phydm_clm_init; only the debug shell changes it). clm_manual_ctrl
    is debug-only and clm_app is always CLM_BACKGROUND, so neither early return fires."""
    phydm_clm_get_result(t, ccx)
    return phydm_clm_mntr_set(t, ccx, monitor_time)


def phydm_clm_init(t, ccx: ccx_info) -> None:
    ccx.clm_ongoing = False
    ccx.clm_period = 0
    phydm_clm_setting(t, ccx, 65535)


def phydm_env_mntr_watchdog(t, ccx: ccx_info) -> None:
    """phydm_ccx.c:2338-2370; ODM_BB_ENV_MONITOR is set for the 8821 (phydm.c:818-831), FAHM_SUPPORT is not
    (phydm_features_ce.h:42-44)."""
    nhm_chk_ok = phydm_nhm_mntr_chk(t, ccx, 262)
    clm_chk_ok = phydm_clm_mntr_chk(t, ccx, 262)
    if nhm_chk_ok:
        phydm_nhm_trigger(t, ccx)
    if clm_chk_ok:
        phydm_clm_trigger(t, ccx)


def phydm_env_monitor_init(t, ccx: ccx_info) -> None:
    phydm_ccx_hw_restart(t)
    phydm_nhm_init(t, ccx)
    phydm_clm_init(t, ccx)


def _lna_setting(t, *, enable: bool) -> None:
    """[SRC] halrf_rf_lna_setting_8821a — RX-gain (LNA) page commit via RF-SIPI.

    Opens the RF gain page (RF 0xEF[19]), selects Rx mode, then writes the LNA
    on/off row (RF 0x32 = 0xfb0bb enable / 0xfb09b disable), and closes the page.
    The DISABLE/ENABLE pair brackets the EDCCA PSD search (the search drops the LNA
    to measure the noise floor, then restores it).
    """
    set_rf_reg(t, RF_PATH_A, 0xEF, 0x80000, 0x1)                 # open gain page
    set_rf_reg(t, RF_PATH_A, 0x30, RFREG_WRITE_MASK, 0x18000)    # select Rx mode
    set_rf_reg(t, RF_PATH_A, 0x31, RFREG_WRITE_MASK, 0x0002F)
    set_rf_reg(t, RF_PATH_A, 0x32, RFREG_WRITE_MASK, 0xFB0BB if enable else 0xFB09B)
    set_rf_reg(t, RF_PATH_A, 0xEF, 0x80000, 0x0)                 # close gain page


R_0x440 = 0x0440                   # phydm_regtable.h:523


@dataclass
class ra_table:
    """The ra_table (dm->dm_ra_table) fields phydm_rrsr_mask uses, phydm_rainfo.h:202-204."""
    rrsr_val_init: int = 0
    rrsr_val_curr: int = 0
    dynamic_rrsr_en: bool = False


def phydm_ra_info_init(t, ra_tab: ra_table) -> None:
    """phydm_rainfo.c:2033-2066; the other fields and the ARFR/RA-mask inits do no I/O on the 8821A."""
    ra_tab.rrsr_val_init = t.read32(R_0x440)
    ra_tab.dynamic_rrsr_en = False


def phydm_rrsr_mask(t, ra_tab: ra_table) -> None:
    """phydm_rainfo.c:1934-1950, phydm_masked_rrsr_set_register (:1922-1931) inline; monitor mode is never
    linked (phydm.c:450), so the linked arm (:1952-1994) is unported."""
    if not ra_tab.dynamic_rrsr_en:
        return
    if ra_tab.rrsr_val_curr == ra_tab.rrsr_val_init:
        return
    ra_tab.rrsr_val_curr = ra_tab.rrsr_val_init
    set_bb(t, R_0x440, 0xFFFFF, ra_tab.rrsr_val_init)


def phydm_psd_init(t) -> None:
    """phydm_psd.c:431-479: phydm_psd_para_setting(dm, 1, 2, 3, 128, 0, 0, 7, 0), 11AC branch (:409-414)."""
    i_q_setting = 3
    hw_avg_time = 2
    fft_smp_point_idx = 0      # fft_smp_point 128, phydm_psd.c:375-376
    ant_sel = 0
    psd_input = 0
    set_bb(t, 0x0910, (1 << 11) | (1 << 10), i_q_setting)
    set_bb(t, 0x0910, (1 << 13) | (1 << 12), hw_avg_time)
    set_bb(t, 0x0910, (1 << 15) | (1 << 14), fft_smp_point_idx)
    set_bb(t, 0x0910, (1 << 17) | (1 << 16), ant_sel)
    set_bb(t, 0x0910, 1 << 23, psd_input)


# ---------------------------------------------------------------------------
# EDCCA lower-bound search — 8821a (ODM_IC_PWDB_EDCCA), LIVE-ONLY (reads PSD 0xFA0)
# ---------------------------------------------------------------------------

# phydm_search_pwdb_lower_bound parameters [SRC] adaptivity.c:237 + adaptivity.h.
_TH_L2H_INI = -17          # phydm_set_l2h_th_ini, ODM_RTL8821 | ODM_RTL8812
_TH_EDCCA_HL_DIFF = 7      # phydm_adaptivity_init default
_IGI_BASE = 0x32
_IGI_TARGET_DC = 0x32
_ADAPT_DC_BACKOFF = 2      # ADAPT_DC_BACKOFF for ODM_CE
_RESEARCH_IGI_UB = 0x26    # phydm_re_search_condition bound
_ADAPTIVITY_DBG_PORT = 0x209   # adaptivity_dbg_port, ODM_IC_11AC_SERIES


def _set_edcca_threshold(t, h2l: int, l2h: int) -> None:
    """[SRC] phydm_set_edcca_threshold (11AC) — 0x8A4 byte0 = L2H, byte1 = H2L."""
    set_bb(t, 0x08A4, 0x000000FF, l2h & 0xFF)
    set_bb(t, 0x08A4, 0x0000FF00, h2l & 0xFF)


@dataclass
class phydm_adaptivity_struct:
    """The phydm_adaptivity.h fields the EDCCA search sets; zeroed as phydm_adaptivity_init (:736-738)."""
    adapt_igi_up: int = 0
    h2l_lb: int = 0
    l2h_lb: int = 0


def phydm_set_bb_dbg_port(t, debug_port: int) -> None:
    """phydm_debug.c:132-155, 11AC; no clock-enable write (8821A is not ODM_IC_11AC_2_SERIES)."""
    set_bb(t, 0x08FC, 0xFFFFFFFF, debug_port)


def phydm_get_bb_dbg_port_val(t) -> int:
    return t.read32(0x0FA0)


def phydm_release_bb_dbg_port(t) -> None:
    """phydm_debug.c:157-166: phydm_bb_dbg_port_header_sel(dm, 0)."""
    set_bb(t, 0x08F8, 0x03C00000, 0)


def _search_pwdb_lower_bound(t, adaptivity: phydm_adaptivity_struct) -> None:
    """phydm_adaptivity.c:237-310. Reads the live debug port, so the replay never runs it."""
    _lna_setting(t, enable=False)
    igi = _IGI_BASE + 30 + _TH_L2H_INI - _TH_EDCCA_HL_DIFF
    th_l2h = min(_TH_L2H_INI + (_IGI_TARGET_DC - igi), 10)
    th_h2l = th_l2h - _TH_EDCCA_HL_DIFF
    _set_edcca_threshold(t, th_h2l, th_l2h)
    time.sleep(0.030)

    is_adjust = True
    while is_adjust:
        phydm_set_bb_dbg_port(t, 0x0)
        reg_value32 = phydm_get_bb_dbg_port_val(t)
        try_count = 0
        while (reg_value32 & (1 << 3)) and try_count < 3:
            time.sleep(0.003)
            try_count += 1
            reg_value32 = phydm_get_bb_dbg_port_val(t)
        phydm_release_bb_dbg_port(t)

        tx_edcca1 = 0
        for _ in range(20):
            phydm_set_bb_dbg_port(t, _ADAPTIVITY_DBG_PORT)
            value32 = phydm_get_bb_dbg_port_val(t)
            phydm_release_bb_dbg_port(t)
            if value32 & (1 << 29):
                tx_edcca1 += 1
        if tx_edcca1 > 1:
            igi -= 1
            th_l2h = min(th_l2h + 1, 10)
            th_h2l = th_l2h - _TH_EDCCA_HL_DIFF
            _set_edcca_threshold(t, th_h2l, th_l2h)
            if th_l2h == 10:
                is_adjust = False
        else:
            is_adjust = False

    adaptivity.adapt_igi_up = igi - _ADAPT_DC_BACKOFF
    adaptivity.h2l_lb = th_h2l + _ADAPT_DC_BACKOFF
    adaptivity.l2h_lb = th_l2h + _ADAPT_DC_BACKOFF

    _lna_setting(t, enable=True)
    _set_edcca_threshold(t, 0x7F, 0x7F)        # resume to the no-link state


def _mac_edcca_state(t) -> None:
    """[SRC] phydm_mac_edcca_state(DONT_IGNORE) — don't ignore EDCCA, enable countdown."""
    set_bb(t, 0x0520, 1 << 15, 0)
    set_bb(t, 0x0524, 1 << 11, 1)


def _adaptivity_init(t, adaptivity: phydm_adaptivity_struct) -> None:
    """phydm_adaptivity.c:736-738, 766-774 (ODM_IC_PWDB_EDCCA path)."""
    adaptivity.adapt_igi_up = 0
    adaptivity.h2l_lb = 0
    adaptivity.l2h_lb = 0
    _search_pwdb_lower_bound(t, adaptivity)
    if adaptivity.adapt_igi_up + _ADAPT_DC_BACKOFF <= _RESEARCH_IGI_UB:   # phydm_re_search_condition
        _search_pwdb_lower_bound(t, adaptivity)
    _mac_edcca_state(t)


EDCCA_HL_DIFF_NORMAL = 8   # phydm_adaptivity.h:35


def phydm_edcca_thre_calc(t, adaptivity: phydm_adaptivity_struct, dig_t: phydm_dig_struct) -> None:
    """phydm_adaptivity.c:535-597, ODM_IC_PWDB_EDCCA arm in PHYDM_EDCCA_NORMAL_MODE: edcca_mode is
    adaptivity_en (hal_dm.c:440), 0 in this build (Makefile:106, 1195-1196)."""
    igi = dig_t.cur_ig_value
    th_l2h = 70 - igi
    th_h2l = th_l2h - EDCCA_HL_DIFF_NORMAL
    if th_h2l < adaptivity.h2l_lb:
        th_h2l = adaptivity.h2l_lb
    if th_l2h < adaptivity.l2h_lb:
        th_l2h = adaptivity.l2h_lb
    _set_edcca_threshold(t, th_h2l, th_l2h)


def phydm_adaptivity(t, adaptivity: phydm_adaptivity_struct, dig_t: phydm_dig_struct) -> None:
    """phydm_adaptivity.c:794-844; phydm_edcca_abort (:474-503) passes: ODM_BB_ADAPTIVITY is in the
    8821 supportability (phydm.c:1115-1128) and never paused."""
    phydm_edcca_thre_calc(t, adaptivity, dig_t)


# halrf.h:428-443
HAL_RF_TX_PWR_TRACK = 1 << 0
HAL_RF_IQK = 1 << 1
HAL_RF_LCK = 1 << 2
RF_T_METER_NEW = 0x42              # phydm_reg.h:46
OFDM_TABLE_SIZE = 43               # halrf_powertracking_ce.h:31
CCK_TABLE_SIZE = 33                # halrf_powertracking_ce.h:32
TXSCALE_TABLE_SIZE = 37            # halrf_powertracking_ce.h:34
TXPWR_TRACK_TABLE_SIZE = 30        # halrf_powertracking_ce.h:40
DELTA_SWINGIDX_SIZE = 30           # halrf_powertracking_ce.h:41
BAND_NUM = 4                       # halrf_powertracking_ce.h:43
AVG_THERMAL_NUM = 8                # halrf_powertracking_ce.h:45
MAX_RF_PATH = 4                    # hal_pg.h:955
IQK_THRESHOLD = 8                  # halrf.h:405
AVG_THERMAL_NUM_8812A = 4          # halrf_8812a_ce.h:23
RF_T_METER_8812A = 0x42            # halrf_8812a_ce.h:24
MAX_PATH_NUM_8821A = 1             # phydm_pre_define.h:65
REG_A_TX_SCALE_JAGUAR = 0x0C1C     # rA_TxScale_Jaguar, Hal8812PhyReg.h:117
# phy_get_tx_bb_swing_8812a out -> the bb_swing_diff (dB) each of its arms sets with it, rtl8812a_phycfg.c:893-1001
BB_SWING_DIFF = {0x200: 0, 0x16A: -3, 0x101: -6, 0x0B6: -9}
# ieee80211.h:849-903, enum MGN_RATE
MGN_1M = 0x02
MGN_2M = 0x04
MGN_5_5M = 0x0B
MGN_6M = 0x0C
MGN_11M = 0x16
MGN_48M = 0x60
MGN_54M = 0x6C
MGN_MCS32 = 0x7F
MGN_MCS0 = MGN_MCS32 + 1
MGN_MCS2 = MGN_MCS0 + 2
MGN_MCS3 = MGN_MCS0 + 3
MGN_MCS4 = MGN_MCS0 + 4
MGN_MCS5 = MGN_MCS0 + 5
MGN_MCS7 = MGN_MCS0 + 7
MGN_VHT1SS_MCS0 = MGN_MCS0 + 32
MGN_VHT1SS_MCS2 = MGN_VHT1SS_MCS0 + 2
MGN_VHT1SS_MCS3 = MGN_VHT1SS_MCS0 + 3
MGN_VHT1SS_MCS4 = MGN_VHT1SS_MCS0 + 4
MGN_VHT1SS_MCS5 = MGN_VHT1SS_MCS0 + 5
MGN_VHT1SS_MCS6 = MGN_VHT1SS_MCS0 + 6
MGN_VHT1SS_MCS7 = MGN_VHT1SS_MCS0 + 7
MGN_VHT1SS_MCS8 = MGN_VHT1SS_MCS0 + 8
MGN_VHT1SS_MCS9 = MGN_VHT1SS_MCS0 + 9
IEEE80211_CCK_RATE_1MB = 0x02      # ieee80211.h:793
IEEE80211_OFDM_RATE_6MB = 0x0C     # ieee80211.h:798


@dataclass
class _hal_rf_:
    """The _hal_rf_ (dm->rf_table) fields the 8821A reads, halrf.h:552."""
    rf_supportability: int = 0
    eeprom_thermal: int = 0
    p_rate_index: int = 0


@dataclass
class txpwrtrack_cfg:
    """The txpwrtrack_cfg fields the 8821A sets, halphyrf_ce.h:81-93; its callbacks are called directly."""
    swing_table_size_cck: int = 0
    swing_table_size_ofdm: int = 0
    threshold_iqk: int = 0
    average_thermal_num: int = 0
    rf_path_count: int = 0
    thermal_reg_addr: int = 0


@dataclass
class dm_rf_calibration_struct:
    """The dm_rf_calibration_struct (dm->rf_calibrate_info) fields the 8821A uses, halrf_powertracking_ce.h:92."""
    tx_powercount: int = 0
    is_txpowertracking_init: bool = False
    txpowertrack_control: int = 0
    tm_trigger: int = 0
    thermal_value: int = 0
    thermal_value_lck: int = 0
    thermal_value_delta: int = 0
    thermal_value_avg: list[int] = field(default_factory=lambda: [0] * AVG_THERMAL_NUM)
    thermal_value_avg_index: int = 0
    txpowertracking_callback_cnt: int = 0
    power_index_offset: list[int] = field(default_factory=lambda: [0] * MAX_RF_PATH)
    delta_power_index: list[int] = field(default_factory=lambda: [0] * MAX_RF_PATH)
    delta_power_index_last: list[int] = field(default_factory=lambda: [0] * MAX_RF_PATH)
    absolute_ofdm_swing_idx: list[int] = field(default_factory=lambda: [0] * MAX_RF_PATH)
    bb_swing_diff_2g: int = 0
    bb_swing_diff_5g: int = 0
    default_bb_swing_index_flag: bool = False
    default_ofdm_index: int = 0
    default_cck_index: int = 0
    remnant_ofdm_swing_idx: list[int] = field(default_factory=lambda: [0] * MAX_RF_PATH)
    remnant_cck_swing_idx: int = 0
    modify_tx_agc_flag_path_a: bool = False
    delta_swing_table_idx_2g_cck_a_p: list[int] = field(default_factory=lambda: [0] * DELTA_SWINGIDX_SIZE)
    delta_swing_table_idx_2g_cck_a_n: list[int] = field(default_factory=lambda: [0] * DELTA_SWINGIDX_SIZE)
    delta_swing_table_idx_2g_cck_b_p: list[int] = field(default_factory=lambda: [0] * DELTA_SWINGIDX_SIZE)
    delta_swing_table_idx_2g_cck_b_n: list[int] = field(default_factory=lambda: [0] * DELTA_SWINGIDX_SIZE)
    delta_swing_table_idx_2ga_p: list[int] = field(default_factory=lambda: [0] * DELTA_SWINGIDX_SIZE)
    delta_swing_table_idx_2ga_n: list[int] = field(default_factory=lambda: [0] * DELTA_SWINGIDX_SIZE)
    delta_swing_table_idx_2gb_p: list[int] = field(default_factory=lambda: [0] * DELTA_SWINGIDX_SIZE)
    delta_swing_table_idx_2gb_n: list[int] = field(default_factory=lambda: [0] * DELTA_SWINGIDX_SIZE)
    delta_swing_table_idx_5ga_p: list[list[int]] = field(
        default_factory=lambda: [[0] * DELTA_SWINGIDX_SIZE for _ in range(BAND_NUM)])
    delta_swing_table_idx_5ga_n: list[list[int]] = field(
        default_factory=lambda: [[0] * DELTA_SWINGIDX_SIZE for _ in range(BAND_NUM)])
    delta_swing_table_idx_5gb_p: list[list[int]] = field(
        default_factory=lambda: [[0] * DELTA_SWINGIDX_SIZE for _ in range(BAND_NUM)])
    delta_swing_table_idx_5gb_n: list[list[int]] = field(
        default_factory=lambda: [[0] * DELTA_SWINGIDX_SIZE for _ in range(BAND_NUM)])


def halrf_supportability_init(rf: _hal_rf_) -> None:
    """halrf.c:1232-1400, default arm; halrf_set_rfsupportability (halrf.c:2254-2269) reaches it with
    mp_mode 0 and rtw_halrf_ability 0xffffffff (os_intfs.c:913)."""
    rf.rf_supportability = HAL_RF_TX_PWR_TRACK | HAL_RF_IQK | HAL_RF_LCK


def get_swing_index(cali_info: dm_rf_calibration_struct, bb_swing_2g: tuple[int, int]) -> int:
    """halrf_powertracking_ce.c:595-638, the 8812A/8821A arm; phy_get_tx_bb_swing_8812a(current_band_type
    BAND_ON_2_4G, RF_PATH_A) also sets bb_swing_diff_2g."""
    bb_swing = bb_swing_2g[RF_PATH_A]
    cali_info.bb_swing_diff_2g = BB_SWING_DIFF[bb_swing]
    i = 0
    while i < TXSCALE_TABLE_SIZE:
        if bb_swing == tx_scaling_table_jaguar[i]:
            break
        i += 1
    return i


def odm_txpowertracking_thermal_meter_init(rf: _hal_rf_, cali_info: dm_rf_calibration_struct,
                                           bb_swing_2g: tuple[int, int]) -> None:
    """halrf_powertracking_ce.c:684-789, ODM_RTL8821 arms, mp_mode 0."""
    swing_idx = get_swing_index(cali_info, bb_swing_2g)
    cckswing_idx = 0   # get_cck_swing_index (halrf_powertracking_ce.c:640-666) has no ODM_RTL8821 arm
    cali_info.tx_powercount = 0
    cali_info.is_txpowertracking_init = False
    cali_info.txpowertrack_control = 1
    cali_info.thermal_value = rf.eeprom_thermal
    cali_info.thermal_value_lck = rf.eeprom_thermal
    if not cali_info.default_bb_swing_index_flag:
        if swing_idx >= OFDM_TABLE_SIZE:
            cali_info.default_ofdm_index = 30
        else:
            cali_info.default_ofdm_index = swing_idx
        if cckswing_idx >= CCK_TABLE_SIZE:
            cali_info.default_cck_index = 20
        else:
            cali_info.default_cck_index = cckswing_idx
        cali_info.default_bb_swing_index_flag = True
    for p in range(RF_PATH_A, MAX_RF_PATH):
        cali_info.delta_power_index[p] = 0
        cali_info.delta_power_index_last[p] = 0
        cali_info.power_index_offset[p] = 0
    cali_info.tm_trigger = 0


def odm_clear_txpowertracking_state(rf: _hal_rf_, cali_info: dm_rf_calibration_struct) -> None:
    """halphyrf_ce.c:134-169."""
    for p in range(RF_PATH_A, MAX_RF_PATH):
        cali_info.power_index_offset[p] = 0
        cali_info.delta_power_index[p] = 0
        cali_info.delta_power_index_last[p] = 0
        cali_info.absolute_ofdm_swing_idx[p] = 0
        cali_info.remnant_ofdm_swing_idx[p] = 0
    cali_info.modify_tx_agc_flag_path_a = False
    cali_info.remnant_cck_swing_idx = 0
    cali_info.thermal_value = rf.eeprom_thermal


def phydm_rf_init(rf: _hal_rf_, cali_info: dm_rf_calibration_struct, bb_swing_2g: tuple[int, int]) -> None:
    """halphyrf_ce.c:1152-1160."""
    odm_txpowertracking_thermal_meter_init(rf, cali_info, bb_swing_2g)
    odm_clear_txpowertracking_state(rf, cali_info)


def init_hal_dm(t, adaptivity: phydm_adaptivity_struct, dig_t: phydm_dig_struct,
                cckpd_t: phydm_cckpd_struct, ccx: ccx_info, ra_tab: ra_table, rf: _hal_rf_,
                cali_info: dm_rf_calibration_struct, bb_swing_2g: tuple[int, int], search_edcca: bool = True) -> None:
    """rtl8812_InitHalDm. ``search_edcca=False`` skips the live EDCCA search (verify_pcap)."""
    _init_gpio(t)
    # halrf_init (halrf.c:2290-2317, phydm.c:1795): only the supportability applies to the 8821A.
    halrf_supportability_init(rf)
    _common_info_self_init(t)
    _dig_init(t, dig_t)
    phydm_cck_pd_init(t, cckpd_t)
    phydm_env_monitor_init(t, ccx)
    if search_edcca:
        _adaptivity_init(t, adaptivity)
    phydm_ra_info_init(t, ra_tab)
    # phydm_rssi_monitor_init, phydm_cfo_tracking_init (phydm.c:1815-1816): no I/O on the 8821A.
    phydm_rf_init(rf, cali_info, bb_swing_2g)
    phydm_psd_init(t)


# ---------------------------------------------------------------------------
# Runtime DIG watchdog (phydm_dig, no-link single-path) — the long-session payoff
# ---------------------------------------------------------------------------

# phydm_regdefine11ac.h
ODM_REG_BB_RX_PATH_11AC = 0x0808
ODM_REG_CCK_FA_11AC = 0x0A5C
ODM_REG_CCK_CRC32_CNT_11AC = 0x0F04
ODM_REG_CCK_CCA_CNT_11AC = 0x0F08
ODM_REG_VHT_CRC32_CNT_11AC = 0x0F0C
ODM_REG_HT_CRC32_CNT_11AC = 0x0F10
ODM_REG_OFDM_CRC32_CNT_11AC = 0x0F14
ODM_REG_OFDM_FA_TYPE1_11AC = 0x0FCC
ODM_REG_OFDM_FA_TYPE2_11AC = 0x0FD0
ODM_REG_OFDM_FA_TYPE3_11AC = 0x0FBC
ODM_REG_OFDM_FA_TYPE4_11AC = 0x0FC0
ODM_REG_OFDM_FA_TYPE5_11AC = 0x0FC4
ODM_REG_OFDM_FA_TYPE6_11AC = 0x0FC8
R_0xb04 = 0x0B04                   # phydm_regtable.h:764

# phydm_pre_define.h:227-312
ODM_RATE6M = 0x04
ODM_RATE54M = 0x0B
ODM_RATEMCS0 = 0x0C
ODM_RATEMCS31 = 0x2B
ODM_RATEVHTSS1MCS0 = 0x2C
ODM_RATEVHTSS1MCS9 = 0x35
ODM_RATEVHTSS2MCS9 = 0x3F
ODM_RATEVHTSS3MCS9 = 0x49
ODM_RATEVHTSS4MCS9 = 0x53
# phydm_pre_define.h:315-324 enum phydm_legacy_spec_rate, 6M..54M
legacy_spec_rate_t = (0xB, 0xF, 0xA, 0xE, 0x9, 0xD, 0x8, 0xC)

# No-link (always-monitor) DIG parameters [SRC] phydm_dig.c:
#   fa_th  = {2000, 4000, 5000}  phydm_fa_threshold_check (!linked, !dfs)
#   step   = {+2, +1, -2}        phydm_new_igi_by_fa (!linked)
#   bounds = [0x1c, 0x2a]        rx_gain_range_{min,max} no-link
_FA_TH = (2000, 4000, 5000)
_IGI_MIN = 0x1C
_IGI_MAX = 0x2A
WATCHDOG_PERIOD_S = 2.0        # kernel DIG-watchdog cadence


class DigTick(NamedTuple):
    """One tick's IGI and FA counts, for the driver's debug log."""
    igi: int
    fa_cnt: int
    ofdm_fa: int
    cck_fa: int


@dataclass
class phydm_fa_struct:
    """The phydm_fa_struct (dm->false_alm_cnt) fields the watchdog uses; kept across ticks."""
    cnt_ofdm_fail: int = 0
    cnt_cck_fail: int = 0
    cnt_ofdm_cca: int = 0
    cnt_cck_cca: int = 0
    cnt_all: int = 0
    cnt_cca_all: int = 0
    ofdm2_rate_idx: int = 0
    ht2_rate_idx: int = 0
    vht2_rate_idx: int = 0


def phydm_fa_cnt_statistics_ac(t, fa_t: phydm_fa_struct) -> None:
    # The FA-type and CRC32 counts feed only PHYDM debug output and phydm_cmn_info_query.
    t.read32(ODM_REG_OFDM_FA_TYPE1_11AC)
    t.read32(ODM_REG_OFDM_FA_TYPE2_11AC)
    t.read32(ODM_REG_OFDM_FA_TYPE3_11AC)
    t.read32(ODM_REG_OFDM_FA_TYPE4_11AC)
    t.read32(ODM_REG_OFDM_FA_TYPE5_11AC)
    t.read32(ODM_REG_OFDM_FA_TYPE6_11AC)
    fa_t.cnt_ofdm_fail = query_bb(t, 0x0F48, 0xFFFF)
    fa_t.cnt_cck_fail = query_bb(t, ODM_REG_CCK_FA_11AC, 0xFFFF)
    ret_value = t.read32(ODM_REG_CCK_CCA_CNT_11AC)
    fa_t.cnt_ofdm_cca = (ret_value & 0xFFFF0000) >> 16
    fa_t.cnt_cck_cca = ret_value & 0xFFFF
    t.read32(ODM_REG_CCK_CRC32_CNT_11AC)
    t.read32(ODM_REG_OFDM_CRC32_CNT_11AC)
    t.read32(0x0F1C)
    t.read32(ODM_REG_HT_CRC32_CNT_11AC)
    t.read32(0x0F18)
    t.read32(ODM_REG_VHT_CRC32_CNT_11AC)
    t.read32(0x0F54)
    cck_enable = query_bb(t, ODM_REG_BB_RX_PATH_11AC, 1 << 28)
    if cck_enable:
        fa_t.cnt_all = fa_t.cnt_ofdm_fail + fa_t.cnt_cck_fail
        fa_t.cnt_cca_all = fa_t.cnt_cck_cca + fa_t.cnt_ofdm_cca
    else:
        fa_t.cnt_all = fa_t.cnt_ofdm_fail
        fa_t.cnt_cca_all = fa_t.cnt_ofdm_cca


def _reset_fa_cnt(t) -> None:
    """phydm_false_alarm_counter_reg_reset, 11AC: OFDM FA, CCK FA and CCA counter reset pulses."""
    set_bb(t, 0x09A4, 1 << 17, 1)   # OFDM FA reset
    set_bb(t, 0x09A4, 1 << 17, 0)
    set_bb(t, 0x0A2C, 1 << 15, 0)   # CCK FA reset
    set_bb(t, 0x0A2C, 1 << 15, 1)
    set_bb(t, 0x0B58, 1 << 0, 1)    # page-F CCA-counter reset
    set_bb(t, 0x0B58, 1 << 0, 0)


def _new_igi_by_fa(igi: int, fa_cnt: int) -> int:
    """[SRC] phydm_new_igi_by_fa with the not-linked step {+2, +1, -2}."""
    if fa_cnt > _FA_TH[2]:
        return igi + 2
    if fa_cnt > _FA_TH[1]:
        return igi + 1
    if fa_cnt < _FA_TH[0]:
        return igi - 2
    return igi


def odm_dynamic_try_state_agg_8821a(t, rssi_min: int) -> None:
    if rssi_min > 25:
        t.write8(REG_RA_TRY_RATE_AGG_LMT, 0x02)
    elif rssi_min < 20:
        t.write8(REG_RA_TRY_RATE_AGG_LMT, 0x00)


def odm_dynamic_packet_detection_th_8821a(t, rssi_min: int) -> None:
    if rssi_min <= 25:
        set_bb(t, REG_PWED_TH_JAGUAR, 0x1FF0, 0x11A)
        set_bb(t, REG_BW_INDICATION_JAGUAR, 1 << 26, 1)
    elif rssi_min >= 30:
        set_bb(t, REG_PWED_TH_JAGUAR, 0x1FF0, 0xEC)
        set_bb(t, REG_BW_INDICATION_JAGUAR, 1 << 26, 0)


def phydm_hw_setting(t) -> None:
    """phydm.c:547-551 -> odm_hw_setting_8821a (phydm_rtl8821a.c:93-97)."""
    # phydm_rssi_monitor_init zeroes rssi_min (phydm_rssi_monitor.c:186); no link never updates it (:122).
    rssi_min = 0
    odm_dynamic_try_state_agg_8821a(t, rssi_min)
    odm_dynamic_packet_detection_th_8821a(t, rssi_min)


def phydm_get_edcca_report(t) -> int:
    """phydm_dig.c:1833-1853, 11AC arm."""
    phydm_set_bb_dbg_port(t, _ADAPTIVITY_DBG_PORT)
    val = (phydm_get_bb_dbg_port_val(t) & (1 << 29)) >> 29
    phydm_release_bb_dbg_port(t)
    return val


def phydm_get_dbg_port_info(t) -> None:
    """phydm_dig.c:1855-1874. dbg_port0 and edcca_flag feed only PHYDM debug output and
    phydm_cmn_info_query (phydm.c:3053, 3062)."""
    phydm_set_bb_dbg_port(t, 0x0)
    phydm_get_bb_dbg_port_val(t)
    phydm_release_bb_dbg_port(t)
    phydm_get_edcca_report(t)


def phydm_is_vht_rate(rate: int) -> bool:
    return (rate & 0x7F) >= ODM_RATEVHTSS1MCS0


def phydm_is_ht_rate(rate: int) -> bool:
    return ODM_RATEMCS0 <= (rate & 0x7F) <= ODM_RATEMCS31


def phydm_is_ofdm_rate(rate: int) -> bool:
    return ODM_RATE6M <= (rate & 0x7F) <= ODM_RATE54M


def phydm_legacy_rate_2_spec_rate(rate: int) -> int:
    rate_idx = 0
    if ODM_RATE6M <= rate <= ODM_RATE54M:
        rate_idx = rate - ODM_RATE6M
    return legacy_spec_rate_t[rate_idx]


def phydm_rate_2_rate_digit(rate: int) -> int:
    legacy_table = (1, 2, 5, 11, 6, 9, 12, 18, 24, 36, 48, 54)
    rate_idx = rate & 0x7F
    rate_digit = 0
    if rate_idx >= ODM_RATEVHTSS1MCS0:
        rate_digit = (rate_idx - ODM_RATEVHTSS1MCS0) % 10
    elif rate_idx >= ODM_RATEMCS0:
        rate_digit = rate_idx - ODM_RATEMCS0
    elif rate_idx <= ODM_RATE54M:
        rate_digit = legacy_table[rate_idx]
    return rate_digit


def phydm_rate_to_num_ss(data_rate: int) -> int:
    num_ss = 1
    if data_rate <= ODM_RATE54M:
        num_ss = 1
    elif data_rate <= ODM_RATEMCS31:
        num_ss = ((data_rate - ODM_RATEMCS0) >> 3) + 1
    elif data_rate <= ODM_RATEVHTSS1MCS9:
        num_ss = 1
    elif data_rate <= ODM_RATEVHTSS2MCS9:
        num_ss = 2
    elif data_rate <= ODM_RATEVHTSS3MCS9:
        num_ss = 3
    elif data_rate <= ODM_RATEVHTSS4MCS9:
        num_ss = 4
    return num_ss


def phydm_set_crc32_cnt2_rate(t, fa_t: phydm_fa_struct, rate_idx: int) -> None:
    """phydm_dig.c:1876-1938, PHYDM_IC_AC arm."""
    reg_addr = R_0xb04
    ofdm_rate_bitmask = 0x0000F000
    ht_mcs_bitmask = 0x007F0000
    vht_mcs_bitmask = 0x0F000000
    vht_ss_bitmask = 0x30000000
    if phydm_is_ofdm_rate(rate_idx):
        rate = phydm_legacy_rate_2_spec_rate(rate_idx)
        set_bb(t, reg_addr, ofdm_rate_bitmask, rate)
        fa_t.ofdm2_rate_idx = rate_idx
    elif phydm_is_ht_rate(rate_idx):
        rate = phydm_rate_2_rate_digit(rate_idx)
        set_bb(t, reg_addr, ht_mcs_bitmask, rate)
        fa_t.ht2_rate_idx = rate_idx
    elif phydm_is_vht_rate(rate_idx):
        rate = phydm_rate_2_rate_digit(rate_idx)
        ss = phydm_rate_to_num_ss(rate_idx)
        set_bb(t, reg_addr, vht_mcs_bitmask, rate)
        set_bb(t, reg_addr, vht_ss_bitmask, ss - 1)
        fa_t.vht2_rate_idx = rate_idx


def phydm_false_alarm_counter_statistics(t, fa_t: phydm_fa_struct) -> None:
    """phydm_dig.c:1940-2066; the CRC32 rate selects run while their rate_idx is unset."""
    phydm_fa_cnt_statistics_ac(t, fa_t)
    phydm_get_dbg_port_info(t)
    _reset_fa_cnt(t)
    if not fa_t.ofdm2_rate_idx:
        phydm_set_crc32_cnt2_rate(t, fa_t, ODM_RATE6M)
    if not fa_t.ht2_rate_idx:
        phydm_set_crc32_cnt2_rate(t, fa_t, ODM_RATEMCS0)
    if not fa_t.vht2_rate_idx:
        phydm_set_crc32_cnt2_rate(t, fa_t, ODM_RATEVHTSS1MCS0)


def phydm_dig(t, dig_t: phydm_dig_struct, fa_cnt: int) -> int:
    """No-link DIG on path A from cur_ig_value (phydm_dig.c:1344), odm_write_dig (:513-576) inline;
    returns the IGI in force."""
    igi = dig_t.cur_ig_value
    new_igi = _new_igi_by_fa(igi, fa_cnt)
    new_igi = max(_IGI_MIN, min(_IGI_MAX, new_igi))
    if dig_t.cur_ig_value != new_igi:
        # phydm_dig.c:560-565 runs phydm_adaptivity on a rising IGI only in PHYDM_EDCCA_ADAPT_MODE (Makefile:106).
        set_bb(t, _REG_IGI, _IGI_MASK, new_igi)
        dig_t.cur_ig_value = new_igi
    return new_igi


def configure_txpower_track_8821a(config: txpwrtrack_cfg) -> None:
    """halrf_8821a_ce.c:291-304."""
    config.swing_table_size_cck = TXSCALE_TABLE_SIZE
    config.swing_table_size_ofdm = TXSCALE_TABLE_SIZE
    config.threshold_iqk = IQK_THRESHOLD
    config.average_thermal_num = AVG_THERMAL_NUM_8812A
    config.rf_path_count = MAX_PATH_NUM_8821A
    config.thermal_reg_addr = RF_T_METER_8812A


def get_delta_swing_table_8821a(rf: _hal_rf_, cali_info: dm_rf_calibration_struct,
                                channel: int) -> tuple[list[int], list[int], list[int], list[int]]:
    """halrf_8821a_ce.c:207-289 -> (up_a, down_a, up_b, down_b); mp_mode 0, no forced rate and no linked
    client select rf.p_rate_index."""
    tx_rate = rf.p_rate_index
    if 1 <= channel <= 14:
        if tx_rate in (MGN_1M, MGN_2M, MGN_5_5M, MGN_11M):   # IS_CCK_RATE
            return (cali_info.delta_swing_table_idx_2g_cck_a_p, cali_info.delta_swing_table_idx_2g_cck_a_n,
                    cali_info.delta_swing_table_idx_2g_cck_b_p, cali_info.delta_swing_table_idx_2g_cck_b_n)
        return (cali_info.delta_swing_table_idx_2ga_p, cali_info.delta_swing_table_idx_2ga_n,
                cali_info.delta_swing_table_idx_2gb_p, cali_info.delta_swing_table_idx_2gb_n)
    if 36 <= channel <= 64:
        band = 0
    elif 100 <= channel <= 144:
        band = 1
    else:
        # 149-177; the 8188E default arm (halrf_8821a_ce.c:281-286) is outside SUPPORTED_CHANNELS.
        band = 2
    return (cali_info.delta_swing_table_idx_5ga_p[band], cali_info.delta_swing_table_idx_5ga_n[band],
            cali_info.delta_swing_table_idx_5gb_p[band], cali_info.delta_swing_table_idx_5gb_n[band])


def odm_get_tracking_table(rf: _hal_rf_, cali_info: dm_rf_calibration_struct, thermal_value: int, delta: int,
                           channel: int) -> None:
    """halphyrf_ce.c:171-369; rf_path_count 1 runs only the path-A arms, the Xtal arms are other chips."""
    c = txpwrtrack_cfg()
    configure_txpower_track_8821a(c)
    up_a, down_a, _, _ = get_delta_swing_table_8821a(rf, cali_info, channel)
    for p in range(RF_PATH_A, c.rf_path_count):
        cali_info.delta_power_index_last[p] = cali_info.delta_power_index[p]
        if thermal_value > rf.eeprom_thermal:
            cali_info.delta_power_index[p] = up_a[delta]
        else:
            cali_info.delta_power_index[p] = -1 * down_a[delta]
        cali_info.absolute_ofdm_swing_idx[p] = cali_info.delta_power_index[p]


def _s8(value: int) -> int:
    return ((value + 0x80) & 0xFF) - 0x80


def odm_tx_pwr_track_set_pwr8821a(t, rf: _hal_rf_, cali_info: dm_rf_calibration_struct, rf_path: int,
                                  channel: int, tx_power: PathTxPwr, is_mp_chip: bool) -> None:
    """halrf_8821a_ce.c:46-205, MIX_MODE: the only method odm_pwrtrk_method passes the 8821."""
    pwr_tracking_limit = 26
    # mp_mode 0, forced_data_rate 0 (ForcedDataRate, hal_dm.c:471), number_linked_client 0.
    tx_rate = rf.p_rate_index
    if tx_rate != 0xFF:
        if MGN_1M <= tx_rate <= MGN_5_5M or tx_rate == MGN_11M:
            pwr_tracking_limit = 32
        elif MGN_6M <= tx_rate <= MGN_48M:
            pwr_tracking_limit = 30
        elif tx_rate == MGN_54M:
            pwr_tracking_limit = 28
        elif MGN_MCS0 <= tx_rate <= MGN_MCS2:
            pwr_tracking_limit = 34
        elif MGN_MCS3 <= tx_rate <= MGN_MCS4:
            pwr_tracking_limit = 30
        elif MGN_MCS5 <= tx_rate <= MGN_MCS7:
            pwr_tracking_limit = 28
        elif MGN_VHT1SS_MCS0 <= tx_rate <= MGN_VHT1SS_MCS2:
            pwr_tracking_limit = 34
        elif MGN_VHT1SS_MCS3 <= tx_rate <= MGN_VHT1SS_MCS4:
            pwr_tracking_limit = 30
        elif MGN_VHT1SS_MCS5 <= tx_rate <= MGN_VHT1SS_MCS6:
            pwr_tracking_limit = 28
        elif tx_rate == MGN_VHT1SS_MCS7:
            pwr_tracking_limit = 26
        elif tx_rate == MGN_VHT1SS_MCS8:
            pwr_tracking_limit = 24
        elif tx_rate == MGN_VHT1SS_MCS9:
            pwr_tracking_limit = 22
        else:
            pwr_tracking_limit = 24

    # u8 sums: a negative swing below the default index wraps past the limit.
    final_cck_swing_index = (cali_info.default_cck_index + cali_info.absolute_ofdm_swing_idx[rf_path]) & 0xFF
    final_ofdm_swing_index = (cali_info.default_ofdm_index + cali_info.absolute_ofdm_swing_idx[rf_path]) & 0xFF
    if rf_path != RF_PATH_A:
        return
    if final_ofdm_swing_index > pwr_tracking_limit:
        cali_info.remnant_cck_swing_idx = _s8(final_cck_swing_index - pwr_tracking_limit)
        cali_info.remnant_ofdm_swing_idx[rf_path] = _s8(final_ofdm_swing_index - pwr_tracking_limit)
        set_bb(t, REG_A_TX_SCALE_JAGUAR, 0xFFE00000, tx_scaling_table_jaguar[pwr_tracking_limit])
        cali_info.modify_tx_agc_flag_path_a = True
        txpower.phy_set_tx_power_level_by_path(t, channel, tx_power, is_mp_chip, cali_info)
    elif final_ofdm_swing_index <= 0:
        cali_info.remnant_cck_swing_idx = _s8(final_cck_swing_index)
        cali_info.remnant_ofdm_swing_idx[rf_path] = final_ofdm_swing_index
        set_bb(t, REG_A_TX_SCALE_JAGUAR, 0xFFE00000, tx_scaling_table_jaguar[0])
        cali_info.modify_tx_agc_flag_path_a = True
        txpower.phy_set_tx_power_level_by_path(t, channel, tx_power, is_mp_chip, cali_info)
    else:
        set_bb(t, REG_A_TX_SCALE_JAGUAR, 0xFFE00000, tx_scaling_table_jaguar[final_ofdm_swing_index])
        if cali_info.modify_tx_agc_flag_path_a:
            cali_info.remnant_cck_swing_idx = 0
            cali_info.remnant_ofdm_swing_idx[rf_path] = 0
            txpower.phy_set_tx_power_level_by_path(t, channel, tx_power, is_mp_chip, cali_info)
            cali_info.modify_tx_agc_flag_path_a = False


def odm_pwrtrk_method(t, rf: _hal_rf_, cali_info: dm_rf_calibration_struct, channel: int,
                      tx_power: PathTxPwr, is_mp_chip: bool) -> None:
    """halphyrf_ce.c:371-386, the ODM_RTL8821 MIX_MODE arm."""
    c = txpwrtrack_cfg()
    configure_txpower_track_8821a(c)
    for p in range(RF_PATH_A, c.rf_path_count):
        odm_tx_pwr_track_set_pwr8821a(t, rf, cali_info, p, channel, tx_power, is_mp_chip)


def odm_txpowertracking_callback_thermal_meter(t, rf: _hal_rf_, cali_info: dm_rf_calibration_struct,
                                               channel: int, tx_power: PathTxPwr, is_mp_chip: bool) -> None:
    """halphyrf_ce.c:407-853, ODM_RTL8821 arms."""
    c = txpwrtrack_cfg()
    configure_txpower_track_8821a(c)
    cali_info.txpowertracking_callback_cnt += 1
    cali_info.is_txpowertracking_init = True

    thermal_value = query_rf_reg(t, RF_PATH_A, c.thermal_reg_addr, 0xFC00)
    # phydm_get_thermal_offset is 0: no KFREE_FLAG_THERMAL_K_ON without CONFIG_RF_POWER_TRIM (halrf_kfree.c:3515-3524).
    thermal_value = max(0, min(63, thermal_value))
    if not cali_info.txpowertrack_control:
        return
    if rf.eeprom_thermal == 0xFF:
        return

    cali_info.thermal_value_avg[cali_info.thermal_value_avg_index] = thermal_value
    cali_info.thermal_value_avg_index += 1
    if cali_info.thermal_value_avg_index == c.average_thermal_num:
        cali_info.thermal_value_avg_index = 0
    samples = [v for v in cali_info.thermal_value_avg[:c.average_thermal_num] if v]
    if samples:
        thermal_value = sum(samples) // len(samples)
        cali_info.thermal_value_delta = thermal_value - rf.eeprom_thermal

    delta = abs(thermal_value - cali_info.thermal_value)
    delta_lck = abs(thermal_value - cali_info.thermal_value_lck)
    # is_scan_in_process and rfk_forbidden are false unlinked (hal_dm.c:1875-1898); the 8821 skips the LCK call.
    if delta_lck >= c.threshold_iqk:
        cali_info.thermal_value_lck = thermal_value

    if delta > 0 and cali_info.txpowertrack_control:
        delta = min(abs(thermal_value - rf.eeprom_thermal), TXPWR_TRACK_TABLE_SIZE - 1)
        odm_get_tracking_table(rf, cali_info, thermal_value, delta, channel)
        for p in range(RF_PATH_A, c.rf_path_count):
            cali_info.power_index_offset[p] = cali_info.delta_power_index[p] - cali_info.delta_power_index_last[p]
    else:
        for p in range(RF_PATH_A, c.rf_path_count):
            cali_info.power_index_offset[p] = 0
    if any(cali_info.power_index_offset):
        # halphyrf_ce.c:699-748: both thermal arms run odm_pwrtrk_method; the 8814A arm is another chip.
        odm_pwrtrk_method(t, rf, cali_info, channel, tx_power, is_mp_chip)
    cali_info.thermal_value = thermal_value
    # The thermal IQK (halphyrf_ce.c:794-809) needs dm->is_linked, never set in monitor mode.
    cali_info.tx_powercount = 0


def odm_txpowertracking_check_ce(t, rf: _hal_rf_, cali_info: dm_rf_calibration_struct, channel: int,
                                 tx_power: PathTxPwr, is_mp_chip: bool) -> None:
    """halrf_powertracking_ce.c:818-883, ODM_RTL8821 arms."""
    if not (rf.rf_supportability & HAL_RF_TX_PWR_TRACK):
        return
    if not cali_info.tm_trigger:
        set_rf_reg(t, RF_PATH_A, RF_T_METER_NEW, (1 << 17) | (1 << 16), 0x03)
        cali_info.tm_trigger = 1
        return
    odm_txpowertracking_callback_thermal_meter(t, rf, cali_info, channel, tx_power, is_mp_chip)
    cali_info.tm_trigger = 0


def halrf_watchdog(t, rf: _hal_rf_, cali_info: dm_rf_calibration_struct, channel: int, tx_power: PathTxPwr,
                   is_mp_chip: bool) -> None:
    """halrf.c:1402-1416 -> phydm_rf_watchdog (halphyrf_ce.c:1169-1180); no IQK/DPK/TSSI runs in monitor mode, and
    halrf_dpk_track returns without HAL_RF_DPK_TRACK (halrf.c:2822-2826)."""
    odm_txpowertracking_check_ce(t, rf, cali_info, channel, tx_power, is_mp_chip)


def phydm_watchdog(t, fa_t: phydm_fa_struct, dig_t: phydm_dig_struct,
                   cckpd_t: phydm_cckpd_struct, adaptivity: phydm_adaptivity_struct, ccx: ccx_info,
                   ra_tab: ra_table, rf: _hal_rf_, cali_info: dm_rf_calibration_struct, channel: int,
                   tx_power: PathTxPwr, is_mp_chip: bool) -> DigTick:
    """phydm.c:2382-2477 (no link, not in LPS)."""
    phydm_hw_setting(t)
    phydm_false_alarm_counter_statistics(t, fa_t)
    igi = phydm_dig(t, dig_t, fa_t.cnt_all)
    phydm_cck_pd_th(t, fa_t, cckpd_t)
    phydm_adaptivity(t, adaptivity, dig_t)
    # phydm_ra_info_watchdog (phydm_rainfo.c:1996-2007): unlinked and without ODM_BB_DYNAMIC_ARFR
    # (phydm.c:1115-1128), only phydm_rrsr_mask does I/O.
    phydm_rrsr_mask(t, ra_tab)
    halrf_watchdog(t, rf, cali_info, channel, tx_power, is_mp_chip)
    phydm_env_mntr_watchdog(t, ccx)
    return DigTick(igi, fa_t.cnt_all, fa_t.cnt_ofdm_fail, fa_t.cnt_cck_fail)


def rtl8812_sreset_xmit_status_check(t) -> None:
    txdma_status = t.read32(REG_TXDMA_STATUS)
    if txdma_status != 0x00:
        logger.info("rtl8812_sreset_xmit_status_check REG_TXDMA_STATUS:0x%08x", txdma_status)
        # rtw_hal_sreset_reset -> sreset_reset is empty: DBG_CONFIG_ERROR_RESET is off (autoconf.h:303).
    # The TX-hang check (rtl8812a_sreset.c:35-62) only logs, from xmitbuf counters the port has no pool for.


def rtl8812_sreset_linked_status_check(t) -> None:
    rx_dma_status = t.read32(REG_RXDMA_STATUS)
    if rx_dma_status != 0x00:
        logger.info("rtl8812_sreset_linked_status_check REG_RXDMA_STATUS:0x%08x", rx_dma_status)


def _rtw_phydm_pwr_tracking_rate_check(current_channel: int) -> int:
    """hal_dm.c:1721-1762, one iface, P2P role disabled: pmlmeext->tx_rate, which update_tx_basic_rate
    (rtw_wlan_util.c:3212-3215) sets per band from PHY_SwitchWirelessBand8812 (rtl8812a_phycfg.c:1284, 1360)."""
    if current_channel > 14:
        return IEEE80211_OFDM_RATE_6MB
    return IEEE80211_CCK_RATE_1MB


def rtl8812_HalDmWatchDog(t, fa_t: phydm_fa_struct, dig_t: phydm_dig_struct,
                          cckpd_t: phydm_cckpd_struct, adaptivity: phydm_adaptivity_struct, ccx: ccx_info,
                          ra_tab: ra_table, rf: _hal_rf_, cali_info: dm_rf_calibration_struct,
                          channel: int, tx_power: PathTxPwr, is_mp_chip: bool) -> DigTick:
    """rtl8812a_dm.c:230-285 -> rtw_phydm_watchdog (hal_dm.c:1859-1935)."""
    # HW_VAR_FWLPS_RF_ON (hal_com.c:13605-13625): bFwPSAwake only gates rtw_hal_check_rxfifo_full,
    # which does no I/O at check_hw_status=0 (os_intfs.c:348).
    t.read32(REG_RCR)
    # HALRF_CMNINFO_RATE_INDEX, hal_dm.c:1909-1912 (unlinked).
    rf.p_rate_index = _rtw_phydm_pwr_tracking_rate_check(channel)
    return phydm_watchdog(t, fa_t, dig_t, cckpd_t, adaptivity, ccx, ra_tab, rf, cali_info, channel, tx_power,
                          is_mp_chip)


@dataclass
class rtw_traffic_statistics:
    """The dvobj traffic_stat TX fields dm_DynamicUsbTxAgg reads; with one iface, tx_bytes is xmitpriv.tx_bytes
    (rtw_mi.c:983)."""
    tx_bytes: int = 0
    last_tx_bytes: int = 0
    cur_tx_tp: int = 0


def collect_traffic_statistics(traffic_stat: rtw_traffic_statistics) -> None:
    """rtw_mlme.c:4041-4066, TX side; monitor RX never reaches count_rx_stats (rtw_recv.c:4244-4252)."""
    cur_tx_bytes = traffic_stat.tx_bytes - traffic_stat.last_tx_bytes
    traffic_stat.last_tx_bytes = traffic_stat.tx_bytes
    traffic_stat.cur_tx_tp = cur_tx_bytes * 8 // 2 // 1024 // 1024


def dm_DynamicUsbTxAgg(t, traffic_stat: rtw_traffic_statistics) -> None:
    """hal_com.c:14899-14927, IS_HARDWARE_TYPE_8821U arm (usb_ops_linux.c:241): rxagg_mode is RX_AGG_USB
    (usb_halinit.c:157) and monitor entry sets WIFI_ASOC_STATE (ioctl_cfg80211.c:2777-2780, drv_conf.h:210-212)."""
    # cur_rx_tp stays 0 in monitor mode (collect_traffic_statistics), so both "cur_rx_tp < 30" tests hold.
    if traffic_stat.cur_tx_tp > 2:
        t.write16(REG_RXDMA_AGG_PG_TH, 0x1010)
    elif traffic_stat.last_tx_bytes > 220000:
        t.write16(REG_RXDMA_AGG_PG_TH, 0x1006)
    else:
        t.write16(REG_RXDMA_AGG_PG_TH, 0x2005)


def rtw_dynamic_chk_wk_hdl(t, fa_t: phydm_fa_struct, dig_t: phydm_dig_struct,
                           cckpd_t: phydm_cckpd_struct, adaptivity: phydm_adaptivity_struct, ccx: ccx_info,
                           traffic_stat: rtw_traffic_statistics, ra_tab: ra_table, rf: _hal_rf_,
                           cali_info: dm_rf_calibration_struct, channel: int, tx_power: PathTxPwr,
                           is_mp_chip: bool) -> DigTick:
    """rtw_cmd.c:2992-3040 with DBG_CONFIG_ERROR_DETECT (autoconf.h:301)."""
    # rtw_dynamic_check_timer_handlder collects the traffic statistics before queueing this work (rtw_mlme.c:4109).
    collect_traffic_statistics(traffic_stat)
    rtl8812_sreset_xmit_status_check(t)
    rtl8812_sreset_linked_status_check(t)
    dm_DynamicUsbTxAgg(t, traffic_stat)
    return rtl8812_HalDmWatchDog(t, fa_t, dig_t, cckpd_t, adaptivity, ccx, ra_tab, rf, cali_info, channel,
                                 tx_power, is_mp_chip)
