"""RTL8822BU runtime PHYDM watchdog: `rtl8822b_phy_haldm_watchdog` (rtl8822b_phy.c:485) and `phydm_watchdog`
(phydm.c:2384) for the jaguar2 (11AC) path, unlinked.

Every `odm_get_bb_reg` is a full 32-bit BB read (a control read of the BB address); the field mask
is applied in software.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import sipi, txpower
from .constants import (
    AVG_THERMAL_NUM, AVG_THERMAL_NUM_8822B, BAND_NUM, DELTA_SWINGIDX_SIZE, IEEE80211_CCK_RATE_1MB,
    IEEE80211_OFDM_RATE_6MB, KFREE_FLAG_THERMAL_K_ON, MAX_PATH_NUM_8822B, REG_A_TX_SCALE_JAGUAR, REG_B_TX_SCALE_JAGUAR,
    REG_RCR, RF_PATH_MAX, RF_T_METER_8822B, RF_T_METER_NEW, TXPWR_TRACK_TABLE_SIZE,
)
from .rx import _s8
from .txpowertrack_tbl import tx_scaling_table_jaguar

MASKDWORD = 0xFFFFFFFF

# phydm.h:201
PHYDM_WATCH_DOG_PERIOD = 2

# Debug-port priorities phydm_debug.h:317-320
DBGPORT_RELEASE, DBGPORT_PRI_1, DBGPORT_PRI_3 = 0, 1, 3

# phydm_pre_define.h:232-312, 316-323
ODM_RATE6M, ODM_RATE54M, ODM_RATEMCS0, ODM_RATEMCS31 = 0x04, 0x0B, 0x0C, 0x2B
ODM_RATEVHTSS1MCS0, ODM_RATEVHTSS1MCS9, ODM_RATEVHTSS2MCS9 = 0x2C, 0x35, 0x3F
ODM_RATEVHTSS3MCS9, ODM_RATEVHTSS4MCS9 = 0x49, 0x53
PHYDM_SPEC_RATE_6M, PHYDM_SPEC_RATE_9M, PHYDM_SPEC_RATE_12M, PHYDM_SPEC_RATE_18M = 0xB, 0xF, 0xA, 0xE
PHYDM_SPEC_RATE_24M, PHYDM_SPEC_RATE_36M, PHYDM_SPEC_RATE_48M, PHYDM_SPEC_RATE_54M = 0x9, 0xD, 0x8, 0xC
PHYDM_SET_FAIL, PHYDM_SET_SUCCESS = 0, 1

# Environment monitor phydm_ccx.h:38-140
MAX_ENV_MNTR_TIME = 8
MS_TO_4US_RATIO = 250
CCA_CAP = 14
CLM_PERIOD_MAX = 65535
NHM_PERIOD_MAX = 65534
NHM_TH_NUM = 11
NHM_RPT_NUM = 12
FAHM_INCLU_FA = 1 << 0
FAHM_INCLU_CRC_ERR = 1 << 2
FAHM_PERIOD_MAX = 65534
FAHM_TH_NUM = 11
NHM_SUCCESS, CLM_SUCCESS, FAHM_SUCCESS = 1 << 0, 1 << 1, 1 << 2
CLM_RELEASE, CLM_LV_1 = 0, 1
NHM_RELEASE, NHM_LV_1 = 0, 1
FAHM_RELEASE, FAHM_LV_1 = 0, 1
NHM_CNT_ALL, NHM_CNT_INIT = 0, 2
NHM_EXCLUDE_CCA, NHM_CCA_INIT = 0, 2
NHM_EXCLUDE_TXON, NHM_TXON_INIT = 0, 2
NHM_BACKGROUND = 0
CLM_BACKGROUND = 0
FAHM_BACKGROUND = 0


def IGI_2_NHM_TH(igi: int) -> int:
    return igi << 1


def BYTE_2_DWORD(B3: int, B2: int, B1: int, B0: int) -> int:
    return (B3 << 24) | (B2 << 16) | (B1 << 8) | B0


# DIG boundary constants (CE driver, DIG_HW==0) [SRC] phydm_dig.h:39-49
DIG_MAX_COVERAGE = 0x26                  # DIG_MAX_COVERAGR — unlinked upper
DIG_MIN_COVERAGE = 0x1C                  # DIG_MIN_COVERAGE — unlinked lower
DIG_MAX_BALANCE_MODE = 0x3E
DIG_MAX_OF_MIN_BALANCE_MODE = 0x2A

# CCK packet-detection (8822b == CCK_PD_IC_TYPE1, single-byte 0xA0A writer) [SRC] phydm_cck_pd.c
CCK_FA_MA_RESET = 0xFFFFFFFF
CCK_PD_LV_0, CCK_PD_LV_1 = 0, 1
_CCK_PD_TH = {CCK_PD_LV_0: 0x40, CCK_PD_LV_1: 0x83}   # LV_2/3/4 only reachable when linked

# Adaptivity / EDCCA (NORMAL mode = the CE default) [SRC] phydm_adaptivity.h:33-35
TH_L2H_DIFF_IGI = 8
EDCCA_TH_L2H_LB = 48
EDCCA_HL_DIFF_NORMAL = 8


@dataclass
class FaCnt:
    """[SRC] phydm_fa_struct (dm->false_alm_cnt): the counters DIG / CCK-PD consume, the debug-port words and the
    CRC32 cnt2 rates."""
    cck_fail: int = 0
    ofdm_fail: int = 0
    cnt_all: int = 0
    cck_cca: int = 0
    ofdm_cca: int = 0
    cnt_cca_all: int = 0
    dbg_port0: int = 0
    edcca_flag: bool = False
    ofdm2_rate_idx: int = 0
    ht2_rate_idx: int = 0
    vht2_rate_idx: int = 0


def fa_cnt_statistics_ac(t) -> None:
    """[SRC] phydm_fa_cnt_statistics_ac (phydm_dig.c:1801) — read the jaguar2 FA/CCA/CRC32 counters into
    t.false_alm_cnt. Only the FA/CCA counts (cnt_all, cnt_cca_all and their parts) are kept."""
    fa = t.false_alm_cnt
    t.read32(0xF50)                                # {cck,ofdm}_txen — unused by DIG
    t.read32(0xFCC)                                # cck_txon (LWORD)
    t.read32(0xFC8)                                # ofdm_txon (HWORD)
    t.read32(0xFCC)                                # TYPE1: fast_fsync (HWORD)
    t.read32(0xFD0)                                # TYPE2: sb_search_fail
    t.read32(0xFBC)                                # TYPE3: parity_fail / rate_illegal
    t.read32(0xFC0)                                # TYPE4: crc8_fail / mcs_fail
    t.read32(0xFC4)                                # TYPE5: vht crc8
    t.read32(0xFC8)                                # TYPE6: mcs_fail_vht (LWORD)
    fa.ofdm_fail = t.read32(0xF48) & 0xFFFF        # OFDM FA counter
    fa.cck_fail = t.read32(0xA5C) & 0xFFFF         # CCK FA counter
    v = t.read32(0xF08)                            # CCK/OFDM CCA
    fa.ofdm_cca = (v >> 16) & 0xFFFF
    fa.cck_cca = v & 0xFFFF
    t.read32(0xF04)                                # CCK CRC32
    t.read32(0xF14)                                # OFDM CRC32
    t.read32(0xF1C)                                # OFDM2 CRC32
    t.read32(0xF10)                                # HT CRC32
    t.read32(0xF18)                                # HT2 CRC32
    t.read32(0xF0C)                                # VHT CRC32
    t.read32(0xF54)                                # VHT2 CRC32
    cck_enable = t.read32(0x808) & (1 << 28)       # ODM_REG_BB_RX_PATH[28]: CCK block on (2.4 GHz)
    if cck_enable:
        fa.cnt_all = fa.ofdm_fail + fa.cck_fail
        fa.cnt_cca_all = fa.cck_cca + fa.ofdm_cca
    else:
        fa.cnt_all = fa.ofdm_fail
        fa.cnt_cca_all = fa.ofdm_cca


def phydm_bb_dbg_port_clock_en(t, enable: bool) -> None:
    """phydm_bb_dbg_port_clock_en (phydm_debug.c:104-114), ODM_IC_11AC_2_SERIES."""
    sipi.set_bb_reg(t, 0x198C, 0x7, 0x7 if enable else 0)


def phydm_bb_dbg_port_header_sel(t, header_idx: int) -> None:
    """phydm_bb_dbg_port_header_sel (phydm_debug.c:79-102), 11AC."""
    sipi.set_bb_reg(t, 0x08F8, 0x3C00000, header_idx)


def phydm_set_bb_dbg_port(t, curr_dbg_priority: int, debug_port: int) -> bool:
    """phydm_set_bb_dbg_port (phydm_debug.c:132-155), 11AC; dm->pre_dbg_priority is t.pre_dbg_priority."""
    if curr_dbg_priority > t.pre_dbg_priority:
        phydm_bb_dbg_port_clock_en(t, True)
        sipi.set_bb_reg(t, 0x08FC, MASKDWORD, debug_port)
        t.pre_dbg_priority = curr_dbg_priority
        return True
    return False


def phydm_release_bb_dbg_port(t) -> None:
    """phydm_release_bb_dbg_port (phydm_debug.c:157-166)."""
    phydm_bb_dbg_port_clock_en(t, False)
    phydm_bb_dbg_port_header_sel(t, 0)
    t.pre_dbg_priority = DBGPORT_RELEASE


def phydm_get_bb_dbg_port_val(t) -> int:
    """phydm_get_bb_dbg_port_val (phydm_debug.c:168-182), 11AC."""
    return sipi.get_bb_reg(t, 0x0FA0, MASKDWORD)


def phydm_get_edcca_report(t) -> int:
    """phydm_get_edcca_report (phydm_dig.c:1914-1934), 8822B: adaptivity_dbg_port = 0x209 for 11AC
    (phydm_adaptivity.c:745-746)."""
    val = 0
    if phydm_set_bb_dbg_port(t, DBGPORT_PRI_1, 0x209):
        val = (phydm_get_bb_dbg_port_val(t) & (1 << 29)) >> 29
        phydm_release_bb_dbg_port(t)
    return val


def phydm_get_dbg_port_info(t) -> None:
    """phydm_get_dbg_port_info (phydm_dig.c:1936-1955), not JGR3."""
    fa_t = t.false_alm_cnt
    if phydm_set_bb_dbg_port(t, DBGPORT_PRI_1, 0x0):
        fa_t.dbg_port0 = phydm_get_bb_dbg_port_val(t)
        phydm_release_bb_dbg_port(t)
    fa_t.edcca_flag = bool(phydm_get_edcca_report(t))


def phydm_set_crc32_cnt2_rate(t, rate_idx: int) -> None:
    """phydm_set_crc32_cnt2_rate (phydm_dig.c:1957-2019), PHYDM_IC_AC (reg 0xB04), with the rate helpers
    phydm_is_*_rate, phydm_legacy_rate_2_spec_rate, phydm_rate_2_rate_digit, phydm_rate_to_num_ss
    (phydm_rainfo.c:32-128)."""
    fa_t = t.false_alm_cnt
    rate_7f = rate_idx & 0x7F
    if ODM_RATE6M <= rate_7f <= ODM_RATE54M:
        legacy_spec_rate_t = (PHYDM_SPEC_RATE_6M, PHYDM_SPEC_RATE_9M, PHYDM_SPEC_RATE_12M, PHYDM_SPEC_RATE_18M,
                              PHYDM_SPEC_RATE_24M, PHYDM_SPEC_RATE_36M, PHYDM_SPEC_RATE_48M, PHYDM_SPEC_RATE_54M)
        idx = rate_idx - ODM_RATE6M if ODM_RATE6M <= rate_idx <= ODM_RATE54M else 0
        sipi.set_bb_reg(t, 0x0B04, 0x0000F000, legacy_spec_rate_t[idx])
        fa_t.ofdm2_rate_idx = rate_idx
    elif ODM_RATEMCS0 <= rate_7f <= ODM_RATEMCS31:
        sipi.set_bb_reg(t, 0x0B04, 0x007F0000, rate_7f - ODM_RATEMCS0)
        fa_t.ht2_rate_idx = rate_idx
    elif rate_7f >= ODM_RATEVHTSS1MCS0:
        rate = (rate_7f - ODM_RATEVHTSS1MCS0) % 10
        if rate_idx <= ODM_RATEVHTSS1MCS9:
            ss = 1
        elif rate_idx <= ODM_RATEVHTSS2MCS9:
            ss = 2
        elif rate_idx <= ODM_RATEVHTSS3MCS9:
            ss = 3
        elif rate_idx <= ODM_RATEVHTSS4MCS9:
            ss = 4
        else:
            ss = 1
        sipi.set_bb_reg(t, 0x0B04, 0x0F000000, rate)
        sipi.set_bb_reg(t, 0x0B04, 0x30000000, ss - 1)
        fa_t.vht2_rate_idx = rate_idx


def phydm_false_alarm_counter_statistics(t) -> None:
    """phydm_false_alarm_counter_statistics (phydm_dig.c:2072-2199), 11AC. phydm_fa_cnt_cal_fa_duration and the
    CRC32 totals / PCRs are software only and feed DIG only for fa_source != 0 (dig_init sets 0, phydm_dig.c:1023)."""
    fa_t = t.false_alm_cnt
    fa_cnt_statistics_ac(t)
    phydm_get_dbg_port_info(t)
    false_alarm_counter_reg_reset(t)
    if not fa_t.ofdm2_rate_idx:
        phydm_set_crc32_cnt2_rate(t, ODM_RATE6M)
    if not fa_t.ht2_rate_idx:
        phydm_set_crc32_cnt2_rate(t, ODM_RATEMCS0)
    if not fa_t.vht2_rate_idx:
        phydm_set_crc32_cnt2_rate(t, ODM_RATEVHTSS1MCS0)


def false_alarm_counter_reg_reset(t) -> None:
    """[SRC] phydm_false_alarm_counter_reg_reset (phydm_dig.c:1640, 11AC) + phydm_reset_bb_hw_cnt
    (phydm_api.c:66) — latch the FA/CCA counters back to 0 so the next watchdog reads a fresh window:
    toggle OFDM-FA (0x9A4[17]), CCK-FA (0xA2C[15]), then the page-F counter (0xB58[0])."""
    sipi.set_bb_reg(t, 0x09A4, 1 << 17, 1)         # reset OFDM FA counter
    sipi.set_bb_reg(t, 0x09A4, 1 << 17, 0)
    sipi.set_bb_reg(t, 0x0A2C, 1 << 15, 0)         # reset CCK FA counter
    sipi.set_bb_reg(t, 0x0A2C, 1 << 15, 1)
    sipi.set_bb_reg(t, 0x0B58, 1 << 0, 1)          # phydm_reset_bb_hw_cnt: reset page-F counters
    sipi.set_bb_reg(t, 0x0B58, 1 << 0, 0)


@dataclass
class DigState:
    """[SRC] phydm_dig_struct (dm->dm_dig_table), set by the AGC table load, dig_init and the tune,
    carried into the runtime DIG. wifit3 never associates."""
    cur_ig_value: int = 0x20
    dig_max_of_min: int = DIG_MAX_OF_MIN_BALANCE_MODE   # unlinked abs-boundary leaves dig_init's value
    rx_gain_range_max: int = DIG_MAX_BALANCE_MODE
    rx_gain_range_min: int = DIG_MIN_COVERAGE
    big_jump_step1: int = 0                         # 0x8C8[3:1], latched before runtime DIG mutates it
    rf_gain_idx: int = 0
    agc_table_idx: int = 0
    big_jump_lmt: list[int] = field(default_factory=lambda: [0] * 16)
    cck_new_agc: bool = False                       # dm->cck_new_agc, phydm_cck_new_agc_chk (0xA9C[17])
    fa_th: tuple = (2000, 4000, 5000)
    cck_fa_ma: int = CCK_FA_MA_RESET                # CCK-FA moving average (EWMA across ticks)
    cck_pd_lv: int = CCK_PD_LV_1                    # cck_pd_init writes LV_1 (0xA0A=0x83) at cold init


def _new_igi_by_fa(igi: int, cnt_all: int, fa_th: tuple, step: tuple) -> int:
    """[SRC] phydm_new_igi_by_fa — step IGI by the false-alarm count vs the three thresholds."""
    if cnt_all > fa_th[2]:
        return igi + step[0]
    if cnt_all > fa_th[1]:
        return igi + step[1]
    if cnt_all < fa_th[0]:
        return igi - step[2]
    return igi


def phydm_dig(t, st: DigState, fa: FaCnt) -> None:
    """[SRC] phydm_dig (phydm_dig.c:1397) — the unlinked/monitor, non-DFS RX-IGI adaptation.

    Boundaries (abs + dym, !is_linked): rx_gain_range_max = dig_max_of_min, rx_gain_range_min =
    DIG_MIN_COVERAGE (0x1c). FA thresholds (unlinked, non-DFS) = {2000, 4000, 5000}, step = {+2,+1,-2}.
    New IGI: step by cnt_all vs fa_th, then clamp to [range_min, range_max]. Written only when it changed
    (`odm_write_dig`). first_connect / first_disconnect need is_linked or pre_is_linked, both false from
    phydm_common_info_self_init (phydm.c:323-324, 491-492); they and the linked-STA branches are not ported."""
    igi = st.cur_ig_value
    # abs + dym boundary (!is_linked): park at the lower bound, range_max = dig_max_of_min
    st.rx_gain_range_max = st.dig_max_of_min
    st.rx_gain_range_min = DIG_MIN_COVERAGE
    if st.rx_gain_range_min > st.rx_gain_range_max:    # phydm_dig_abnormal_case
        st.rx_gain_range_min = st.rx_gain_range_max
    st.fa_th = (2000, 4000, 5000)                      # phydm_fa_threshold_check (unlinked, non-DFS)

    step = (2, 1, 2)                                   # phydm_get_new_igi: unlinked step set
    igi = _new_igi_by_fa(igi, fa.cnt_all, st.fa_th, step)
    if igi < st.rx_gain_range_min:                     # dyn lower/upper clamp
        igi = st.rx_gain_range_min
    if igi >= st.rx_gain_range_max:
        igi = st.rx_gain_range_max
    odm_write_dig(t, st, igi)


def _set_big_jump_step(t, st: DigState, curr_igi: int) -> None:
    """[SRC] phydm_set_big_jump_step (8822b), enable_adjust_big_jump=1 from dig_init."""
    step1 = (24, 30, 40, 50, 60, 70, 80, 90)
    big_jump_lmt = st.big_jump_lmt[st.agc_table_idx]
    i = 0
    while i <= st.big_jump_step1:
        if (curr_igi + step1[i]) > big_jump_lmt:
            if i != 0:
                i -= 1
            break
        if i == st.big_jump_step1:
            break
        i += 1
    sipi.set_bb_reg(t, 0x08C8, 0xE, i)


def odm_write_dig(t, st: DigState, new_igi: int) -> None:
    """[SRC] odm_write_dig + phydm_write_dig_reg_c50 — write new IGI and 8822B big-jump step."""
    if st.cur_ig_value == new_igi:
        return
    _set_big_jump_step(t, st, new_igi)
    if st.cck_new_agc:
        sipi.set_bb_reg(t, 0x0A0C, 0x3F00, new_igi >> 1)
    sipi.set_bb_reg(t, 0x0C50, 0x7F, new_igi)
    sipi.set_bb_reg(t, 0x0E50, 0x7F, new_igi)
    st.cur_ig_value = new_igi


def cck_pd_th(t, st: DigState, fa: FaCnt) -> None:
    """[SRC] phydm_cck_pd_th + phydm_cckpd_type1 (phydm_cck_pd.c, 8822b = CCK_PD_IC_TYPE1, unlinked):
    smooth the CCK false-alarm count into an EWMA, pick LV_1 (>1000) / LV_0 (<500) / hold (500-1000
    hysteresis), and on a level *change* write the single-byte CCK PD threshold to 0xA0A (0x83 / 0x40).
    rssi_min/IGI are irrelevant on the unlinked branch; the only input is the CCK FA count."""
    cck_fa = fa.cck_fail
    if st.cck_fa_ma == CCK_FA_MA_RESET:
        st.cck_fa_ma = cck_fa
    else:
        st.cck_fa_ma = (st.cck_fa_ma * 3 + cck_fa) >> 2
    if st.cck_fa_ma > 1000:
        lv = CCK_PD_LV_1
    elif st.cck_fa_ma < 500:
        lv = CCK_PD_LV_0
    else:
        return                                       # hysteresis band: hold, no write
    if st.cck_pd_lv == lv:
        return
    st.cck_pd_lv = lv
    st.cck_fa_ma = CCK_FA_MA_RESET                    # MA resets on every level change
    t.write8(0x0A0A, _CCK_PD_TH[lv])


def adaptivity(t, st: DigState) -> None:
    """[SRC] phydm_edcca_thre_calc (NORMAL mode, 11AC `< JGR2 & N` branch) + phydm_set_edcca_threshold
    (phydm_adaptivity.c) — derive the EDCCA L2H/H2L thresholds from the current IGI and write them to
    0x8A4 byte0/byte1 each tick. `th_l2h = max(igi+8, 48)`, `th_h2l = th_l2h - 8`. The ADAPT-mode
    l2h_dyn_min arm is not ported: edcca_mode is registrypriv.adaptivity_en = CONFIG_RTW_ADAPTIVITY_EN = 0
    (hal_dm.c:440, os_intfs.c:693, Makefile:134)."""
    th_l2h = max(st.cur_ig_value + TH_L2H_DIFF_IGI, EDCCA_TH_L2H_LB)
    th_h2l = (th_l2h - EDCCA_HL_DIFF_NORMAL) & 0xFF
    sipi.set_bb_reg(t, 0x08A4, 0x000000FF, th_l2h)   # MASKBYTE0 = L2H
    sipi.set_bb_reg(t, 0x08A4, 0x0000FF00, th_h2l)   # MASKBYTE1 = H2L


def phydm_rrsr_mask(t) -> None:
    """phydm_rrsr_mask (phydm_rainfo.c:1935-1952), !is_linked: phydm_masked_rrsr_set_register (:1923-1933) with
    rrsr_val_init. phydm_ra_common_info_update and phydm_ra_mask_watchdog do no IO unlinked (:1875-1889, 1453-1456)."""
    if not t.dynamic_rrsr_en:
        return
    if t.rrsr_val_curr == t.rrsr_val_init:
        return
    t.rrsr_val_curr = t.rrsr_val_init
    sipi.set_bb_reg(t, 0x0440, 0xFFFFF, t.rrsr_val_init)


def phydm_get_condi_num_8822b(t) -> int:
    """phydm_get_condi_num_8822b (phydm_hal_api8822b.c:933-956) via phydm_phy_info_update (phydm.c:539-545). Only
    the debug print reads condi_num."""
    sipi.set_bb_reg(t, 0x1988, 1 << 22, 0x1)
    return sipi.get_bb_reg(t, 0x0F84, (1 << 17) | (1 << 16) | 0xFFFF)


def phydm_hwsetting_8822b(t) -> None:
    """phydm_hwsetting_8822b (phydm_rtl8822b.c:539-579) with p_advance_ota = rtw_advnace_ota = 0 (os_intfs.c:681,1556).
    dm->rssi_min stays 0 unlinked (phydm_rssi_monitor.c:122-123, 186), so phydm_dynamic_switch_htstf_mumimo_8822b
    (:30-38) takes rssi_min < 35 and phydm_dynamic_ant_weighting_8822b (:428-462) the AGC-weighting arm on either
    band; bhtstfdisabled and is_disable_dym_ant_weighting are set only by phydm debug commands."""
    sipi.set_bb_reg(t, 0x08D8, 1 << 17, 0x0)
    sipi.set_bb_reg(t, 0x098C, MASKDWORD, 0x43440000)
    sipi.get_bb_reg(t, 0x0F94, (1 << 0) | (1 << 1) | (1 << 2))


def phydm_bw_fixed_setting(t) -> None:
    """phydm_bw_fixed_setting (phydm_api.c:800-835) at CHANNEL_WIDTH_20, the only bandwidth the port tunes, then
    phydm_bw_fixed_enable(FUNC_ENABLE) (:787-798)."""
    sipi.set_bb_reg(t, 0x0840, 0xF, 0x0)
    sipi.set_bb_reg(t, 0x0840, 1 << 4, 0x1)


@dataclass
class CcxInfo:
    """struct ccx_info (phydm_ccx.h), dm->dm_ccx_info. The *_manual_ctrl flags stay 0 and clm_mntr_mode stays
    CLM_DRIVER_MNTR: only the phydm debug commands change them (phydm_ccx.c:1050, 1544-1549, 2464)."""
    nhm_app: int = NHM_BACKGROUND
    nhm_igi: int = 0
    nhm_th: list[int] = field(default_factory=lambda: [0] * NHM_TH_NUM)
    nhm_ongoing: bool = False
    nhm_set_lv: int = NHM_RELEASE
    nhm_period: int = 0
    nhm_include_cca: int = 0
    nhm_include_txon: int = 0
    nhm_divider_opt: int = 0
    nhm_trigger_time: int = 0
    nhm_result: list[int] = field(default_factory=lambda: [0] * NHM_RPT_NUM)
    nhm_rpt_sum: int = 0
    clm_app: int = CLM_BACKGROUND
    clm_ongoing: bool = False
    clm_set_lv: int = CLM_RELEASE
    clm_period: int = 0
    clm_trigger_time: int = 0
    clm_result: int = 0
    fahm_app: int = FAHM_BACKGROUND
    fahm_igi: int = 0
    fahm_th: list[int] = field(default_factory=lambda: [0] * FAHM_TH_NUM)
    fahm_ongoing: bool = False
    fahm_set_lv: int = FAHM_RELEASE
    fahm_period: int = 0
    fahm_numer_opt: int = 0
    fahm_denom_opt: int = 0
    fahm_inclu_cck: bool = False
    fahm_trigger_time: int = 0
    fahm_result: list[int] = field(default_factory=lambda: [0] * NHM_RPT_NUM)
    fahm_result_sum: int = 0
    fahm_denom_result: int = 0
    ccx_watchdog_result: int = 0


def phydm_ccx_hw_restart(t) -> None:
    """phydm_ccx_hw_restart (phydm_ccx.c:58-78), 11AC: disable NHM/CLM/FAHM, toggle 0x994[8]."""
    sipi.set_bb_reg(t, 0x0994, 0x7, 0x0)
    sipi.set_bb_reg(t, 0x0994, 1 << 8, 0x0)
    sipi.set_bb_reg(t, 0x0994, 1 << 8, 0x1)


def phydm_nhm_racing_release(t) -> None:
    """phydm_nhm_racing_release (phydm_ccx.c:91-109). The DIG resume needs an nhm_app other than BACKGROUND/ACS,
    set only by the IEEE 11K / debug triggers."""
    ccx = t.dm_ccx_info
    ccx.nhm_ongoing = False
    ccx.nhm_set_lv = NHM_RELEASE
    ccx.nhm_app = NHM_BACKGROUND


def phydm_nhm_racing_ctrl(t, nhm_lv: int) -> int:
    """phydm_nhm_racing_ctrl (phydm_ccx.c:111-134)."""
    ccx = t.dm_ccx_info
    set_result = PHYDM_SET_SUCCESS
    if ccx.nhm_ongoing:
        if nhm_lv <= ccx.nhm_set_lv:
            set_result = PHYDM_SET_FAIL
        else:
            phydm_ccx_hw_restart(t)
            ccx.nhm_ongoing = False
    if set_result:
        ccx.nhm_set_lv = nhm_lv
    return set_result


def phydm_nhm_trigger(t) -> None:
    """phydm_nhm_trigger (phydm_ccx.c:136-158), 11AC."""
    ccx = t.dm_ccx_info
    sipi.set_bb_reg(t, 0x0994, 1 << 1, 0)
    sipi.set_bb_reg(t, 0x0994, 1 << 1, 1)
    ccx.nhm_trigger_time = t.phydm_sys_up_time
    ccx.nhm_ongoing = True


def phydm_nhm_get_result(t) -> bool:
    """phydm_nhm_get_result (phydm_ccx.c:312-418) with phydm_nhm_check_rdy (:161-189), 11AC."""
    ccx = t.dm_ccx_info
    sipi.set_bb_reg(t, 0x0994, 1 << 1, 0)
    if not sipi.get_bb_reg(t, 0x0FB4, 1 << 16):
        phydm_nhm_racing_release(t)
        return False
    for i, reg in ((0, 0x0FA8), (4, 0x0FAC), (8, 0x0FB0)):
        ccx.nhm_result[i:i + 4] = t.read32(reg).to_bytes(4, "little")
    t.read32(0x0FB4)                               # nhm_duration, debug print only
    nhm_rpt_sum_tmp = sum(ccx.nhm_result) & 0xFFFF
    ccx.nhm_rpt_sum = nhm_rpt_sum_tmp & 0xFF
    phydm_nhm_racing_release(t)
    if nhm_rpt_sum_tmp > 255:
        return False
    return True


def phydm_nhm_set_th_reg(t) -> None:
    """phydm_nhm_set_th_reg (phydm_ccx.c:420-468), 11AC."""
    ccx = t.dm_ccx_info
    sipi.set_bb_reg(t, 0x0998, MASKDWORD, BYTE_2_DWORD(ccx.nhm_th[3], ccx.nhm_th[2], ccx.nhm_th[1], ccx.nhm_th[0]))
    sipi.set_bb_reg(t, 0x099C, MASKDWORD, BYTE_2_DWORD(ccx.nhm_th[7], ccx.nhm_th[6], ccx.nhm_th[5], ccx.nhm_th[4]))
    sipi.set_bb_reg(t, 0x09A0, 0xFF, ccx.nhm_th[8])
    sipi.set_bb_reg(t, 0x0994, 0xFFFF0000, BYTE_2_DWORD(0, 0, ccx.nhm_th[10], ccx.nhm_th[9]))


def phydm_nhm_th_update_chk(t) -> tuple[bool, list[int], int]:
    """phydm_nhm_th_update_chk (phydm_ccx.c:471-583), NHM_BACKGROUND (the other applications come from the ACS,
    IEEE 11K and debug triggers). Returns (is_update, nhm_th, igi_new)."""
    ccx = t.dm_ccx_info
    igi_curr = sipi.get_bb_reg(t, 0x0C50, 0x7F)   # phydm_get_igi(dm, BB_PATH_A)
    th_tmp = (igi_curr - CCA_CAP) & 0xFF
    th_step = 2
    nhm_th = [0] * NHM_TH_NUM
    if igi_curr < 0x10:
        return False, nhm_th, 0
    if ccx.nhm_igi != igi_curr or ccx.nhm_app != NHM_BACKGROUND:
        nhm_th[0] = IGI_2_NHM_TH(th_tmp) & 0xFF
        for i in range(1, 11):
            nhm_th[i] = (nhm_th[0] + IGI_2_NHM_TH(th_step * i)) & 0xFF
        return True, nhm_th, igi_curr
    return False, nhm_th, 0


def phydm_nhm_set(t, include_tx: int, include_cca: int, divi_opt: int, period: int) -> None:
    """phydm_nhm_set (phydm_ccx.c:585-668), 11AC, NHM_BACKGROUND (DIG free run)."""
    ccx = t.dm_ccx_info
    if (include_tx != ccx.nhm_include_txon or include_cca != ccx.nhm_include_cca
            or divi_opt != ccx.nhm_divider_opt):
        val_tmp = (divi_opt << 3) | (include_tx << 2) | (include_cca << 1) | 1   # BIT_2_BYTE
        sipi.set_bb_reg(t, 0x0994, 0xF00, val_tmp)
        ccx.nhm_include_txon = include_tx
        ccx.nhm_include_cca = include_cca
        ccx.nhm_divider_opt = divi_opt
    if period != ccx.nhm_period:
        sipi.set_bb_reg(t, 0x0990, 0xFFFF0000, period)
        ccx.nhm_period = period
    is_update, nhm_th, igi = phydm_nhm_th_update_chk(t)
    if is_update:
        ccx.nhm_app = NHM_BACKGROUND
        ccx.nhm_igi = igi
        ccx.nhm_th = nhm_th
        phydm_nhm_set_th_reg(t)


def phydm_nhm_mntr_racing_chk(t) -> bool:
    """phydm_nhm_mntr_racing_chk (phydm_ccx.c:824-848)."""
    ccx = t.dm_ccx_info
    sys_return_time = ccx.nhm_trigger_time + MAX_ENV_MNTR_TIME
    return ccx.nhm_app != NHM_BACKGROUND and sys_return_time > t.phydm_sys_up_time


def phydm_nhm_mntr_chk(t, monitor_time: int) -> bool:
    """phydm_nhm_mntr_chk (phydm_ccx.c:851-882) with phydm_nhm_mntr_set (:671-699)."""
    if phydm_nhm_mntr_racing_chk(t):
        return False
    if monitor_time == 0:
        return False
    if phydm_nhm_racing_ctrl(t, NHM_LV_1) == PHYDM_SET_FAIL:
        return False
    if monitor_time >= 262:
        nhm_time = NHM_PERIOD_MAX
    else:
        nhm_time = monitor_time * MS_TO_4US_RATIO
    phydm_nhm_set(t, NHM_EXCLUDE_TXON, NHM_EXCLUDE_CCA, NHM_CNT_ALL, nhm_time)
    return True


def phydm_nhm_mntr_result(t) -> bool:
    """phydm_nhm_mntr_result (phydm_ccx.c:885-914). phydm_nhm_get_utility is software only (ACS / debug)."""
    if phydm_nhm_mntr_racing_chk(t):
        return False
    return phydm_nhm_get_result(t)


def phydm_nhm_init(t) -> None:
    """phydm_nhm_init (phydm_ccx.c:916-956)."""
    ccx = t.dm_ccx_info
    ccx.nhm_app = NHM_BACKGROUND
    ccx.nhm_igi = 0xFF
    ccx.nhm_ongoing = False
    ccx.nhm_set_lv = NHM_RELEASE
    is_update, nhm_th, igi = phydm_nhm_th_update_chk(t)
    if is_update:
        ccx.nhm_th = nhm_th
        ccx.nhm_igi = igi
        phydm_nhm_set_th_reg(t)
    ccx.nhm_period = 0
    ccx.nhm_include_cca = NHM_CCA_INIT
    ccx.nhm_include_txon = NHM_TXON_INIT
    ccx.nhm_divider_opt = NHM_CNT_INIT


def phydm_clm_racing_release(t) -> None:
    """phydm_clm_racing_release (phydm_ccx.c:1115-1126)."""
    ccx = t.dm_ccx_info
    ccx.clm_ongoing = False
    ccx.clm_set_lv = CLM_RELEASE
    ccx.clm_app = CLM_BACKGROUND


def phydm_clm_racing_ctrl(t, clm_lv: int) -> int:
    """phydm_clm_racing_ctrl (phydm_ccx.c:1128-1151)."""
    ccx = t.dm_ccx_info
    set_result = PHYDM_SET_SUCCESS
    if ccx.clm_ongoing:
        if clm_lv <= ccx.clm_set_lv:
            set_result = PHYDM_SET_FAIL
        else:
            phydm_ccx_hw_restart(t)
            ccx.clm_ongoing = False
    if set_result:
        ccx.clm_set_lv = clm_lv
    return set_result


def phydm_clm_setting(t, clm_period: int) -> None:
    """phydm_clm_setting (phydm_ccx.c:1206-1229), 11AC."""
    ccx = t.dm_ccx_info
    if ccx.clm_period != clm_period:
        sipi.set_bb_reg(t, 0x0990, 0xFFFF, clm_period)
        ccx.clm_period = clm_period


def phydm_clm_trigger(t) -> None:
    """phydm_clm_trigger (phydm_ccx.c:1231-1253), 11AC."""
    ccx = t.dm_ccx_info
    sipi.set_bb_reg(t, 0x0994, 1 << 0, 0x0)
    sipi.set_bb_reg(t, 0x0994, 1 << 0, 0x1)
    ccx.clm_trigger_time = t.phydm_sys_up_time
    ccx.clm_ongoing = True


def phydm_clm_get_result(t) -> bool:
    """phydm_clm_get_result (phydm_ccx.c:1303-1344) with phydm_clm_check_rdy (:1256-1286), 11AC."""
    ccx = t.dm_ccx_info
    sipi.set_bb_reg(t, 0x0994, 1 << 0, 0x0)
    if not sipi.get_bb_reg(t, 0x0FA4, 1 << 16):
        phydm_clm_racing_release(t)
        return False
    ccx.clm_result = sipi.get_bb_reg(t, 0x0FA4, 0xFFFF)
    phydm_clm_racing_release(t)
    return True


def phydm_clm_mntr_racing_chk(t) -> bool:
    """phydm_clm_mntr_racing_chk (phydm_ccx.c:1378-1402)."""
    ccx = t.dm_ccx_info
    sys_return_time = ccx.clm_trigger_time + MAX_ENV_MNTR_TIME
    return ccx.clm_app != CLM_BACKGROUND and sys_return_time > t.phydm_sys_up_time


def phydm_clm_mntr_chk(t, monitor_time: int) -> bool:
    """phydm_clm_mntr_chk (phydm_ccx.c:1405-1433), CLM_DRIVER_MNTR, with phydm_clm_mntr_set (:1347-1375)."""
    ccx = t.dm_ccx_info
    if phydm_clm_mntr_racing_chk(t):
        return False
    if monitor_time == 0:
        return False
    if phydm_clm_racing_ctrl(t, CLM_LV_1) == PHYDM_SET_FAIL:
        return False
    if monitor_time >= 262:
        clm_period = CLM_PERIOD_MAX
    else:
        clm_period = monitor_time * MS_TO_4US_RATIO
    ccx.clm_app = CLM_BACKGROUND
    phydm_clm_setting(t, clm_period)
    return True


def phydm_clm_mntr_result(t) -> bool:
    """phydm_clm_mntr_result (phydm_ccx.c:1436-1474), CLM_DRIVER_MNTR. phydm_clm_get_utility is software only."""
    if phydm_clm_mntr_racing_chk(t):
        return False
    return phydm_clm_get_result(t)


def phydm_clm_init(t) -> None:
    """phydm_clm_init (phydm_ccx.c:1490-1502)."""
    ccx = t.dm_ccx_info
    ccx.clm_ongoing = False
    ccx.clm_period = 0
    phydm_clm_setting(t, 65535)


def phydm_fahm_racing_release(t) -> None:
    """phydm_fahm_racing_release (phydm_ccx.c:1770-1787). The DIG resume needs a fahm_app other than
    BACKGROUND/ACS, set only by the debug trigger."""
    ccx = t.dm_ccx_info
    ccx.fahm_ongoing = False
    ccx.fahm_set_lv = FAHM_RELEASE
    ccx.fahm_app = FAHM_BACKGROUND


def phydm_fahm_racing_ctrl(t, lv: int) -> int:
    """phydm_fahm_racing_ctrl (phydm_ccx.c:1789-1812)."""
    ccx = t.dm_ccx_info
    set_result = PHYDM_SET_SUCCESS
    if ccx.fahm_ongoing:
        if lv <= ccx.fahm_set_lv:
            set_result = PHYDM_SET_FAIL
        else:
            phydm_ccx_hw_restart(t)
            ccx.fahm_ongoing = False
    if set_result:
        ccx.fahm_set_lv = lv
    return set_result


def phydm_fahm_trigger(t) -> None:
    """phydm_fahm_trigger (phydm_ccx.c:1814-1842), PHYDM_IC_AC."""
    ccx = t.dm_ccx_info
    sipi.set_bb_reg(t, 0x0994, 1 << 2, 0)
    sipi.set_bb_reg(t, 0x0994, 1 << 2, 1)
    ccx.fahm_trigger_time = t.phydm_sys_up_time
    ccx.fahm_ongoing = True


def phydm_fahm_get_result(t) -> bool:
    """phydm_fahm_get_result (phydm_ccx.c:1948-2022) with phydm_fahm_check_rdy (:1845-1874), PHYDM_IC_AC."""
    ccx = t.dm_ccx_info
    if not sipi.get_bb_reg(t, 0x1F98, 1 << 31):
        phydm_fahm_racing_release(t)
        return False
    fahm_rpt_sum_tmp = 0
    for i in range(6):
        value32 = sipi.get_bb_reg(t, 0x1F80 + (i << 2), MASKDWORD)
        ccx.fahm_result[i * 2] = value32 & 0xFFFF
        ccx.fahm_result[i * 2 + 1] = (value32 & 0xFFFF0000) >> 16
        fahm_rpt_sum_tmp += ccx.fahm_result[i * 2] + ccx.fahm_result[i * 2 + 1]
    ccx.fahm_result_sum = fahm_rpt_sum_tmp & 0xFFFF
    ccx.fahm_denom_result = sipi.get_bb_reg(t, 0x1F98, 0xFFFF)
    phydm_fahm_racing_release(t)
    if fahm_rpt_sum_tmp > 0xFFFF:
        return False
    return True


def phydm_fahm_set_th_reg(t) -> None:
    """phydm_fahm_set_th_reg (phydm_ccx.c:2024-2077), PHYDM_IC_AC."""
    th = t.dm_ccx_info.fahm_th
    sipi.set_bb_reg(t, 0x1C38, 0xFFFFFF00, BYTE_2_DWORD(0, th[2], th[1], th[0]))
    sipi.set_bb_reg(t, 0x1C78, 0xFFFFFF00, BYTE_2_DWORD(0, th[5], th[4], th[3]))
    sipi.set_bb_reg(t, 0x1C7C, 0xFFFF0000, BYTE_2_DWORD(0, 0, th[7], th[6]))
    sipi.set_bb_reg(t, 0x1CB8, 0xFFFFFF00, BYTE_2_DWORD(0, th[10], th[9], th[8]))


def phydm_fahm_th_update_chk(t) -> tuple[bool, list[int], int]:
    """phydm_fahm_th_update_chk (phydm_ccx.c:2080-2153), FAHM_BACKGROUND (the other applications come from the ACS
    and debug triggers). Returns (is_update, fahm_th, igi_new)."""
    ccx = t.dm_ccx_info
    igi_curr = sipi.get_bb_reg(t, 0x0C50, 0x7F)   # phydm_get_igi(dm, BB_PATH_A)
    th_tmp = (igi_curr - CCA_CAP) & 0xFF
    th_step = 2
    fahm_th = [0] * FAHM_TH_NUM
    if igi_curr < 0x10:
        return False, fahm_th, 0
    if ccx.fahm_igi != igi_curr or ccx.fahm_app != FAHM_BACKGROUND:
        fahm_th[0] = IGI_2_NHM_TH(th_tmp) & 0xFF
        for i in range(1, 11):
            fahm_th[i] = (fahm_th[0] + IGI_2_NHM_TH(th_step * i)) & 0xFF
        return True, fahm_th, igi_curr
    return False, fahm_th, 0


def phydm_fahm_set(t, numer_opt: int, denom_opt: int, period: int) -> None:
    """phydm_fahm_set (phydm_ccx.c:2155-2252), PHYDM_IC_AC, FAHM_BACKGROUND (DIG free run)."""
    ccx = t.dm_ccx_info
    if numer_opt != ccx.fahm_numer_opt or denom_opt != ccx.fahm_denom_opt:
        sipi.set_bb_reg(t, 0x0994, 0xE0, numer_opt)
        sipi.set_bb_reg(t, 0x0994, 0x7000, denom_opt)
        ccx.fahm_numer_opt = numer_opt
        ccx.fahm_denom_opt = denom_opt
        ccx.fahm_inclu_cck = ((numer_opt | denom_opt) & FAHM_INCLU_FA) == 0
        sipi.set_bb_reg(t, 0x0994, 1 << 4, int(ccx.fahm_inclu_cck))
    if period != ccx.fahm_period:
        sipi.set_bb_reg(t, 0x1CF8, 0xFFFF00, period)
        ccx.fahm_period = period
    is_update, fahm_th, igi = phydm_fahm_th_update_chk(t)
    if is_update:
        ccx.fahm_app = FAHM_BACKGROUND
        ccx.fahm_igi = igi
        ccx.fahm_th = fahm_th
        phydm_fahm_set_th_reg(t)


def phydm_fahm_mntr_racing_chk(t) -> bool:
    """phydm_fahm_mntr_racing_chk (phydm_ccx.c:2285-2309)."""
    ccx = t.dm_ccx_info
    sys_return_time = ccx.fahm_trigger_time + MAX_ENV_MNTR_TIME
    return ccx.fahm_app != FAHM_BACKGROUND and sys_return_time > t.phydm_sys_up_time


def phydm_fahm_mntr_chk(t, monitor_time: int) -> bool:
    """phydm_fahm_mntr_chk (phydm_ccx.c:2312-2335) with phydm_fahm_mntr_set (:2255-2282)."""
    if phydm_fahm_mntr_racing_chk(t):
        return False
    if monitor_time == 0:
        return False
    if phydm_fahm_racing_ctrl(t, FAHM_LV_1) == PHYDM_SET_FAIL:
        return False
    if monitor_time >= 262:
        fahm_time = FAHM_PERIOD_MAX
    else:
        fahm_time = monitor_time * MS_TO_4US_RATIO
    phydm_fahm_set(t, FAHM_INCLU_FA, FAHM_INCLU_CRC_ERR, fahm_time)
    return True


def phydm_fahm_mntr_result(t) -> bool:
    """phydm_fahm_mntr_result (phydm_ccx.c:2338-2357). phydm_fahm_get_utility is software only."""
    if phydm_fahm_mntr_racing_chk(t):
        return False
    return phydm_fahm_get_result(t)


def phydm_fahm_init(t) -> None:
    """phydm_fahm_init (phydm_ccx.c:2359-2404), PHYDM_IC_AC."""
    ccx = t.dm_ccx_info
    ccx.fahm_app = FAHM_BACKGROUND
    ccx.fahm_igi = 0xFF
    ccx.fahm_ongoing = False
    ccx.fahm_set_lv = FAHM_RELEASE
    is_update, fahm_th, igi = phydm_fahm_th_update_chk(t)
    if is_update:
        ccx.fahm_th = fahm_th
        ccx.fahm_igi = igi
        phydm_fahm_set_th_reg(t)
    ccx.fahm_period = 0
    ccx.fahm_numer_opt = 0
    ccx.fahm_denom_opt = 0
    ccx.fahm_inclu_cck = False
    sipi.set_bb_reg(t, 0x0994, 1 << 3, 1)


def phydm_env_mntr_result_watchdog(t) -> None:
    """phydm_env_mntr_result_watchdog (phydm_ccx.c:3377-3412); IFS_CLM is not built for 8822B."""
    ccx = t.dm_ccx_info
    ccx.ccx_watchdog_result = 0
    if phydm_nhm_mntr_result(t):
        ccx.ccx_watchdog_result |= NHM_SUCCESS
    if phydm_clm_mntr_result(t):
        ccx.ccx_watchdog_result |= CLM_SUCCESS
    if phydm_fahm_mntr_result(t):
        ccx.ccx_watchdog_result |= FAHM_SUCCESS


def phydm_env_mntr_set_watchdog(t) -> None:
    """phydm_env_mntr_set_watchdog (phydm_ccx.c:3414-3445); IFS_CLM is not built for 8822B."""
    if phydm_nhm_mntr_chk(t, 262):
        phydm_nhm_trigger(t)
    if phydm_clm_mntr_chk(t, 262):
        phydm_clm_trigger(t)
    if phydm_fahm_mntr_chk(t, 262):
        phydm_fahm_trigger(t)


@dataclass
class HalRf:
    """struct _hal_rf_ (halrf.h), dm->rf_table: the fields the TX power tracking reads."""
    eeprom_thermal: int = 0         # HALRF_CMNINFO_EEPROM_THERMAL_VALUE (hal_dm.c:446)
    p_rate_index: int = 0           # HALRF_CMNINFO_RATE_INDEX (hal_dm.c:1910-1913)


@dataclass
class DmRfCalibrationStruct:
    """struct dm_rf_calibration_struct (halrf_powertracking_ce.h:92-294), dm->rf_calibrate_info: the fields the 8822B
    TX power tracking init, clear, table load and callback touch."""
    tx_powercount: int = 0
    is_txpowertracking_init: bool = False
    is_txpowertracking: bool = False
    txpowertrack_control: int = 0
    tm_trigger: int = 0
    thermal_value: int = 0
    thermal_value_lck: int = 0
    thermal_value_iqk: int = 0
    thermal_value_delta: int = 0
    thermal_value_avg: list[int] = field(default_factory=lambda: [0] * AVG_THERMAL_NUM)
    thermal_value_avg_index: int = 0
    txpowertracking_callback_cnt: int = 0
    CCK_index: int = 0
    OFDM_index: list[int] = field(default_factory=lambda: [0] * RF_PATH_MAX)
    power_index_offset: list[int] = field(default_factory=lambda: [0] * RF_PATH_MAX)
    delta_power_index: list[int] = field(default_factory=lambda: [0] * RF_PATH_MAX)
    delta_power_index_last: list[int] = field(default_factory=lambda: [0] * RF_PATH_MAX)
    delta_swing_table_idx_2g_cck_a_p: list[int] = field(default_factory=lambda: [0] * DELTA_SWINGIDX_SIZE)
    delta_swing_table_idx_2g_cck_a_n: list[int] = field(default_factory=lambda: [0] * DELTA_SWINGIDX_SIZE)
    delta_swing_table_idx_2g_cck_b_p: list[int] = field(default_factory=lambda: [0] * DELTA_SWINGIDX_SIZE)
    delta_swing_table_idx_2g_cck_b_n: list[int] = field(default_factory=lambda: [0] * DELTA_SWINGIDX_SIZE)
    delta_swing_table_idx_2ga_p: list[int] = field(default_factory=lambda: [0] * DELTA_SWINGIDX_SIZE)
    delta_swing_table_idx_2ga_n: list[int] = field(default_factory=lambda: [0] * DELTA_SWINGIDX_SIZE)
    delta_swing_table_idx_2gb_p: list[int] = field(default_factory=lambda: [0] * DELTA_SWINGIDX_SIZE)
    delta_swing_table_idx_2gb_n: list[int] = field(default_factory=lambda: [0] * DELTA_SWINGIDX_SIZE)
    delta_swing_table_idx_5ga_p: list[list[int]] = field(default_factory=lambda: [[0] * DELTA_SWINGIDX_SIZE for _ in range(BAND_NUM)])
    delta_swing_table_idx_5ga_n: list[list[int]] = field(default_factory=lambda: [[0] * DELTA_SWINGIDX_SIZE for _ in range(BAND_NUM)])
    delta_swing_table_idx_5gb_p: list[list[int]] = field(default_factory=lambda: [[0] * DELTA_SWINGIDX_SIZE for _ in range(BAND_NUM)])
    delta_swing_table_idx_5gb_n: list[list[int]] = field(default_factory=lambda: [[0] * DELTA_SWINGIDX_SIZE for _ in range(BAND_NUM)])
    bb_swing_idx_ofdm: list[int] = field(default_factory=lambda: [0] * RF_PATH_MAX)
    bb_swing_idx_ofdm_base: list[int] = field(default_factory=lambda: [0] * RF_PATH_MAX)
    default_bb_swing_index_flag: bool = False
    bb_swing_idx_cck: int = 0
    bb_swing_idx_cck_base: int = 0
    default_ofdm_index: int = 0
    default_cck_index: int = 0
    default_txagc_index: int = 0
    absolute_ofdm_swing_idx: list[int] = field(default_factory=lambda: [0] * RF_PATH_MAX)
    remnant_ofdm_swing_idx: list[int] = field(default_factory=lambda: [0] * RF_PATH_MAX)
    remnant_cck_swing_idx: int = 0
    modify_tx_agc_value_cck: int = 0
    modify_tx_agc_value_ofdm: int = 0
    modify_tx_agc_flag_path_a: bool = False
    modify_tx_agc_flag_path_b: bool = False
    modify_tx_agc_flag_path_c: bool = False
    modify_tx_agc_flag_path_d: bool = False
    kfree_offset: list[int] = field(default_factory=lambda: [0] * RF_PATH_MAX)


def odm_clear_txpowertracking_state(t) -> None:
    """odm_clear_txpowertracking_state (halphyrf_ce.c:134-169)."""
    rf = t.rf_table
    cali_info = t.rf_calibrate_info
    cali_info.bb_swing_idx_cck_base = cali_info.default_cck_index
    cali_info.bb_swing_idx_cck = cali_info.default_cck_index
    cali_info.CCK_index = 0
    for p in range(sipi.RF_PATH_A, RF_PATH_MAX):
        cali_info.bb_swing_idx_ofdm_base[p] = cali_info.default_ofdm_index
        cali_info.bb_swing_idx_ofdm[p] = cali_info.default_ofdm_index
        cali_info.OFDM_index[p] = cali_info.default_ofdm_index
        cali_info.power_index_offset[p] = 0
        cali_info.delta_power_index[p] = 0
        cali_info.delta_power_index_last[p] = 0
        cali_info.absolute_ofdm_swing_idx[p] = 0
        cali_info.remnant_ofdm_swing_idx[p] = 0
        cali_info.kfree_offset[p] = 0
    cali_info.modify_tx_agc_flag_path_a = False
    cali_info.modify_tx_agc_flag_path_b = False
    cali_info.modify_tx_agc_flag_path_c = False
    cali_info.modify_tx_agc_flag_path_d = False
    cali_info.remnant_cck_swing_idx = 0
    cali_info.thermal_value = rf.eeprom_thermal
    cali_info.modify_tx_agc_value_cck = 0
    cali_info.modify_tx_agc_value_ofdm = 0


def phydm_get_thermal_offset(t) -> int:
    """phydm_get_thermal_offset (halrf_kfree.c:3768-3777)."""
    power_trim_info = t.power_trim_data
    if power_trim_info.flag & KFREE_FLAG_THERMAL_K_ON:
        return power_trim_info.thermal
    return 0


def get_delta_swing_table_8822b(t) -> tuple[list[int], list[int], list[int], list[int]]:
    """get_delta_swing_table_8822b (halrf_8822b.c:377-423), not AP: (up_a, down_a, up_b, down_b)."""
    cali_info = t.rf_calibrate_info
    channel = t.current_channel
    temperature_up_a = cali_info.delta_swing_table_idx_2ga_p
    temperature_down_a = cali_info.delta_swing_table_idx_2ga_n
    temperature_up_b = cali_info.delta_swing_table_idx_2gb_p
    temperature_down_b = cali_info.delta_swing_table_idx_2gb_n
    if 36 <= channel <= 64:
        band = 0
    elif 100 <= channel <= 144:
        band = 1
    elif 149 <= channel <= 177:
        band = 2
    else:
        return temperature_up_a, temperature_down_a, temperature_up_b, temperature_down_b
    temperature_up_a = cali_info.delta_swing_table_idx_5ga_p[band]
    temperature_down_a = cali_info.delta_swing_table_idx_5ga_n[band]
    temperature_up_b = cali_info.delta_swing_table_idx_5gb_p[band]
    temperature_down_b = cali_info.delta_swing_table_idx_5gb_n[band]
    return temperature_up_a, temperature_down_a, temperature_up_b, temperature_down_b


def odm_get_tracking_table(t, thermal_value: int, delta: int) -> None:
    """odm_get_tracking_table (halphyrf_ce.c:171-369) for the 8822B: two paths, no xtal table."""
    cali_info = t.rf_calibrate_info
    rf = t.rf_table
    pwrtrk_tab_up_a, pwrtrk_tab_down_a, pwrtrk_tab_up_b, pwrtrk_tab_down_b = get_delta_swing_table_8822b(t)
    if thermal_value > rf.eeprom_thermal:
        for p in range(sipi.RF_PATH_A, MAX_PATH_NUM_8822B):
            cali_info.delta_power_index_last[p] = cali_info.delta_power_index[p]
            if p == sipi.RF_PATH_B:
                cali_info.delta_power_index[p] = pwrtrk_tab_up_b[delta]
                cali_info.absolute_ofdm_swing_idx[p] = pwrtrk_tab_up_b[delta]
            else:
                cali_info.delta_power_index[p] = pwrtrk_tab_up_a[delta]
                cali_info.absolute_ofdm_swing_idx[p] = pwrtrk_tab_up_a[delta]
    else:
        for p in range(sipi.RF_PATH_A, MAX_PATH_NUM_8822B):
            cali_info.delta_power_index_last[p] = cali_info.delta_power_index[p]
            if p == sipi.RF_PATH_B:
                cali_info.delta_power_index[p] = -1 * pwrtrk_tab_down_b[delta]
                cali_info.absolute_ofdm_swing_idx[p] = -1 * pwrtrk_tab_down_b[delta]
            else:
                cali_info.delta_power_index[p] = -1 * pwrtrk_tab_down_a[delta]
                cali_info.absolute_ofdm_swing_idx[p] = -1 * pwrtrk_tab_down_a[delta]


def get_mix_mode_tx_agc_bb_swing_offset_8822b(t, rf_path: int, tx_power_index_offset: int) -> None:
    """get_mix_mode_tx_agc_bb_swing_offset_8822b (halrf_8822b.c:72-135)."""
    cali_info = t.rf_calibrate_info
    bb_swing_upper_bound = (cali_info.default_ofdm_index + 10) & 0xFF
    bb_swing_lower_bound = 0
    tx_agc_index = 0
    tx_bb_swing_index = cali_info.default_ofdm_index
    if tx_power_index_offset > 0xF:
        tx_power_index_offset = 0xF
    if 0 <= cali_info.absolute_ofdm_swing_idx[rf_path] <= tx_power_index_offset:
        tx_agc_index = cali_info.absolute_ofdm_swing_idx[rf_path]
        tx_bb_swing_index = cali_info.default_ofdm_index
    elif cali_info.absolute_ofdm_swing_idx[rf_path] > tx_power_index_offset:
        tx_agc_index = tx_power_index_offset
        cali_info.remnant_ofdm_swing_idx[rf_path] = _s8(cali_info.absolute_ofdm_swing_idx[rf_path]
                                                       - tx_power_index_offset)
        tx_bb_swing_index = (cali_info.default_ofdm_index + cali_info.remnant_ofdm_swing_idx[rf_path]) & 0xFF
        if tx_bb_swing_index > bb_swing_upper_bound:
            tx_bb_swing_index = bb_swing_upper_bound
    else:
        tx_agc_index = 0
        if cali_info.default_ofdm_index > cali_info.absolute_ofdm_swing_idx[rf_path] * -1:
            tx_bb_swing_index = (cali_info.default_ofdm_index + cali_info.absolute_ofdm_swing_idx[rf_path]) & 0xFF
        else:
            tx_bb_swing_index = bb_swing_lower_bound
        if tx_bb_swing_index < bb_swing_lower_bound:
            tx_bb_swing_index = bb_swing_lower_bound
    cali_info.absolute_ofdm_swing_idx[rf_path] = tx_agc_index
    cali_info.bb_swing_idx_ofdm[rf_path] = tx_bb_swing_index


def odm_pwrtrack_method_set_pwr8822b(t, rf_path: int, tx_pwr_idx_offset: int) -> None:
    """odm_pwrtrack_method_set_pwr8822b (halrf_8822b.c:137-197), the MIX_MODE arm odm_pwrtrk_method takes for the
    8822B (halphyrf_ce.c:380-388). The RF_DBG register reads are off: rf_dbg_comp lacks DBG_RF_TX_PWR_TRACK
    (halrf_debug.c:372-394, halrf_debug.h:84-91)."""
    cali_info = t.rf_calibrate_info
    if rf_path == sipi.RF_PATH_A:
        tmp_reg1 = 0x0C94
        tmp_reg2 = REG_A_TX_SCALE_JAGUAR
    elif rf_path == sipi.RF_PATH_B:
        tmp_reg1 = 0x0E94
        tmp_reg2 = REG_B_TX_SCALE_JAGUAR
    else:
        return
    get_mix_mode_tx_agc_bb_swing_offset_8822b(t, rf_path, tx_pwr_idx_offset)
    bb_swing_idx_ofdm = cali_info.bb_swing_idx_ofdm[rf_path]
    sipi.set_bb_reg(t, tmp_reg1, (1 << 29) | (1 << 28) | (1 << 27) | (1 << 26) | (1 << 25),
                    cali_info.absolute_ofdm_swing_idx[rf_path])
    sipi.set_bb_reg(t, tmp_reg2, 0xFFE00000, tx_scaling_table_jaguar[bb_swing_idx_ofdm])


def odm_tx_pwr_track_set_pwr8822b(t, rf_path: int) -> None:
    """odm_tx_pwr_track_set_pwr8822b (halrf_8822b.c:199-375), CE, mp_mode 0, forced_data_rate 0 (ForcedDataRate,
    hal_dm.c:471) and no linked client (phydm.c:476-479): tx_rate is rf->p_rate_index. odm_get_tx_power_index
    (phydm_interface.c:1170-1192) is phy_get_tx_power_index at *dm->channel, BW20."""
    rf = t.rf_table
    tx_rate = rf.p_rate_index
    tx_pwr_idx = txpower.phy_get_tx_power_index(t, t.txpwr_pg, rf_path, tx_rate, t.current_channel)
    if tx_pwr_idx >= 63:
        tx_pwr_idx = 63
    tx_pwr_idx_offset = 63 - tx_pwr_idx
    odm_pwrtrack_method_set_pwr8822b(t, rf_path, tx_pwr_idx_offset)


def odm_pwrtrk_method(t) -> None:
    """odm_pwrtrk_method (halphyrf_ce.c:371-404): MIX_MODE on every path for the 8822B."""
    for p in range(sipi.RF_PATH_A, MAX_PATH_NUM_8822B):
        odm_tx_pwr_track_set_pwr8822b(t, p)


def odm_txpowertracking_callback_thermal_meter(t) -> None:
    """odm_txpowertracking_callback_thermal_meter (halphyrf_ce.c:406-853), CE, configure_txpower_track_8822b
    (halrf_8822b.c:488-507). The LCK step (:556-576) does no IO on the 8822B and only it reads thermal_value_lck;
    the IQK step (:792-809) needs dm->is_linked; the xtal tracking is for other ICs."""
    rf = t.rf_table
    cali_info = t.rf_calibrate_info
    cali_info.txpowertracking_callback_cnt += 1
    cali_info.is_txpowertracking_init = True
    thermal_value = sipi.read_rf_reg(t, sipi.RF_PATH_A, RF_T_METER_8822B, 0xFC00)
    thermal_value_temp = _s8(thermal_value + phydm_get_thermal_offset(t))
    if thermal_value_temp > 63:
        thermal_value = 63
    elif thermal_value_temp < 0:
        thermal_value = 0
    else:
        thermal_value = thermal_value_temp
    if not cali_info.txpowertrack_control:
        return
    if rf.eeprom_thermal == 0xFF:
        return
    cali_info.thermal_value_avg[cali_info.thermal_value_avg_index] = thermal_value
    cali_info.thermal_value_avg_index += 1
    if cali_info.thermal_value_avg_index == AVG_THERMAL_NUM_8822B:
        cali_info.thermal_value_avg_index = 0
    thermal_value_avg = 0
    thermal_value_avg_count = 0
    for i in range(AVG_THERMAL_NUM_8822B):
        if cali_info.thermal_value_avg[i]:
            thermal_value_avg += cali_info.thermal_value_avg[i]
            thermal_value_avg_count += 1
    if thermal_value_avg_count:
        thermal_value = (thermal_value_avg // thermal_value_avg_count) & 0xFF
        cali_info.thermal_value_delta = _s8(thermal_value - rf.eeprom_thermal)
    if thermal_value > cali_info.thermal_value:
        delta = thermal_value - cali_info.thermal_value
    else:
        delta = cali_info.thermal_value - thermal_value
    if delta > 0 and cali_info.txpowertrack_control:
        if thermal_value > rf.eeprom_thermal:
            delta = thermal_value - rf.eeprom_thermal
        else:
            delta = rf.eeprom_thermal - thermal_value
        if delta >= TXPWR_TRACK_TABLE_SIZE:
            delta = TXPWR_TRACK_TABLE_SIZE - 1
        odm_get_tracking_table(t, thermal_value, delta)
        for p in range(sipi.RF_PATH_A, MAX_PATH_NUM_8822B):
            if cali_info.delta_power_index[p] == cali_info.delta_power_index_last[p]:
                cali_info.power_index_offset[p] = 0
            else:
                cali_info.power_index_offset[p] = _s8(cali_info.delta_power_index[p]
                                                      - cali_info.delta_power_index_last[p])
    else:
        for p in range(sipi.RF_PATH_A, MAX_PATH_NUM_8822B):
            cali_info.power_index_offset[p] = 0
    if any(power_index_offset != 0 for power_index_offset in cali_info.power_index_offset):
        odm_pwrtrk_method(t)                       # both arms of the PG-thermal compare (:733-748)
    cali_info.thermal_value = thermal_value


def odm_txpowertracking_check_ce(t) -> None:
    """odm_txpowertracking_check_ce (halrf_powertracking_ce.c:819-890) for the 8822B. rf_supportability carries
    HAL_RF_TX_PWR_TRACK (halrf_supportability_init, halrf.c:1251-1258, rtw_halrf_ability 0xffffffff os_intfs.c:913)
    and power_track_type stays 0 (set only by halrf_set_tssi_enable, halrf.c:3550-3562)."""
    cali_info = t.rf_calibrate_info
    if not cali_info.tm_trigger:
        sipi.set_rf_reg(t, sipi.RF_PATH_A, RF_T_METER_NEW, (1 << 17) | (1 << 16), 0x03)
        cali_info.tm_trigger = 1
        return
    odm_txpowertracking_callback_thermal_meter(t)
    cali_info.tm_trigger = 0


def halrf_watchdog(t) -> None:
    """halrf_watchdog (halrf.c:1404-1423) -> phydm_rf_watchdog (halphyrf_ce.c:1169-1180) -> odm_txpowertracking_check
    (halrf_powertracking_ce.c:792-817). The DPK/IQK/TSSI in-progress flags are set only while those calibrations run
    inside connect or a tune; halrf_dpk_track returns: dpk_path_ok is 0 and HAL_RF_DPK_TRACK is off (halrf.c:2865-2875)."""
    odm_txpowertracking_check_ce(t)


def phydm_watchdog(t, st: DigState) -> FaCnt:
    """phydm_watchdog (phydm.c:2384-2480), unlinked, 8822B support_ability (phydm.c:1149-1163). No IO:
    phydm_rssi_monitor_check, the debug messages, phydm_receiver_blocking (not built for 8822B),
    phydm_noisy_detection, phydm_update_power_training_state / phydm_tx_path_diversity (abilities off),
    phydm_cfo_tracking (crystal_cap already at def_x_cap), phydm_adaptive_soml (ability off), odm_dtc
    (CONFIG_DM_RESP_TXAGC off), phydm_common_info_self_reset."""
    t.phydm_sys_up_time += PHYDM_WATCH_DOG_PERIOD    # phydm_common_info_self_update (phydm.c:485)
    phydm_get_condi_num_8822b(t)                     # phydm_phy_info_update
    phydm_hwsetting_8822b(t)                         # phydm_hw_setting
    phydm_env_mntr_result_watchdog(t)
    phydm_false_alarm_counter_statistics(t)
    fa = t.false_alm_cnt
    phydm_dig(t, st, fa)
    cck_pd_th(t, st, fa)                             # phydm_cck_pd_th
    adaptivity(t, st)                                # phydm_adaptivity
    phydm_rrsr_mask(t)                               # phydm_ra_info_watchdog (phydm.c:2435)
    halrf_watchdog(t)
    phydm_bw_fixed_setting(t)                        # phydm_dyn_bw_indication (phydm.c:3802-3824), unlinked
    phydm_env_mntr_set_watchdog(t)
    return fa


def _rtw_phydm_pwr_tracking_rate_check(t) -> int:
    """_rtw_phydm_pwr_tracking_rate_check (hal_dm.c:1722-1763), one interface up, P2P role disabled. pmlmeext->tx_rate
    is init_mlme_ext_priv_value's IEEE80211_CCK_RATE_1MB (rtw_mlme_ext.c:1362-1365: rtw_channel 1, WIRELESS_MODE_MAX);
    update_mgnt_tx_rate runs only on join, AP start and P2P (rtw_wlan_util.c:3213-3215, 3517-3520)."""
    tx_rate = 0xFF
    if_tx_rate = IEEE80211_CCK_RATE_1MB
    if if_tx_rate < tx_rate:
        if t.current_channel > 14:
            if not txpower.IS_CCK_RATE(if_tx_rate):
                tx_rate = if_tx_rate
        else:
            tx_rate = if_tx_rate
    if tx_rate == 0xFF:
        tx_rate = IEEE80211_OFDM_RATE_6MB
    return tx_rate


def rtl8822b_phy_haldm_watchdog(t) -> FaCnt:
    """rtl8822b_phy_haldm_watchdog (rtl8822b_phy.c:485-579), FW not in LPS. HW_VAR_FWLPS_RF_ON
    (rtl8822b_ops.c:2730-2753) reads REG_RCR (hal_com.c:3527-3535) unless surprise-removed; bFwPSAwake gates only
    check_rxfifo_full, no IO with rtw_check_hw_status = 0 (os_intfs.c:348). rtw_phydm_watchdog (hal_dm.c:1860-1936)
    does no IO before phydm_watchdog; unlinked, it sets HALRF_CMNINFO_RATE_INDEX (hal_dm.c:1910-1913)."""
    if not t.surprise_removed:
        t.read32(REG_RCR)
    t.rf_table.p_rate_index = _rtw_phydm_pwr_tracking_rate_check(t)
    return phydm_watchdog(t, t.dm_dig_table)
