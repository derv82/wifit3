"""RTL8821CU PHYDM dynamic-mechanism init — ``rtl8821c_phy_init_haldm``.

[SRC] hal/rtl8821c/rtl8821c_dm.c:174 ``rtl8821c_phy_init_haldm`` -> ``rtw_phydm_init``
(hal_dm.c:1594) -> ``odm_dm_init`` (phydm.c:1786). ``odm_dm_init`` calls ~35 sub-inits; on this
1T1R 8821C most are software-only state (no register I/O — not ported), and a handful write/read
BB regs. We port the wire-touching ones in the order the cold-boot capture shows.

Two traps this phase carries (vs the flat tables already done): the writes derive from chip/EFUSE
state (port the computing logic, not a transcription), and the wire order is NOT the source
call-list order (e.g. 0x19a8 is written by ``phydm_init_soft_ml_setting``, reached from
``phydm_common_info_self_init``, so it lands right after the opening CCK reads).

Wire-silent for this card, in call order before the first op (verified against source, not ported):
``halrf_init`` (every sub-fn IC-gated to non-8821C or mp_mode-gated), ``phydm_supportability_init``,
``phydm_pause_func_init``, ``phydm_rfe_init`` — none touch a register here. No IQK/calibration in
this window (triggered later, on channel-set / watchdog).
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from .bb import set_bb_reg
from .rf import write_rf, write_rf_masked

_MASKDWORD = 0xFFFFFFFF
_SWITCH_TO_BTG = 0                 # [SRC] phydm_hal_api8821c.h rf_set enum

# --- phydm_common_info_self_init register I/O [SRC] phydm.c:238 -------------
R_0xa9c = 0x0A9C                   # CCK new-AGC check [SRC] phydm.c phydm_cck_new_agc_chk
_BIT_CCK_NEW_AGC = 1 << 17
R_0x804 = 0x0804                   # CCK_RPT_FORMAT [SRC] phydm_regdefine11ac.h:35
_BIT_CCK_RPT_FORMAT = 1 << 16      # [SRC] phydm_regdefine11ac.h:104
R_0x808 = 0x0808                   # BB_RX_PATH [SRC] phydm_regdefine11ac.h:36
_MASK_BB_RX_PATH = 0xF             # [SRC] phydm_regdefine11ac.h:105
R_0x19a8 = 0x19A8                  # soft-ML setting [SRC] phydm_soml.c phydm_init_soft_ml_setting
_SOML_MASK = (1 << 31) | (1 << 30) | (1 << 29) | (1 << 28)
_SOML_VAL = 0xD

# --- phydm_dig_init register I/O [SRC] phydm_dig.c:980 ----------------------
R_0xc50 = 0x0C50                   # IGI_A [SRC] phydm_regdefine11ac.h:62
_MASK_IGI = 0x7F                   # [SRC] phydm_regdefine11ac.h:100

# --- phydm_cck_pd_init (8821C = CCK_PD_IC_TYPE2) [SRC] phydm_cck_pd.c --------
R_0xaaa = 0x0AAA                   # aaa_default source (extend cca) [SRC] phydm_cck_pd.c
R_0xa2c = 0x0A2C                   # r_mrx / r_cca_mrc (cck_n_rx probe)
R_0xa08 = 0x0A08                   # cck pd_th field [4:0]<<16
R_0xaa8 = 0x0AA8                   # cck cs_ratio field [4:0]<<16
_CCK_PD_LV_1 = 1
# lv -> (cs_ratio add, 2R offset, pd_th) [SRC] phydm_set_cckpd_lv_type2
_CCKPD_LV2_PARAMS = {0: (0, 0, 0x3), 1: (2, 1, 0x7), 2: (4, 3, 0xD),
                     3: (6, 4, 0xD), 4: (8, 5, 0xD)}

# --- phydm_env_monitor_init (NHM/CLM/FAHM, 11AC) [SRC] phydm_ccx.c -----------
R_0x990 = 0x0990                   # CLM period (MASKLWORD)
R_0x994 = 0x0994                   # NHM/FAHM ctrl + nhm_th[10:9] + CRC-check
R_0x998 = 0x0998                   # nhm_th[3:0]
R_0x99c = 0x099C                   # nhm_th[7:4]
R_0x9a0 = 0x09A0                   # nhm_th[8] (MASKBYTE0)
R_0x1c38 = 0x1C38                  # fahm_th[2:0]
R_0x1c78 = 0x1C78                  # fahm_th[5:3]
R_0x1c7c = 0x1C7C                  # fahm_th[7:6]
R_0x1cb8 = 0x1CB8                  # fahm_th[10:8]
_CCA_CAP = 14                      # [SRC] phydm_ccx.h:41
_CLM_PERIOD_INIT = 65535           # phydm_clm_init -> phydm_clm_setting(65535)

# --- phydm_adaptivity_init (11AC, not PWDB_EDCCA) [SRC] phydm_adaptivity.c ---
R_0x944 = 0x0944                   # rx-source select for EDCCA [29:28]
R_0x8a4 = 0x08A4                   # EDCCA L2H[7:0] / H2L[15:8] threshold
R_0x520 = 0x0520                   # MAC: ignore-EDCCA bit15
R_0x524 = 0x0524                   # MAC: EDCCA count-down bit11
_EDCCA_NOLINK_TH = 0x7F            # phydm_set_edcca_threshold(0x7f, 0x7f) resume-to-no-link

# --- phydm_ra_info_init [SRC] phydm_rainfo.c --------------------------------
R_0x440 = 0x0440                   # RRSR (rrsr_val_init read)
# ARFR fallback tables for rate_id 16/18 (PHYDM_IC_RATEID_IDX_TYPE2) [SRC] phydm_arfr_table_init
_ARFR_WRITES = ((0x0494, 0xFE01F015), (0x0498, 0x40000000),
                (0x04A4, 0x003FF015), (0x04A8, 0x40000000))

# --- phydm_cfo_tracking_init [SRC] phydm_cfotracking.c ----------------------
R_0x10 = 0x0010                    # crystal-cap control-by-WiFi bit6

# --- phydm_rf_init (get_swing_index) + phydm_dc_cancellation [SRC] -----------
R_0xc1c = 0x0C1C                   # OFDM TX BB-swing (get_swing_index read)
TXSCALE_TABLE_SIZE = 37            # [SRC] halrf_powertracking_ce.h:34
tx_scaling_table_jaguar = (        # [SRC] halrf_powertracking_ce.c:538-576, -12.0 dB .. +6.0 dB
    0x081, 0x088, 0x090, 0x099, 0x0A2, 0x0AC, 0x0B6, 0x0C0, 0x0CC, 0x0D8, 0x0E5, 0x0F2, 0x101,
    0x110, 0x120, 0x131, 0x143, 0x156, 0x16A, 0x180, 0x197, 0x1AF, 0x1C8, 0x1E3, 0x200, 0x21E,
    0x23E, 0x261, 0x285, 0x2AB, 0x2D3, 0x2FE, 0x32B, 0x35C, 0x38E, 0x3C4, 0x3FE)
AVG_THERMAL_NUM = 8                # [SRC] halrf_powertracking_ce.h:45
MAX_PATH_NUM_8821C = 1             # [SRC] phydm_pre_define.h:67
R_0x198c = 0x198C                  # BB dbg-port clock enable [2:0]
R_0x8fc = 0x08FC                   # BB dbg-port index select
R_0xfa0 = 0x0FA0                   # BB dbg-port read-back value (11AC)
R_0x8f8 = 0x08F8                   # BB dbg-port header select [25:22]
R_0x522 = 0x0522                   # MAC TX-queue pause bitmap (1 byte)
R_0x838 = 0x0838                   # OFDM RX-CCA disable bit1
R_0xa04 = 0x0A04                   # CCK Tx-path enable [31:28]
R_0xc00 = 0x0C00                   # path-A 3-wire ctrl [3:0]
R_0xe00 = 0x0E00                   # path-B 3-wire ctrl [3:0]
R_0xa78 = 0x0A78                   # CCK DCNF disable (MASKBYTE1)
R_0x8b4 = 0x08B4                   # ck320 stop bit6
R_0xc10 = 0x0C10                   # path-A DC-cancel I (offset)
R_0xc14 = 0x0C14                   # path-A DC-cancel Q (offset)
R_0xa0c = 0x0A0C                   # CCK IGI for new-CCK-AGC (cck_new_agc only)
PHYDM_SET_FAIL = 0                 # [SRC] phydm_pre_define.h:39
PHYDM_SET_SUCCESS = 1              # [SRC] phydm_pre_define.h:40

# --- odm_dm_init tail: la_init / psd_init [SRC] phydm_adc_sampling.c, phydm_psd.c
R_0x7cc = 0x07CC                   # LA-mode buffer select (bit30 = full/half)
R_0x910 = 0x0910                   # PSD parameter register (11AC)


def get_bb_reg(t, addr: int, mask: int) -> int:
    """odm_get_bb_reg — full-dword read masked + right-shifted to the mask's lowest set bit."""
    shift = (mask & -mask).bit_length() - 1
    return (t.read32(addr) & mask) >> shift


@dataclass
class DmState:
    """PHYDM ``dm_struct`` state read/computed during ``odm_dm_init`` that later sub-inits key
    on (e.g. ``cck_new_agc`` selects CCK-PD register addresses). Filled incrementally."""
    cck_new_agc: bool = False
    is_cck_high_power: bool = False
    rf_path_rx_enable: int = 0
    cur_ig_value: int = 0
    aaa_default: int = 0
    cck_n_rx: int = 0xFF                # phydm_cck_pd_init [SRC] phydm_cck_pd.c:1710
    nhm_igi: int = 0xFF                 # phydm_nhm_init [SRC] phydm_ccx.c:1579
    fahm_igi: int = 0xFF                # phydm_fahm_init [SRC] phydm_ccx.c:613
    rrsr_val_init: int = 0


def _common_info_self_init(t, info, st: DmState) -> None:
    """phydm_common_info_self_init [SRC] phydm.c:238. ``phydm_init_cck_setting`` reads the
    CCK new-AGC flag (0xa9c) + the CCK report format (0x804); its CCK rx-antenna/path/lna/rssi
    helpers are all 1SS- or non-8821C-gated no-ops here. Then the BB_RX_PATH read (0x808) and
    ``phydm_init_soft_ml_setting`` (0x19a8). ``phydm_trx_antenna_setting_init`` is a 1SS no-op."""
    st.cck_new_agc = bool(get_bb_reg(t, R_0xa9c, _BIT_CCK_NEW_AGC))
    t.cck_new_agc = st.cck_new_agc          # surface to the RX RSSI decode (rx.decode_rssi)
    # phydm_cck_lna_bit_num_chk [SRC] phydm.c:178-185 — old-AGC CCK LNA-gain table selector:
    # report_type 1 (16-entry BTG table) iff default_rf_set==BTG, else 0 (8-entry). Wire-silent
    # for 8821C; surfaced to the RX RSSI decode alongside cck_new_agc.
    t.cck_agc_report_type = 1 if info.default_rf_set == _SWITCH_TO_BTG else 0
    st.is_cck_high_power = bool(get_bb_reg(t, R_0x804, _BIT_CCK_RPT_FORMAT))
    st.rf_path_rx_enable = get_bb_reg(t, R_0x808, _MASK_BB_RX_PATH)
    set_bb_reg(t, R_0x19a8, _SOML_MASK, _SOML_VAL)


def _dig_init(t, info, st: DmState) -> None:
    """phydm_dig_init [SRC] phydm_dig.c:980 — read the current path-A IGI (initial gain). The
    big-jump-step block is 8822B/97F/92F-only; for this build CFG_DIG_DAMPING_CHK (antenna-div,
    off), PHYDM_HW_IGI (8822C, off) and the TDMA-DIG block contribute no register I/O. Phy-status
    init (``phydm_rx_phy_status_init``) before this is pure software."""
    st.cur_ig_value = get_bb_reg(t, R_0xc50, _MASK_IGI)


def _write_cck_pd_type2(t, cca_th: int, cca_th_aaa: int) -> None:
    """phydm_write_cck_pd_type2 [SRC] phydm_cck_pd.c — pd_th into 0xa08[21:16], cs_ratio into
    0xaa8[20:16]."""
    set_bb_reg(t, R_0xa08, 0x3F0000, cca_th)
    set_bb_reg(t, R_0xaa8, 0x1F0000, cca_th_aaa)


def _set_cckpd_lv_type2(t, st: DmState, lv: int) -> None:
    """phydm_set_cckpd_lv_type2 [SRC] phydm_cck_pd.c. cck_n_rx keys on 0xa2c BIT18 && BIT22 —
    the C ``&&`` short-circuits, so when BIT18 is clear (1R, this card) only one 0xa2c read hits
    the wire. (The lv==cur-level early-return never fires from init: cur level is CCK_PD_LV_INIT.)"""
    cck_n_rx = 2 if (get_bb_reg(t, R_0xa2c, 1 << 18) and get_bb_reg(t, R_0xa2c, 1 << 22)) else 1
    st.cck_n_rx = cck_n_rx
    add, cs_2r_offset, pd_th = _CCKPD_LV2_PARAMS[lv]
    cs_ratio = st.aaa_default + add
    if st.cck_n_rx == 2:
        cs_ratio = cs_ratio - cs_2r_offset if cs_ratio >= cs_2r_offset else 0
    _write_cck_pd_type2(t, pd_th, cs_ratio)


def _cck_pd_init(t, info, st: DmState) -> None:
    """phydm_cck_pd_init [SRC] phydm_cck_pd.c — 8821C is CCK_PD_IC_TYPE2: latch aaa_default
    (0xaaa[4:0]) then set CCK-PD level to CCK_PD_LV_1. (phydm_dig_cckpd_coex_init is
    PHYDM_DCC_ENHANCE-gated, off for this build.)"""
    st.aaa_default = t.read8(R_0xaaa) & 0x1F
    _set_cckpd_lv_type2(t, st, _CCK_PD_LV_1)


def _b2d(b3: int, b2: int, b1: int, b0: int) -> int:
    """BYTE_2_DWORD — pack 4 bytes MSB-first into a u32 field value."""
    return (b3 << 24) | (b2 << 16) | (b1 << 8) | b0


def _nhm_th_background(igi_curr: int) -> list[int]:
    """NHM/FAHM BACKGROUND threshold curve [SRC] phydm_nhm/fahm_th_update_chk: th[0] =
    IGI_2_NHM_TH(igi-CCA_CAP), th[i] = th[0] + IGI_2_NHM_TH(2*i) (IGI_2_NHM_TH(x)=x<<1), as u8."""
    th0 = ((igi_curr - _CCA_CAP) << 1) & 0xFF
    return [th0] + [(th0 + ((2 * i) << 1)) & 0xFF for i in range(1, 11)]


def _ccx_hw_restart(t) -> None:
    """phydm_ccx_hw_restart [SRC] phydm_ccx.c — disable then re-arm NHM/CLM/FAHM via 0x994."""
    set_bb_reg(t, R_0x994, 0x7, 0x0)
    set_bb_reg(t, R_0x994, 1 << 8, 0x0)
    set_bb_reg(t, R_0x994, 1 << 8, 0x1)


def _nhm_init(t, st: DmState) -> None:
    """phydm_nhm_init -> phydm_nhm_th_update_chk(BACKGROUND) + phydm_nhm_set_th_reg (11AC) [SRC]
    phydm_ccx.c. Reads the live IGI to build the threshold curve, then loads 0x998/0x99c/0x9a0/
    0x994."""
    igi_curr = get_bb_reg(t, R_0xc50, _MASK_IGI)
    if igi_curr < 0x10:                     # Protect for invalid IGI [SRC] phydm_ccx.c:1175
        return
    st.nhm_igi = igi_curr
    th = _nhm_th_background(igi_curr)
    set_bb_reg(t, R_0x998, _MASKDWORD, _b2d(th[3], th[2], th[1], th[0]))
    set_bb_reg(t, R_0x99c, _MASKDWORD, _b2d(th[7], th[6], th[5], th[4]))
    set_bb_reg(t, R_0x9a0, 0xFF, th[8])
    set_bb_reg(t, R_0x994, 0xFFFF0000, _b2d(0, 0, th[10], th[9]))


def _fahm_init(t, st: DmState) -> None:
    """phydm_fahm_init -> phydm_fahm_th_update_chk(BACKGROUND) + phydm_fahm_set_th_reg (AC) [SRC]
    phydm_ccx.c (8821C is in PHYDM_IC_SUPPORT_FAHM). Same threshold curve as NHM, loaded into
    0x1c38/0x1c78/0x1c7c/0x1cb8, then enables CRC32 check + denominator select on 0x994."""
    igi_curr = get_bb_reg(t, R_0xc50, _MASK_IGI)
    if igi_curr >= 0x10:                    # Protect for invalid IGI [SRC] phydm_ccx.c:368
        st.fahm_igi = igi_curr
        th = _nhm_th_background(igi_curr)
        set_bb_reg(t, R_0x1c38, 0xFFFFFF00, _b2d(0, th[2], th[1], th[0]))
        set_bb_reg(t, R_0x1c78, 0xFFFFFF00, _b2d(0, th[5], th[4], th[3]))
        set_bb_reg(t, R_0x1c7c, 0xFFFF0000, _b2d(0, 0, th[7], th[6]))
        set_bb_reg(t, R_0x1cb8, 0xFFFFFF00, _b2d(0, th[10], th[9], th[8]))
    set_bb_reg(t, R_0x994, 0x18, 0x3)
    set_bb_reg(t, R_0x994, 0x7000, 0x7)


def _env_monitor_init(t, info, st: DmState) -> None:
    """phydm_env_monitor_init [SRC] phydm_ccx.c — restart the CCX HW, then NHM, CLM
    (period=65535 via 0x990), and FAHM init. NHM_SUPPORT/CLM_SUPPORT/FAHM_SUPPORT all on for CE."""
    _ccx_hw_restart(t)
    _nhm_init(t, st)
    set_bb_reg(t, R_0x990, 0xFFFF, _CLM_PERIOD_INIT)        # phydm_clm_init -> clm_setting
    _fahm_init(t, st)


def _adaptivity_init(t, info, st: DmState) -> None:
    """phydm_adaptivity_init [SRC] phydm_adaptivity.c (PHYDM_SUPPORT_ADAPTIVITY, CE path).
    ``phydm_set_l2h_th_ini`` only sets a software value here; 8821C is 11AC and not
    ODM_IC_PWDB_EDCCA, so the RX-source select writes 0x944[29:28]=1, then the no-link EDCCA
    threshold (``phydm_set_edcca_threshold(0x7f, 0x7f)`` -> 0x8a4 L2H[7:0]/H2L[15:8]) and the MAC
    don't-ignore-EDCCA state (0x520[15]=0, 0x524[11]=1). ``phydm_set_forgetting_factor`` /
    ``phydm_edcca_decision_opt`` are PHYDM_EDCCA_ADAPT_MODE-only — this build's edcca_mode is
    'normal', so both early-return (no register I/O), matching the wire. ``phydm_enhance_monitor_init``
    before this is IFS-CLM, not in PHYDM_IC_SUPPORT_IFS_CLM for 8821C (silent)."""
    set_bb_reg(t, R_0x944, (1 << 29) | (1 << 28), 0x1)
    set_bb_reg(t, R_0x8a4, 0x00FF, _EDCCA_NOLINK_TH)
    set_bb_reg(t, R_0x8a4, 0xFF00, _EDCCA_NOLINK_TH)
    set_bb_reg(t, R_0x520, 1 << 15, 0)
    set_bb_reg(t, R_0x524, 1 << 11, 1)


def _ra_info_init(t, info, st: DmState) -> None:
    """phydm_ra_info_init [SRC] phydm_rainfo.c — latch the RRSR init value (0x440) then load the
    ARFR fallback tables (`phydm_arfr_table_init`, 8821C is PHYDM_IC_RATEID_IDX_TYPE2: rate_id
    16 -> 0x494/0x498, rate_id 18 -> 0x4a4/0x4a8). `phydm_rate_adaptive_mask_init` is software."""
    st.rrsr_val_init = get_bb_reg(t, R_0x440, _MASKDWORD)
    for addr, val in _ARFR_WRITES:
        set_bb_reg(t, addr, _MASKDWORD, val)


def _cfo_tracking_init(t, info, st: DmState) -> None:
    """phydm_cfo_tracking_init [SRC] phydm_cfotracking.c — crystal-cap bookkeeping is software;
    for 8821C the only register touch is putting crystal-cap control under WiFi (0x10[6]=1).
    `phydm_rssi_monitor_init` before this is pure software."""
    set_bb_reg(t, R_0x10, 0x40, 0x1)


# --- BB debug-port primitives [SRC] phydm_debug.c (11AC), reused by IQK -------
def _bb_dbg_port_clock_en(t, enable: bool) -> None:
    """phydm_bb_dbg_port_clock_en — gate the dbg-port clock (0x198c[2:0]=7/0)."""
    set_bb_reg(t, R_0x198c, 0x7, 0x7 if enable else 0)


def _set_bb_dbg_port(t, debug_port: int) -> None:
    """phydm_set_bb_dbg_port (11AC) — enable the clock then select the dbg-port index (0x8fc).
    The priority gate (curr > pre_dbg_priority) is always satisfied here: every call in this flow
    is preceded by a release that resets pre_dbg_priority to DBGPORT_RELEASE."""
    _bb_dbg_port_clock_en(t, True)
    set_bb_reg(t, R_0x8fc, _MASKDWORD, debug_port)


def _get_bb_dbg_port_val(t) -> int:
    """phydm_get_bb_dbg_port_val (11AC) — read the dbg-port value at 0x0fa0."""
    return t.read32(R_0xfa0)


def _bb_dbg_port_header_sel(t, header_idx: int) -> None:
    """phydm_bb_dbg_port_header_sel (11AC) — select the dbg-port header (0x8f8[25:22])."""
    set_bb_reg(t, R_0x8f8, 0x3C00000, header_idx)


def _release_bb_dbg_port(t) -> None:
    """phydm_release_bb_dbg_port — disable the clock then reset the header select."""
    _bb_dbg_port_clock_en(t, False)
    _bb_dbg_port_header_sel(t, 0)


def _stop_3_wire(t, revert: bool) -> None:
    """phydm_stop_3_wire (11AC) [SRC] phydm_api.c — stop (0x4) / restart (0x7) the path-A/B
    3-wire RF interface (0xc00/0xe00[3:0])."""
    val = 0x7 if revert else 0x4
    set_bb_reg(t, R_0xc00, 0xF, val)
    set_bb_reg(t, R_0xe00, 0xF, val)


def _stop_ck320(t, enable: bool) -> None:
    """phydm_stop_ck320 (11AC) [SRC] phydm_api.c — stop/run the ck320 clock (0x8b4[6])."""
    set_bb_reg(t, R_0x8b4, 1 << 6, 1 if enable else 0)


def _write_dig(t, st: DmState, new_igi: int) -> None:
    """odm_write_dig -> phydm_write_dig_reg_c50 [SRC] phydm_dig.c — set path-A IGI (0xc50[6:0]),
    only when it changes. For new-CCK-AGC cards it also sets 0xa0c[13:8]=igi>>1; this card reads
    cck_new_agc=False so that is skipped. Adaptivity-mode IGI clamping is off (edcca_mode normal)."""
    if st.cur_ig_value == new_igi:
        return
    if st.cck_new_agc:
        set_bb_reg(t, R_0xa0c, 0x3F00, new_igi >> 1)
    set_bb_reg(t, R_0xc50, _MASK_IGI, new_igi)
    st.cur_ig_value = new_igi


def _lna_setting(t, *, enable: bool) -> None:
    """halrf_rf_lna_setting_8821c [SRC] halrf_8821c.c:28 — path-A RF-reg sequence to enable/disable
    the LNA during DC estimation. Only the two RF 0x3f writes differ between enable and disable."""
    g1, g2 = (0x1AFCE, 0x0281D) if enable else (0x0AFCE, 0x0280D)
    write_rf_masked(t, 0xEF, 1 << 19, 0x1)
    write_rf(t, 0x33, 0x00003)
    write_rf(t, 0x3E, 0x00064)
    write_rf(t, 0x3F, g1)
    write_rf_masked(t, 0xEF, 1 << 19, 0x0)
    write_rf_masked(t, 0xEE, 1 << 12, 0x1)
    write_rf(t, 0x33, 0x00003)
    write_rf(t, 0x3E, 0x00064)
    write_rf(t, 0x3F, g2)
    write_rf_masked(t, 0xEE, 1 << 12, 0x0)


@dataclass
class dm_rf_calibration_struct:
    """dm->rf_calibrate_info (halrf_powertracking_ce.h:92), the fields the 8821C power tracking uses;
    per-path arrays sized MAX_PATH_NUM_8821C. One per device, held as ``t.rf_calibrate_info``."""
    thermal_value: int = 0
    thermal_value_lck: int = 0
    is_lck_in_progress: bool = False
    thermal_value_avg: list[int] = field(default_factory=lambda: [0] * AVG_THERMAL_NUM)
    thermal_value_avg_index: int = 0
    power_index_offset: list[int] = field(default_factory=lambda: [0] * MAX_PATH_NUM_8821C)
    delta_power_index: list[int] = field(default_factory=lambda: [0] * MAX_PATH_NUM_8821C)
    delta_power_index_last: list[int] = field(default_factory=lambda: [0] * MAX_PATH_NUM_8821C)
    bb_swing_idx_ofdm: list[int] = field(default_factory=lambda: [0] * MAX_PATH_NUM_8821C)
    absolute_ofdm_swing_idx: list[int] = field(default_factory=lambda: [0] * MAX_PATH_NUM_8821C)
    remnant_ofdm_swing_idx: list[int] = field(default_factory=lambda: [0] * MAX_PATH_NUM_8821C)
    bb_swing_diff_2g: int = 0
    bb_swing_diff_5g: int = 0
    default_bb_swing_index_flag: bool = False
    default_ofdm_index: int = 0
    delta_swing_table_idx_2ga_p: tuple[int, ...] = ()
    delta_swing_table_idx_2ga_n: tuple[int, ...] = ()
    delta_swing_table_idx_5ga_p: tuple[tuple[int, ...], ...] = ()
    delta_swing_table_idx_5ga_n: tuple[tuple[int, ...], ...] = ()


def get_swing_index(t) -> int:
    """[SRC] halrf_powertracking_ce.c:595-639 (8821C arm): the tx_scaling_table_jaguar index of
    0xc1c[31:21], TXSCALE_TABLE_SIZE when no entry matches."""
    bb_swing = get_bb_reg(t, R_0xc1c, 0xFFE00000)
    for i in range(TXSCALE_TABLE_SIZE):
        if bb_swing == tx_scaling_table_jaguar[i]:
            return i
    return TXSCALE_TABLE_SIZE


def odm_txpowertracking_thermal_meter_init(t, info) -> None:
    """[SRC] halrf_powertracking_ce.c:684-789, the 8821C (default) arm and the path-A fields."""
    cali_info = t.rf_calibrate_info
    swing_idx = get_swing_index(t)
    cali_info.thermal_value = info.eeprom_thermal
    cali_info.thermal_value_lck = info.eeprom_thermal
    if not cali_info.default_bb_swing_index_flag:
        if swing_idx >= TXSCALE_TABLE_SIZE:
            cali_info.default_ofdm_index = 24
        else:
            cali_info.default_ofdm_index = swing_idx
        cali_info.default_bb_swing_index_flag = True
    for p in range(MAX_PATH_NUM_8821C):
        cali_info.delta_power_index[p] = 0
        cali_info.delta_power_index_last[p] = 0
        cali_info.power_index_offset[p] = 0


def odm_clear_txpowertracking_state(t, info) -> None:
    """[SRC] halphyrf_ce.c:134-169, the path-A fields."""
    cali_info = t.rf_calibrate_info
    for p in range(MAX_PATH_NUM_8821C):
        cali_info.bb_swing_idx_ofdm[p] = cali_info.default_ofdm_index
        cali_info.power_index_offset[p] = 0
        cali_info.delta_power_index[p] = 0
        cali_info.delta_power_index_last[p] = 0
        cali_info.absolute_ofdm_swing_idx[p] = 0
        cali_info.remnant_ofdm_swing_idx[p] = 0
    cali_info.thermal_value = info.eeprom_thermal


def _rf_init(t, info, st: DmState) -> None:
    """phydm_rf_init [SRC] halphyrf_ce.c:1152-1159."""
    odm_txpowertracking_thermal_meter_init(t, info)     # odm_txpowertracking_init
    odm_clear_txpowertracking_state(t, info)


@dataclass
class TrxStop:
    """The dm->api_table fields `phydm_stop_ic_trx` saves on SET and restores on REVERT (the
    TX-queue pause bitmap and the CCK Tx-path nibble). One per device, held as ``t.api_table``."""
    tx_queue_bitmap: int = 0
    ccktx_path: int = 0


def stop_ic_trx(t, set_type: bool) -> int:
    """phydm_stop_ic_trx [SRC] phydm_api.c:606 (11AC arm). SET: poll the dbg port until the BB is
    idle (`(BIT17|BIT3)==0`, up to 100 reads 1 ms apart); if it never goes idle, return
    PHYDM_SET_FAIL with TX and CCA untouched. Otherwise pause all TX (0x520), disable OFDM RX CCA
    (0x838[1]) and the CCK TRX (`phydm_dis_cck_trx`: 0x808[28] / 0xa04[31:28]), saving the TX
    bitmap + CCK Tx path in ``t.api_table``. REVERT restores the last saved values."""
    api = t.api_table
    if set_type:
        trx_idle_success = False
        _set_bb_dbg_port(t, 0x0)
        for _ in range(100):
            if (_get_bb_dbg_port_val(t) & ((1 << 17) | (1 << 3))) == 0:
                trx_idle_success = True
                break
            time.sleep(0.001)
        _release_bb_dbg_port(t)
        if not trx_idle_success:
            return PHYDM_SET_FAIL
        api.tx_queue_bitmap = t.read8(R_0x522)
        set_bb_reg(t, R_0x520, 0xFF0000, 0xFF)
        set_bb_reg(t, R_0x838, 1 << 1, 1)
        api.ccktx_path = (t.read32(R_0xa04) & 0xF0000000) >> 28
        set_bb_reg(t, R_0x808, 1 << 28, 0)
        set_bb_reg(t, R_0xa04, 0xF0000000, 0)
        return PHYDM_SET_SUCCESS
    else:
        t.write8(R_0x522, api.tx_queue_bitmap)
        set_bb_reg(t, R_0x838, 1 << 1, 0)
        set_bb_reg(t, R_0x808, 1 << 28, 1)
        set_bb_reg(t, R_0xa04, 0xF0000000, api.ccktx_path)
        return PHYDM_SET_SUCCESS


def _dc_cancellation(t, info, st: DmState) -> None:
    """NOT CALLED — hardware-harmful on this card (its ck320 stop/restart is the RX coin-toss root
    cause; see the skip note in ``phy_init_haldm``). Kept as the verified vendor port for reference.

    phydm_dc_cancellation [SRC] phydm.c (PHYDM_DC_CANCELLATION; 8821C in
    ODM_DC_CANCELLATION_SUPPORT, 20 MHz so it runs; 1T1R = path-A only). Measure the path-A DC
    offset on the BB debug port with TRX stopped, LNA off and 3-wire halted, then write the
    compensation. The measured dbg-port value (recorded on the wire) drives the 0xc10/0xc14 fields.

    Phases: stop-TRX -> stop-3-wire/LNA-off -> measure -> restore -> DC compensation.
    """
    if stop_ic_trx(t, True) == PHYDM_SET_FAIL:      # [SRC] phydm.c:3525-3528
        return

    _write_dig(t, st, 0x7E)                  # raise IGI for the measurement
    _lna_setting(t, enable=False)
    _stop_3_wire(t, revert=False)

    # Set dbg port to 0x200 (DC estimation read), disable CCK DCNF, latch the offset
    _set_bb_dbg_port(t, 0x200)
    _bb_dbg_port_header_sel(t, 0x0)
    set_bb_reg(t, R_0xa78, 0xFF00, 0x0)      # disable CCK DCNF
    _stop_ck320(t, True)
    reg_value32 = _get_bb_dbg_port_val(t)    # the measured DC offset
    _stop_ck320(t, False)
    _release_bb_dbg_port(t)

    # Restore: 3-wire, LNA, IGI, then phydm_stop_ic_trx(REVERT)
    _stop_3_wire(t, revert=True)
    _lna_setting(t, enable=True)
    _write_dig(t, st, 0x20)
    stop_ic_trx(t, False)

    # DC compensation to the CCK data path (8821C/8822B field layout, path A)
    set_bb_reg(t, R_0xa9c, 1 << 20, 0x1)
    offset_i = 0x400 - ((reg_value32 & 0xFFC00) >> 10)
    offset_q = 0x400 - (reg_value32 & 0x3FF)
    set_bb_reg(t, R_0xc10, 0x3C000000, (0x3C0 & offset_i) >> 6)
    set_bb_reg(t, R_0xc10, 0xFC00, 0x3F & offset_i)
    set_bb_reg(t, R_0xc14, 0x3C000000, (0x3C0 & offset_q) >> 6)
    set_bb_reg(t, R_0xc14, 0xFC00, 0x3F & offset_q)


def _la_init(t, info, st: DmState) -> None:
    """phydm_la_init -> phydm_la_set_buff_mode(ADCSMP_BUFF_HALF) [SRC] phydm_adc_sampling.c. 8821C
    is in PHYDM_IC_SUPPORT_LA_MODE + FULL_BUFF_MODE_SUPPORT, so HALF buffer mode clears 0x7cc[30].
    ``phydm_dynamic_tx_power_init`` before this is software-only (txagc read from the cached table)."""
    set_bb_reg(t, R_0x7cc, 1 << 30, 0)


def _psd_init(t, info, st: DmState) -> None:
    """phydm_psd_init -> phydm_psd_para_setting(sw_avg=1, hw_avg=2, i_q=3, fft=128, ant=0, psd_in=0,
    ch=7, noise_k=0) [SRC] phydm_psd.c (11AC arm, 0x910): i_q[11:10]=3, hw_avg[13:12]=2,
    fft_idx[15:14]=0 (128 pt -> idx 0), ant_sel[17:16]=0, psd_input[23]=0."""
    set_bb_reg(t, R_0x910, (1 << 11) | (1 << 10), 3)
    set_bb_reg(t, R_0x910, (1 << 13) | (1 << 12), 2)
    set_bb_reg(t, R_0x910, (1 << 15) | (1 << 14), 0)
    set_bb_reg(t, R_0x910, (1 << 17) | (1 << 16), 0)
    set_bb_reg(t, R_0x910, 1 << 23, 0)


def phy_init_haldm(t, info) -> DmState:
    """rtl8821c_phy_init_haldm [SRC] rtl8821c_dm.c:174 -> rtw_phydm_init -> odm_dm_init. The
    8821C path of ``odm_dm_init``, wire-touching sub-inits only, in capture order. Returns the
    accumulated ``DmState`` (callers downstream — channel tune — may need it)."""
    st = DmState()
    _common_info_self_init(t, info, st)
    _dig_init(t, info, st)
    _cck_pd_init(t, info, st)
    _env_monitor_init(t, info, st)
    _adaptivity_init(t, info, st)
    _ra_info_init(t, info, st)
    _cfo_tracking_init(t, info, st)
    _rf_init(t, info, st)
    _dc_cancellation(t, info, st)                # [SRC] phydm.c:1818
    _la_init(t, info, st)
    _psd_init(t, info, st)
    return st
