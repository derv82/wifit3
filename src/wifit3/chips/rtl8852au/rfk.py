"""RF calibrations of the RTL8852A (rtw8852a_rfk.c). Left out everywhere, because AX chips have no DBCC (core.c:7095):
phy_idx and chanctx_idx, always 0; _kpath, always RF_AB; _iqk_dbcc. The ONESHOT coex notifies: see
rtw89_btc_ntfy_wl_rfk."""
import logging
import time

from .bitfield import sign_extend32, u32_get_bits
from .chan import rtw89_chan_get
from .coex import rtw89_btc_ntfy_wl_rfk
from .constants import (
    BTC_WRFK_START, BTC_WRFK_STOP, B_ADC_FIFO_RXK, B_ANAPAR_15, B_ANAPAR_ADCCLK, B_ANAPAR_CRXBB, B_ANAPAR_FLTRST,
    B_ANAPAR_PW15, B_ANAPAR_PW15_H, B_ANAPAR_PW15_H2, B_CFIR_LUT_G2, B_CFIR_LUT_G3, B_CFIR_LUT_GP, B_CFIR_LUT_SEL,
    B_COEF_SEL_IQC, B_COEF_SEL_MDPD, B_DPK_CFG2_ST, B_DPK_CFG_IDX, B_DPK_CTL_EN, B_DPK_TRK_DIS, B_GAPK_ADR,
    B_IOQ_IQK_DPK_EN, B_IQKINF2_KCNT, B_IQKINF_VER, B_IQK_CFG_SET, B_IQK_DIF1_TXPI, B_IQK_DIF2_RXPI, B_IQK_DIF4_RXT,
    B_IQK_DIF4_TXT, B_IQK_RES_RXCFIR, B_IQK_RES_TXCFIR, B_KIP_IQP_IQSW, B_KIP_RFGAIN, B_KIP_RPT1_SEL, B_LDL_NORM_OP,
    B_LDL_NORM_PN, B_LOAD_COEF_CFIR, B_LOAD_COEF_MDPD, B_MDPK_SYNC_MAN, B_MDPK_SYNC_SEL, B_NCTL_CFG_SPAGE,
    B_NCTL_N1_CIP, B_P0_NRBW_DBG, B_P0_RFCTM_VAL, B_P0_RXCK_ON, B_P0_RXCK_VAL, B_P0_TMETER, B_P0_TMETER_DIS,
    B_P0_TMETER_TRK, B_P0_TSSI_TRK_EN, B_P0_TXDPD, B_P1_DBGMOD_ON, B_PRT_COM_CORI, B_PRT_COM_CORV, B_PRT_COM_DCI,
    B_PRT_COM_DCQ, B_PRT_COM_GL, B_PRT_COM_SYNERR, B_RFGAIN_BND, B_RFGAIN_PAD, B_RFGAIN_TXBB, B_RXIQC_BYPASS,
    B_RXIQC_BYPASS2, B_S0_ADDCK_I, B_S0_ADDCK_Q, B_S0_DACKI2_K, B_S0_DACKI7_K, B_S0_DACKI8_K, B_S0_DACKI_AR,
    B_S0_DACKI_EN, B_S0_DACKQ2_K, B_S0_DACKQ7_K, B_S0_DACKQ8_K, B_S0_DACKQ_AR, B_S0_DACKQ_EN, B_S0_RXDC2_AVG,
    B_S0_RXDC2_MEN, B_S0_RXDC2_Q2, B_S0_RXDC2_SEL, B_S0_RXDC_I, B_S0_RXDC_Q, B_S1_ADDCK_I, B_S1_ADDCK_Q, B_S1_DACKI2_K,
    B_S1_DACKI8_K, B_S1_DACKI_AR, B_S1_DACKI_EN, B_S1_DACKI_K, B_S1_DACKQ2_K, B_S1_DACKQ7_K, B_S1_DACKQ8_K,
    B_S1_DACKQ_AR, B_S1_DACKQ_EN, B_S1_RXDC2_EN, B_S1_RXDC2_Q2, B_S1_RXDC2_SEL, B_S1_RXDC_I, B_S1_RXDC_Q, B_TPG_MOD_F,
    B_TXAGC_TP, B_UPD_CLK_ADC_ON, B_UPD_CLK_ADC_VAL, CHIP_CBV, DELTA_SWINGIDX_SIZE, MASKBYTE0, MASKBYTE2, MASKBYTE3,
    MASKDWORD, MASKHWORD, MASKLWORD, RFREG_MASK, RF_PATH_A, RF_PATH_B, RF_PATH_NUM_8852A, RR_BIAS, RR_BIASA, RR_BIASA2,
    RR_BIASA2_LB, RR_BIASA_A, RR_BIAS_GAPK, RR_BTC, RR_BTC_RXBB, RR_BTC_TXBB, RR_CFGCH, RR_DCK, RR_DCK1, RR_DCK1_SEL,
    RR_DCK2, RR_DCK2_CYCLE, RR_DCK_FINE, RR_DCK_LV, RR_DTXLOK, RR_EN_TIA_IDA, RR_GAINTX, RR_GAINTX_ALL, RR_GAINTX_BB,
    RR_GAINTX_PAD, RR_LUTDBG, RR_LUTDBG_LOK, RR_LUTWA, RR_LUTWA_MASK, RR_LUTWD0, RR_LUTWE, RR_LUTWE_LOK, RR_MIXER,
    RR_MIXER_GN, RR_MOD, RR_MODOPT, RR_MODOPT_M_TXPWR, RR_MOD_DPK, RR_MOD_MASK, RR_MOD_M_RXBB, RR_MOD_M_RXG,
    RR_MOD_V_RX, RR_MOD_V_RXK2, RR_RCKC, RR_RCKC_CA, RR_RCKD, RR_RCKD_BW, RR_RCKD_POW, RR_RCKO, RR_RCKO_OFF, RR_RCKS,
    RR_RFC, RR_RFC_CKEN, RR_RSV1, RR_RSV1_RST, RR_RSV2, RR_RSV4, RR_RXA, RR_RXA2, RR_RXA2_C1, RR_RXA2_C2, RR_RXA_DPK,
    RR_RXBB, RR_RXBB2, RR_RXBB_ATTC, RR_RXBB_ATTR, RR_RXBB_C1G, RR_RXBB_C2G, RR_RXK, RR_RXKPLL, RR_RXKPLL_OFF,
    RR_RXKPLL_POW, RR_RXK_SEL2G, RR_RXK_SEL5G, RR_TXA, RR_TXATANK, RR_TXATANK_LBSW, RR_TXA_TRK, RR_TXG1, RR_TXG1_ATT1,
    RR_TXG1_ATT2, RR_TXG2, RR_TXG2_ATT0, RR_TXGA, RR_TXGA_LOK_EN, RR_TXMO, RR_TXMO_COI, RR_TXMO_COQ, RR_TXPOW,
    RR_TXPOW_TXA, RR_TXPOW_TXG, RR_TXRSV, RR_TXRSV_GAPK, RR_WLSEL, RR_WLSEL_AG, RR_XALNA2, RR_XALNA2_SW, RR_XGLNA2,
    RR_XGLNA2_SW, RTW89_1TX, RTW89_BAND_2G, RTW89_BAND_5G, RTW89_CHANCTX_0, RTW89_CHANNEL_WIDTH_20, RTW89_CH_2G,
    RTW89_CH_5G_BAND_1, RTW89_CH_5G_BAND_3, RTW89_CH_5G_BAND_4, RTW89_DACK_IDX_NR, RTW89_DACK_MSBK_NR,
    RTW89_FW_TXPWR_TRK_TYPE_2GA_N, RTW89_FW_TXPWR_TRK_TYPE_2GA_P, RTW89_FW_TXPWR_TRK_TYPE_2GB_N,
    RTW89_FW_TXPWR_TRK_TYPE_2GB_P, RTW89_FW_TXPWR_TRK_TYPE_5GA_N, RTW89_FW_TXPWR_TRK_TYPE_5GA_P,
    RTW89_FW_TXPWR_TRK_TYPE_5GB_N, RTW89_FW_TXPWR_TRK_TYPE_5GB_P, RTW89_NONBF, RTW89_RS_OFDM, R_ADC_FIFO, R_ANAPAR,
    R_ANAPAR_PW15, R_CFIR_LUT, R_CFIR_MAP, R_CFIR_SYS, R_COEF_SEL, R_DBG32_D, R_DPD_BND, R_DPD_CH0, R_DPD_CH0A,
    R_DPD_COM, R_DPD_V1, R_DPK_CFG, R_DPK_CFG2, R_DPK_CFG3, R_DPK_CTL, R_DPK_TRK, R_GAPK, R_IOQ_IQK_DPK, R_IQKCH,
    R_IQKINF, R_IQKINF2, R_IQK_CFG, R_IQK_COM, R_IQK_DIF1, R_IQK_DIF2, R_IQK_DIF4, R_IQK_RES, R_KIP, R_KIP_CLK,
    R_KIP_IQP, R_KIP_RPT1, R_KIP_SYSCFG, R_KPATH_CFG, R_LDL_NORM, R_LOAD_COEF, R_MDPK_RX_DCK, R_MDPK_SYNC, R_NCTL_CFG,
    R_NCTL_N1, R_NCTL_RPT, R_NCTL_RW, R_P0_NRBW, R_P0_RFCTM, R_P0_RFCTM_RDY, R_P0_RXCK, R_P0_TMETER, R_P0_TSSI_BASE,
    R_P0_TSSI_TRK, R_P0_TXDPD, R_P1_DBGMOD, R_RFGAIN, R_RFGAIN_BND, R_RPT_COM, R_RXIQC, R_S0_ADDCK, R_S0_DACKI,
    R_S0_DACKI2, R_S0_DACKI7, R_S0_DACKI8, R_S0_DACKQ, R_S0_DACKQ2, R_S0_DACKQ7, R_S0_DACKQ8, R_S0_RXDC, R_S0_RXDC2,
    R_S1_ADDCK, R_S1_DACKI, R_S1_DACKI2, R_S1_DACKI7, R_S1_DACKI8, R_S1_DACKQ, R_S1_DACKQ2, R_S1_DACKQ7, R_S1_DACKQ8,
    R_S1_RXDC, R_S1_RXDC2, R_TPG_MOD, R_TXAGC_BB, R_TXAGC_BB_S1, R_TXAGC_RFK, R_TXAGC_TP, R_TXIQC, R_TX_COUNTER,
    R_UPD_CLK_ADC,
)
from .iopoll import read_poll_timeout_atomic
from .mac import rtw89_mac_resume_sch_tx, rtw89_mac_stop_sch_tx
from .phy import (
    rtw8852a_bb_cfg_tx_path, rtw8852a_bb_set_plcp_tx, rtw8852a_bb_set_pmac_pkt_tx, rtw8852a_bb_set_power,
    rtw8852a_bb_tx_mode_switch, rtw89_phy_read_txpwr_limit, rtw89_read_rf, rtw89_rfk_parser, rtw89_write_rf,
)
from .rfk_tables import (
    rtw8852a_rfk_addck_reset_defs_a, rtw8852a_rfk_addck_reset_defs_b, rtw8852a_rfk_addck_restore_defs_a,
    rtw8852a_rfk_addck_restore_defs_b, rtw8852a_rfk_addck_trigger_defs_a, rtw8852a_rfk_addck_trigger_defs_b,
    rtw8852a_rfk_afe_init_defs, rtw8852a_rfk_check_addc_defs_a, rtw8852a_rfk_check_addc_defs_b,
    rtw8852a_rfk_check_dadc_defs_f_a, rtw8852a_rfk_check_dadc_defs_f_b, rtw8852a_rfk_check_dadc_defs_r_a,
    rtw8852a_rfk_check_dadc_defs_r_b, rtw8852a_rfk_dack_defs_f_a, rtw8852a_rfk_dack_defs_f_b,
    rtw8852a_rfk_dack_defs_m_a, rtw8852a_rfk_dack_defs_m_b, rtw8852a_rfk_dack_defs_r_a, rtw8852a_rfk_dack_defs_r_b,
    rtw8852a_rfk_dack_reload_defs_a, rtw8852a_rfk_dack_reload_defs_b, rtw8852a_rfk_dpk_bb_afe_r_defs_ab,
    rtw8852a_rfk_dpk_bb_afe_s_defs_ab, rtw8852a_rfk_dpk_pas_read_defs, rtw8852a_rfk_iqk_restore_defs_nondbcc_path01,
    rtw8852a_rfk_iqk_set_defs_nondbcc_path01, rtw8852a_tssi_dac_gain_tbl_defs_a, rtw8852a_tssi_dac_gain_tbl_defs_b,
    rtw8852a_tssi_dck_defs_a, rtw8852a_tssi_dck_defs_b, rtw8852a_tssi_disable_defs, rtw8852a_tssi_enable_defs_a,
    rtw8852a_tssi_enable_defs_b, rtw8852a_tssi_pak_defs_a_2g, rtw8852a_tssi_pak_defs_a_5g_1,
    rtw8852a_tssi_pak_defs_a_5g_3, rtw8852a_tssi_pak_defs_a_5g_4, rtw8852a_tssi_pak_defs_b_2g,
    rtw8852a_tssi_pak_defs_b_5g_1, rtw8852a_tssi_pak_defs_b_5g_3, rtw8852a_tssi_pak_defs_b_5g_4,
    rtw8852a_tssi_rf_gap_tbl_defs_a, rtw8852a_tssi_rf_gap_tbl_defs_b, rtw8852a_tssi_slope_cal_org_defs_a,
    rtw8852a_tssi_slope_cal_org_defs_b, rtw8852a_tssi_slope_defs_a, rtw8852a_tssi_slope_defs_b, rtw8852a_tssi_sys_defs,
    rtw8852a_tssi_sys_defs_2g, rtw8852a_tssi_sys_defs_5g, rtw8852a_tssi_track_defs_a, rtw8852a_tssi_track_defs_b,
    rtw8852a_tssi_tracking_defs, rtw8852a_tssi_txagc_ofst_mv_avg_defs_a, rtw8852a_tssi_txagc_ofst_mv_avg_defs_b,
    rtw8852a_tssi_txpwr_ctrl_bb_defs_2g, rtw8852a_tssi_txpwr_ctrl_bb_defs_5g, rtw8852a_tssi_txpwr_ctrl_bb_defs_a,
    rtw8852a_tssi_txpwr_ctrl_bb_defs_b, rtw8852a_tssi_txpwr_ctrl_bb_he_tb_defs_a,
    rtw8852a_tssi_txpwr_ctrl_bb_he_tb_defs_b,
)
from .state import ewma_thermal_read, rtw89_chan, rtw89_dev

logger = logging.getLogger(__name__)

ADDC_T_AVG = 100
RTW8852A_NCTL_VER = 0xd
RTW8852A_IQK_VER = 0x2a
# enum rtw8852a_iqk_type; ID_TXAGC, ID_RXAGC and ID_NBTXK never run
ID_FLOK_COARSE, ID_FLOK_FINE, ID_TXK, ID_RXK, ID_NBRXK = 1, 2, 3, 5, 7

# enum rtw8852a_dpk_id; LBK_RXIQK, MDPK_MPA and GAIN_CAL never run
SYNC, MDPK_IDL, GAIN_LOSS = 0x10, 0x11, 0x13
DPK_SYNC_TH_DC_I = 200
DPK_SYNC_TH_DC_Q = 200
DPK_SYNC_TH_CORR = 170
DPK_TXAGC_LOWER = 0x2e
DPK_TXAGC_UPPER = 0x3f
DPK_TXAGC_INVAL = 0xff
DPK_AGC_ADJ_LMT = 6
DPK_DGAIN_UPPER = 1922
DPK_DGAIN_LOWER = 342
DPK_RXBB_UPPER = 0x1f
DPK_RXBB_LOWER = 0
DPK_GL_CRIT = 7
# enum dpk_agc_step
(DPK_AGC_STEP_SYNC_DGAIN, DPK_AGC_STEP_GAIN_ADJ, DPK_AGC_STEP_GAIN_LOSS_IDX, DPK_AGC_STEP_GL_GT_CRITERION,
 DPK_AGC_STEP_GL_LT_CRITERION, DPK_AGC_STEP_SET_TX_GAIN) = range(6)

rtw8852a_backup_bb_regs = (0x2344, 0x58f0, 0x78f0)
rtw8852a_backup_rf_regs = (0xef, 0xde, 0x0, 0x1e, 0x2, 0x85, 0x90, 0x5)
kip_reg = (R_RXIQC, R_IQK_RES)          # _dpk_cal_select


def _rfk_backup_bb_reg(rtwdev: rtw89_dev) -> list[int]:
    return [rtwdev.phy_read32_mask(reg, MASKDWORD) for reg in rtw8852a_backup_bb_regs]


def _rfk_backup_rf_reg(rtwdev: rtw89_dev, rf_path: int) -> list[int]:
    return [rtw89_read_rf(rtwdev, rf_path, reg, RFREG_MASK) for reg in rtw8852a_backup_rf_regs]


def _rfk_restore_bb_reg(rtwdev: rtw89_dev, backup_bb_reg_val: list[int]) -> None:
    for reg, val in zip(rtw8852a_backup_bb_regs, backup_bb_reg_val):
        rtwdev.phy_write32_mask(reg, MASKDWORD, val)


def _rfk_restore_rf_reg(rtwdev: rtw89_dev, backup_rf_reg_val: list[int], rf_path: int) -> None:
    for reg, val in zip(rtw8852a_backup_rf_regs, backup_rf_reg_val):
        rtw89_write_rf(rtwdev, rf_path, reg, RFREG_MASK, val)


def _wait_rx_mode(rtwdev: rtw89_dev) -> None:
    for path in range(RF_PATH_NUM_8852A):
        ok, _ = read_poll_timeout_atomic(lambda: rtw89_read_rf(rtwdev, path, 0x00, RR_MOD_MASK),
                                         lambda rf_mode: rf_mode != 2, 2, 5000)
        logger.debug("[RFK] Wait S%d to Rx mode!! (ok = %s)", path, ok)


def _addck_backup(rtwdev: rtw89_dev) -> None:
    dack = rtwdev.dack

    rtwdev.phy_write32_clr(R_S0_RXDC2, B_S0_RXDC2_SEL)
    dack.addck_d[0][0] = rtwdev.phy_read32_mask(R_S0_ADDCK, B_S0_ADDCK_Q)
    dack.addck_d[0][1] = rtwdev.phy_read32_mask(R_S0_ADDCK, B_S0_ADDCK_I)

    rtwdev.phy_write32_clr(R_S1_RXDC2, B_S1_RXDC2_SEL)
    dack.addck_d[1][0] = rtwdev.phy_read32_mask(R_S1_ADDCK, B_S1_ADDCK_Q)
    dack.addck_d[1][1] = rtwdev.phy_read32_mask(R_S1_ADDCK, B_S1_ADDCK_I)


def _addck_reload(rtwdev: rtw89_dev) -> None:
    dack = rtwdev.dack

    rtwdev.phy_write32_mask(R_S0_RXDC, B_S0_RXDC_I, dack.addck_d[0][0])
    rtwdev.phy_write32_mask(R_S0_RXDC2, B_S0_RXDC2_Q2, dack.addck_d[0][1] >> 6)
    rtwdev.phy_write32_mask(R_S0_RXDC, B_S0_RXDC_Q, dack.addck_d[0][1] & 0x3f)
    rtwdev.phy_write32_set(R_S0_RXDC2, B_S0_RXDC2_MEN)
    rtwdev.phy_write32_mask(R_S1_RXDC, B_S1_RXDC_I, dack.addck_d[1][0])
    rtwdev.phy_write32_mask(R_S1_RXDC2, B_S1_RXDC2_Q2, dack.addck_d[1][1] >> 6)
    rtwdev.phy_write32_mask(R_S1_RXDC, B_S1_RXDC_Q, dack.addck_d[1][1] & 0x3f)
    rtwdev.phy_write32_set(R_S1_RXDC2, B_S1_RXDC2_EN)


def _dack_backup_s0(rtwdev: rtw89_dev) -> None:
    dack = rtwdev.dack

    rtwdev.phy_write32_set(R_S0_DACKI, B_S0_DACKI_EN)
    rtwdev.phy_write32_set(R_S0_DACKQ, B_S0_DACKQ_EN)
    rtwdev.phy_write32_set(R_P0_NRBW, B_P0_NRBW_DBG)

    for i in range(RTW89_DACK_MSBK_NR):
        rtwdev.phy_write32_mask(R_S0_DACKI, B_S0_DACKI_AR, i)
        dack.msbk_d[0][0][i] = rtwdev.phy_read32_mask(R_S0_DACKI7, B_S0_DACKI7_K)
        rtwdev.phy_write32_mask(R_S0_DACKQ, B_S0_DACKQ_AR, i)
        dack.msbk_d[0][1][i] = rtwdev.phy_read32_mask(R_S0_DACKQ7, B_S0_DACKQ7_K)
    dack.biask_d[0][0] = rtwdev.phy_read32_mask(R_S0_DACKI2, B_S0_DACKI2_K)
    dack.biask_d[0][1] = rtwdev.phy_read32_mask(R_S0_DACKQ2, B_S0_DACKQ2_K)
    dack.dadck_d[0][0] = rtwdev.phy_read32_mask(R_S0_DACKI8, B_S0_DACKI8_K) - 8 & 0xFF
    dack.dadck_d[0][1] = rtwdev.phy_read32_mask(R_S0_DACKQ8, B_S0_DACKQ8_K) - 8 & 0xFF


def _dack_backup_s1(rtwdev: rtw89_dev) -> None:
    dack = rtwdev.dack

    rtwdev.phy_write32_set(R_S1_DACKI, B_S1_DACKI_EN)
    rtwdev.phy_write32_set(R_S1_DACKQ, B_S1_DACKQ_EN)
    rtwdev.phy_write32_set(R_P1_DBGMOD, B_P1_DBGMOD_ON)

    for i in range(RTW89_DACK_MSBK_NR):
        rtwdev.phy_write32_mask(R_S1_DACKI, B_S1_DACKI_AR, i)
        dack.msbk_d[1][0][i] = rtwdev.phy_read32_mask(R_S1_DACKI7, B_S1_DACKI_K)
        rtwdev.phy_write32_mask(R_S1_DACKQ, B_S1_DACKQ_AR, i)
        dack.msbk_d[1][1][i] = rtwdev.phy_read32_mask(R_S1_DACKQ7, B_S1_DACKQ7_K)
    dack.biask_d[1][0] = rtwdev.phy_read32_mask(R_S1_DACKI2, B_S1_DACKI2_K)
    dack.biask_d[1][1] = rtwdev.phy_read32_mask(R_S1_DACKQ2, B_S1_DACKQ2_K)
    dack.dadck_d[1][0] = rtwdev.phy_read32_mask(R_S1_DACKI8, B_S1_DACKI8_K) - 8 & 0xFF
    dack.dadck_d[1][1] = rtwdev.phy_read32_mask(R_S1_DACKQ8, B_S1_DACKQ8_K) - 8 & 0xFF


def _dack_reload_by_path(rtwdev: rtw89_dev, path: int, index: int) -> None:
    dack = rtwdev.dack
    idx_offset = 0x50 if index else 0
    path_offset = 0x2000 if path == RF_PATH_B else 0
    tmp_offset = idx_offset + path_offset

    for tmp_reg, i in ((0x5e14, 12), (0x5e18, 8), (0x5e1c, 4), (0x5e20, 0)):
        tmp_reg += tmp_offset
        rtwdev.phy_write32(tmp_reg, int.from_bytes(dack.msbk_d[path][index][i:i + 4], "little"))
        logger.debug("[DACK]0x%x=0x%x", tmp_reg, rtwdev.phy_read32_mask(tmp_reg, MASKDWORD))
    rtwdev.phy_write32(0x5e24 + tmp_offset, dack.biask_d[path][index] << 22 | dack.dadck_d[path][index] << 14)


def _dack_reload(rtwdev: rtw89_dev, path: int) -> None:
    for i in range(RTW89_DACK_IDX_NR):
        _dack_reload_by_path(rtwdev, path, i)
    rtw89_rfk_parser(rtwdev, rtw8852a_rfk_dack_reload_defs_a if path == RF_PATH_A else rtw8852a_rfk_dack_reload_defs_b)


def _check_addc(rtwdev: rtw89_dev, path: int) -> None:
    """The C only prints the result."""
    dc_re = 0
    dc_im = 0
    rtw89_rfk_parser(rtwdev, rtw8852a_rfk_check_addc_defs_a if path == RF_PATH_A else rtw8852a_rfk_check_addc_defs_b)
    for _ in range(ADDC_T_AVG):
        tmp = rtwdev.phy_read32_mask(R_DBG32_D, MASKDWORD)
        dc_re += sign_extend32(u32_get_bits(tmp, 0xfff000), 11)
        dc_im += sign_extend32(u32_get_bits(tmp, 0xfff), 11)
    logger.debug("[DACK]S%d,dc_re = %d,dc_im = %d", path, dc_re / ADDC_T_AVG, dc_im / ADDC_T_AVG)


def _addck(rtwdev: rtw89_dev) -> None:
    dack = rtwdev.dack

    # S0
    rtw89_rfk_parser(rtwdev, rtw8852a_rfk_addck_reset_defs_a)
    _check_addc(rtwdev, RF_PATH_A)
    rtw89_rfk_parser(rtwdev, rtw8852a_rfk_addck_trigger_defs_a)
    ok, _ = read_poll_timeout_atomic(lambda: rtwdev.phy_read32_mask(0x1e00, 1 << 0), bool, 1, 10000)
    if not ok:
        logger.debug("[DACK]S0 ADDCK timeout")
        dack.addck_timeout[0] = True
    _check_addc(rtwdev, RF_PATH_A)
    rtw89_rfk_parser(rtwdev, rtw8852a_rfk_addck_restore_defs_a)

    # S1
    rtw89_rfk_parser(rtwdev, rtw8852a_rfk_addck_reset_defs_b)
    _check_addc(rtwdev, RF_PATH_B)
    rtw89_rfk_parser(rtwdev, rtw8852a_rfk_addck_trigger_defs_b)
    ok, _ = read_poll_timeout_atomic(lambda: rtwdev.phy_read32_mask(0x3e00, 1 << 0), bool, 1, 10000)
    if not ok:
        logger.debug("[DACK]S1 ADDCK timeout")
        dack.addck_timeout[1] = True
    _check_addc(rtwdev, RF_PATH_B)
    rtw89_rfk_parser(rtwdev, rtw8852a_rfk_addck_restore_defs_b)


def _check_dadc(rtwdev: rtw89_dev, path: int) -> None:
    rtw89_rfk_parser(rtwdev,
                     rtw8852a_rfk_check_dadc_defs_f_a if path == RF_PATH_A else rtw8852a_rfk_check_dadc_defs_f_b)
    _check_addc(rtwdev, path)
    rtw89_rfk_parser(rtwdev,
                     rtw8852a_rfk_check_dadc_defs_r_a if path == RF_PATH_A else rtw8852a_rfk_check_dadc_defs_r_b)


def _dack_s0(rtwdev: rtw89_dev) -> None:
    dack = rtwdev.dack

    rtw89_rfk_parser(rtwdev, rtw8852a_rfk_dack_defs_f_a)
    ok_i, _ = read_poll_timeout_atomic(lambda: rtwdev.phy_read32_mask(0x5e28, 1 << 15), bool, 1, 10000)
    ok_q, _ = read_poll_timeout_atomic(lambda: rtwdev.phy_read32_mask(0x5e78, 1 << 15), bool, 1, 10000)
    if not (ok_i and ok_q):
        logger.debug("[DACK]S0 MSBK timeout")
        dack.msbk_timeout[0] = True

    rtw89_rfk_parser(rtwdev, rtw8852a_rfk_dack_defs_m_a)
    ok_i, _ = read_poll_timeout_atomic(lambda: rtwdev.phy_read32_mask(0x5e48, 1 << 17), bool, 1, 10000)
    ok_q, _ = read_poll_timeout_atomic(lambda: rtwdev.phy_read32_mask(0x5e98, 1 << 17), bool, 1, 10000)
    if not (ok_i and ok_q):
        logger.debug("[DACK]S0 DADACK timeout")
        dack.dadck_timeout[0] = True

    rtw89_rfk_parser(rtwdev, rtw8852a_rfk_dack_defs_r_a)
    _check_dadc(rtwdev, RF_PATH_A)

    _dack_backup_s0(rtwdev)
    _dack_reload(rtwdev, RF_PATH_A)

    rtwdev.phy_write32_clr(R_P0_NRBW, B_P0_NRBW_DBG)


def _dack_s1(rtwdev: rtw89_dev) -> None:
    dack = rtwdev.dack

    rtw89_rfk_parser(rtwdev, rtw8852a_rfk_dack_defs_f_b)
    ok_i, _ = read_poll_timeout_atomic(lambda: rtwdev.phy_read32_mask(0x7e28, 1 << 15), bool, 1, 10000)
    ok_q, _ = read_poll_timeout_atomic(lambda: rtwdev.phy_read32_mask(0x7e78, 1 << 15), bool, 1, 10000)
    if not (ok_i and ok_q):
        logger.debug("[DACK]S1 MSBK timeout")
        dack.msbk_timeout[1] = True

    rtw89_rfk_parser(rtwdev, rtw8852a_rfk_dack_defs_m_b)
    ok_i, _ = read_poll_timeout_atomic(lambda: rtwdev.phy_read32_mask(0x7e48, 1 << 17), bool, 1, 10000)
    ok_q, _ = read_poll_timeout_atomic(lambda: rtwdev.phy_read32_mask(0x7e98, 1 << 17), bool, 1, 10000)
    if not (ok_i and ok_q):
        logger.debug("[DACK]S1 DADCK timeout")
        dack.dadck_timeout[1] = True

    rtw89_rfk_parser(rtwdev, rtw8852a_rfk_dack_defs_r_b)
    _check_dadc(rtwdev, RF_PATH_B)

    _dack_backup_s1(rtwdev)
    _dack_reload(rtwdev, RF_PATH_B)

    rtwdev.phy_write32_clr(R_P1_DBGMOD, B_P1_DBGMOD_ON)


def _dac_cal(rtwdev: rtw89_dev) -> None:
    rf0_0 = rtw89_read_rf(rtwdev, RF_PATH_A, RR_MOD, RFREG_MASK)
    rf1_0 = rtw89_read_rf(rtwdev, RF_PATH_B, RR_MOD, RFREG_MASK)
    rtw89_rfk_parser(rtwdev, rtw8852a_rfk_afe_init_defs)        # _afe_init
    rtw89_write_rf(rtwdev, RF_PATH_A, RR_RSV1, RR_RSV1_RST, 0x0)
    rtw89_write_rf(rtwdev, RF_PATH_B, RR_RSV1, RR_RSV1_RST, 0x0)
    rtw89_write_rf(rtwdev, RF_PATH_A, RR_MOD, RFREG_MASK, 0x30001)
    rtw89_write_rf(rtwdev, RF_PATH_B, RR_MOD, RFREG_MASK, 0x30001)
    _addck(rtwdev)
    _addck_backup(rtwdev)
    _addck_reload(rtwdev)
    rtw89_write_rf(rtwdev, RF_PATH_A, RR_MOD, RFREG_MASK, 0x40001)
    rtw89_write_rf(rtwdev, RF_PATH_B, RR_MOD, RFREG_MASK, 0x40001)
    rtw89_write_rf(rtwdev, RF_PATH_A, RR_MODOPT, RFREG_MASK, 0x0)
    rtw89_write_rf(rtwdev, RF_PATH_B, RR_MODOPT, RFREG_MASK, 0x0)
    _dack_s0(rtwdev)
    _dack_s1(rtwdev)
    logger.debug("[DACK]%s", rtwdev.dack)       # _dack_dump
    rtw89_write_rf(rtwdev, RF_PATH_A, RR_MOD, RFREG_MASK, rf0_0)
    rtw89_write_rf(rtwdev, RF_PATH_B, RR_MOD, RFREG_MASK, rf1_0)
    rtw89_write_rf(rtwdev, RF_PATH_A, RR_RSV1, RR_RSV1_RST, 0x1)
    rtw89_write_rf(rtwdev, RF_PATH_B, RR_RSV1, RR_RSV1_RST, 0x1)


def _iqk_rxk_setting(rtwdev: rtw89_dev, path: int) -> None:
    iqk_info = rtwdev.iqk

    rtwdev.phy_write32_set(R_P0_NRBW + (path << 13), B_P0_NRBW_DBG)
    rtwdev.phy_write32_mask(R_ANAPAR_PW15, B_ANAPAR_PW15, 0x3)
    rtwdev.phy_write32_mask(R_ANAPAR, B_ANAPAR_15, 0xa041)
    rtwdev.phy_write32_mask(R_ANAPAR_PW15, B_ANAPAR_PW15_H2, 0x3)
    rtwdev.phy_write32_mask(R_ANAPAR, B_ANAPAR_FLTRST, 0x0)
    rtwdev.phy_write32_mask(R_ANAPAR, B_ANAPAR_FLTRST, 0x1)
    rtwdev.phy_write32_mask(R_ANAPAR_PW15, B_ANAPAR_PW15_H2, 0x0)
    rtwdev.phy_write32_mask(R_ADC_FIFO, B_ADC_FIFO_RXK, 0x0303)
    rtwdev.phy_write32_mask(R_ADC_FIFO, B_ADC_FIFO_RXK, 0x0000)

    if iqk_info.iqk_band[path] == RTW89_BAND_2G:
        rtw89_write_rf(rtwdev, path, RR_MOD, RR_MOD_MASK, RR_MOD_V_RXK2)
        rtw89_write_rf(rtwdev, path, RR_RXK, RR_RXK_SEL2G, 0x1)
    elif iqk_info.iqk_band[path] == RTW89_BAND_5G:
        rtw89_write_rf(rtwdev, path, RR_MOD, RR_MOD_MASK, RR_MOD_V_RXK2)
        rtw89_write_rf(rtwdev, path, RR_WLSEL, RR_WLSEL_AG, 0x5)
        rtw89_write_rf(rtwdev, path, RR_RXK, RR_RXK_SEL5G, 0x1)
    tmp = rtw89_read_rf(rtwdev, path, RR_CFGCH, RFREG_MASK)
    rtw89_write_rf(rtwdev, path, RR_RSV4, RFREG_MASK, tmp)
    rtw89_write_rf(rtwdev, path, RR_RXKPLL, RR_RXKPLL_OFF, 0x13)
    rtw89_write_rf(rtwdev, path, RR_RXKPLL, RR_RXKPLL_POW, 0x0)
    rtw89_write_rf(rtwdev, path, RR_RXKPLL, RR_RXKPLL_POW, 0x1)
    time.sleep(0.000128)    # the PLL starts up meanwhile: nothing polls for it, and one USB read is too short


def _iqk_check_cal(rtwdev: rtw89_dev, path: int, ktype: int) -> None:
    """No result: the C always returns false, "no failure" (rtw8852a_rfk.c:804), so every fail bit is written as 0."""
    ok, _ = read_poll_timeout_atomic(lambda: rtwdev.phy_read32_mask(0xbff8, MASKBYTE0),
                                     lambda val: val == 0x55, 1, 8200)
    if not ok:
        logger.debug("[IQK]IQK timeout!!!")
    rtwdev.phy_write32_clr(R_NCTL_N1, MASKBYTE0)
    tmp = rtwdev.phy_read32_mask(R_NCTL_RPT, MASKDWORD)
    logger.debug("[IQK]S%x, type= %x, 0x8008 = 0x%x", path, ktype, tmp)


def _iqk_one_shot(rtwdev: rtw89_dev, path: int, ktype: int) -> None:
    """No debug dumps: iqk_xym_en, iqk_fft_en, iqk_sram_en and iqk_cfir_en are always false."""
    addr_rfc_ctl = 0x5864 if path == RF_PATH_A else 0x7864

    if ktype == ID_FLOK_COARSE:
        rtwdev.phy_write32_set(addr_rfc_ctl, 0x20000000)
        rtwdev.phy_write32_mask(R_IQK_DIF4, B_IQK_DIF4_TXT, 0x009)
        iqk_cmd = 0x108 | 1 << (4 + path)
    elif ktype == ID_FLOK_FINE:
        rtwdev.phy_write32_set(addr_rfc_ctl, 0x20000000)
        rtwdev.phy_write32_mask(R_IQK_DIF4, B_IQK_DIF4_TXT, 0x009)
        iqk_cmd = 0x208 | 1 << (4 + path)
    elif ktype == ID_TXK:
        rtwdev.phy_write32_clr(addr_rfc_ctl, 0x20000000)
        rtwdev.phy_write32_mask(R_IQK_DIF4, B_IQK_DIF4_TXT, 0x025)
        iqk_cmd = 0x008 | 1 << (path + 4) | (0x8 + RTW89_CHANNEL_WIDTH_20 & 0xf) << 8
    elif ktype == ID_RXK:
        rtwdev.phy_write32_set(addr_rfc_ctl, 0x20000000)
        rtwdev.phy_write32_mask(R_IQK_DIF4, B_IQK_DIF4_RXT, 0x011)
        iqk_cmd = 0x008 | 1 << (path + 4) | (0xb + RTW89_CHANNEL_WIDTH_20 & 0xf) << 8
    elif ktype == ID_NBRXK:
        rtwdev.phy_write32_set(addr_rfc_ctl, 0x20000000)
        rtwdev.phy_write32_mask(R_IQK_DIF4, B_IQK_DIF4_RXT, 0x011)
        iqk_cmd = 0x608 | 1 << (4 + path)
    else:
        return

    rtwdev.phy_write32_mask(R_NCTL_CFG, MASKDWORD, iqk_cmd + 1)
    rtwdev.phy_write32_set(R_DPK_CTL, B_DPK_CTL_EN)
    _iqk_check_cal(rtwdev, path, ktype)

    rtwdev.phy_write32_clr(addr_rfc_ctl, 0x20000000)


def _rxk_group_sel(rtwdev: rtw89_dev, path: int) -> None:
    """5 GHz only: 2.4 GHz takes _iqk_nbrxk."""
    iqk_info = rtwdev.iqk
    rxgn_a = (0x18C, 0x1A0, 0x28C, 0x2A0)
    attc2_a = (0x0, 0x0, 0x07, 0x30)
    attc1_a = (0x7, 0x5, 0x1, 0x1)

    for gp in range(0x4):
        rtw89_write_rf(rtwdev, path, RR_MOD, RR_MOD_M_RXG, rxgn_a[gp])
        rtw89_write_rf(rtwdev, path, RR_RXA2, RR_RXA2_C2, attc2_a[gp])
        rtw89_write_rf(rtwdev, path, RR_RXA2, RR_RXA2_C1, attc1_a[gp])
        rtwdev.phy_write32_set(R_IQK_CFG, B_IQK_CFG_SET)
        rf0 = rtw89_read_rf(rtwdev, path, RR_MOD, RFREG_MASK)
        rtwdev.phy_write32_mask(R_IQK_DIF2, B_IQK_DIF2_RXPI, rf0 | iqk_info.syn1to2)
        rtwdev.phy_write32_mask(R_IQK_COM, MASKDWORD, 0x40010100)
        rtwdev.phy_write32_clr(R_IQK_RES + (path << 8), B_IQK_RES_RXCFIR)
        rtwdev.phy_write32_set(R_CFIR_LUT + (path << 8), B_CFIR_LUT_SEL)
        rtwdev.phy_write32_clr(R_CFIR_LUT + (path << 8), B_CFIR_LUT_G3)
        rtwdev.phy_write32_mask(R_CFIR_LUT + (path << 8), B_CFIR_LUT_GP, gp)
        rtwdev.phy_write32_mask(R_IOQ_IQK_DPK, B_IOQ_IQK_DPK_EN, 0x1)
        rtwdev.phy_write32_clr(R_NCTL_N1, B_NCTL_N1_CIP)
        _iqk_one_shot(rtwdev, path, ID_RXK)
        rtwdev.phy_write32_mask(R_IQKINF, 1 << (16 + gp + path * 4), 0x0)

    rtw89_write_rf(rtwdev, path, RR_RXK, RR_RXK_SEL5G, 0x0)
    rtw89_write_rf(rtwdev, path, RR_RXKPLL, RR_RXKPLL_POW, 0x0)
    rtw89_write_rf(rtwdev, path, RR_WLSEL, RR_WLSEL_AG, 0x0)
    iqk_info.nb_rxcfir[path] = 0x40000000
    rtwdev.phy_write32_mask(R_IQK_RES + (path << 8), B_IQK_RES_RXCFIR, 0x5)


def _iqk_nbrxk(rtwdev: rtw89_dev, path: int) -> None:
    """2.4 GHz only: 5 GHz takes _rxk_group_sel."""
    iqk_info = rtwdev.iqk
    group = 0x0
    idxrxgain_g = 0x1E0
    idxattc2_g = 0x15
    idxattc1_g = 0x0

    rtw89_write_rf(rtwdev, path, RR_MOD, RR_MOD_M_RXG, idxrxgain_g)
    rtw89_write_rf(rtwdev, path, RR_RXBB, RR_RXBB_C2G, idxattc2_g)
    rtw89_write_rf(rtwdev, path, RR_RXBB, RR_RXBB_C1G, idxattc1_g)
    rtwdev.phy_write32_set(R_IQK_CFG, B_IQK_CFG_SET)
    rf0 = rtw89_read_rf(rtwdev, path, RR_MOD, RFREG_MASK)
    rtwdev.phy_write32_mask(R_IQK_DIF2, B_IQK_DIF2_RXPI, rf0 | iqk_info.syn1to2)
    rtwdev.phy_write32_mask(R_IQK_COM, MASKDWORD, 0x40010100)
    rtwdev.phy_write32_clr(R_IQK_RES + (path << 8), B_IQK_RES_RXCFIR)
    rtwdev.phy_write32_set(R_CFIR_LUT + (path << 8), B_CFIR_LUT_SEL)
    rtwdev.phy_write32_clr(R_CFIR_LUT + (path << 8), B_CFIR_LUT_G3)
    rtwdev.phy_write32_mask(R_CFIR_LUT + (path << 8), B_CFIR_LUT_GP, group)
    rtwdev.phy_write32_set(R_IOQ_IQK_DPK, B_IOQ_IQK_DPK_EN)
    rtwdev.phy_write32_clr(R_NCTL_N1, B_NCTL_N1_CIP)
    _iqk_one_shot(rtwdev, path, ID_NBRXK)

    rtw89_write_rf(rtwdev, path, RR_RXK, RR_RXK_SEL2G, 0x0)
    rtw89_write_rf(rtwdev, path, RR_RXKPLL, RR_RXKPLL_POW, 0x0)
    tmp = rtwdev.phy_read32_mask(R_RXIQC + (path << 8), MASKDWORD)
    iqk_info.nb_rxcfir[path] = tmp | 0x2


def _iqk_rxclk_setting(rtwdev: rtw89_dev, path: int) -> None:
    rtwdev.phy_write32_mask(R_CFIR_SYS + (path << 8), MASKDWORD, 0x44000a08)
    rtwdev.phy_write32_mask(R_P0_RXCK + (path << 13), B_P0_RXCK_VAL, 0x1)
    rtwdev.phy_write32_set(R_P0_RXCK + (path << 13), B_P0_RXCK_ON)
    rtwdev.phy_write32_set(R_UPD_CLK_ADC, B_UPD_CLK_ADC_ON)
    rtwdev.phy_write32_clr(R_UPD_CLK_ADC, B_UPD_CLK_ADC_VAL)


def _txk_group_sel(rtwdev: rtw89_dev, path: int) -> None:
    a_txgain = (0xE466, 0x646D, 0xE4E2, 0x64ED)
    g_txgain = (0x60e8, 0x60f0, 0x61e8, 0x61ED)
    a_itqt = (0x12, 0x12, 0x12, 0x1b)
    g_itqt = (0x09, 0x12, 0x12, 0x12)
    g_attsmxr = (0x0, 0x1, 0x1, 0x1)
    iqk_info = rtwdev.iqk

    for gp in range(0x4):
        if iqk_info.iqk_band[path] == RTW89_BAND_2G:
            rtwdev.phy_write32_mask(R_RFGAIN_BND + (path << 8), B_RFGAIN_BND, 0x08)
            rtw89_write_rf(rtwdev, path, RR_GAINTX, RR_GAINTX_ALL, g_txgain[gp])
            rtw89_write_rf(rtwdev, path, RR_TXG1, RR_TXG1_ATT1, g_attsmxr[gp])
            rtw89_write_rf(rtwdev, path, RR_TXG2, RR_TXG2_ATT0, g_attsmxr[gp])
            rtwdev.phy_write32_mask(R_KIP_IQP + (path << 8), MASKDWORD, g_itqt[gp])
        elif iqk_info.iqk_band[path] == RTW89_BAND_5G:
            rtwdev.phy_write32_mask(R_RFGAIN_BND + (path << 8), B_RFGAIN_BND, 0x04)
            rtw89_write_rf(rtwdev, path, RR_GAINTX, RR_GAINTX_ALL, a_txgain[gp])
            rtwdev.phy_write32_mask(R_KIP_IQP + (path << 8), MASKDWORD, a_itqt[gp])
        rtwdev.phy_write32_clr(R_IQK_RES + (path << 8), B_IQK_RES_TXCFIR)
        rtwdev.phy_write32_set(R_CFIR_LUT + (path << 8), B_CFIR_LUT_SEL)
        rtwdev.phy_write32_set(R_CFIR_LUT + (path << 8), B_CFIR_LUT_G3)
        rtwdev.phy_write32_mask(R_CFIR_LUT + (path << 8), B_CFIR_LUT_GP, gp)
        rtwdev.phy_write32_clr(R_NCTL_N1, B_NCTL_N1_CIP)
        _iqk_one_shot(rtwdev, path, ID_TXK)
        rtwdev.phy_write32_mask(R_IQKINF, 1 << (8 + gp + path * 4), 0x0)

    iqk_info.nb_txcfir[path] = 0x40000000
    rtwdev.phy_write32_mask(R_IQK_RES + (path << 8), B_IQK_RES_TXCFIR, 0x5)
    tmp = rtwdev.phy_read32_mask(R_TXIQC + (path << 8), MASKDWORD)
    logger.debug("[IQK]S%x, 0x8%x38 = 0x%x", path, 1 << path, tmp)


def _lok_res_table(rtwdev: rtw89_dev, path: int, ibias: int) -> None:
    logger.debug("[IQK]S%x, ibias = %x", path, ibias)
    rtw89_write_rf(rtwdev, path, RR_LUTWE, RFREG_MASK, 0x2)
    rtw89_write_rf(rtwdev, path, RR_LUTWA, RFREG_MASK, 0x0 if rtwdev.iqk.iqk_band[path] == RTW89_BAND_2G else 0x1)
    rtw89_write_rf(rtwdev, path, RR_LUTWD0, RFREG_MASK, ibias)
    rtw89_write_rf(rtwdev, path, RR_LUTWE, RFREG_MASK, 0x0)


def _lok_finetune_check(rtwdev: rtw89_dev, path: int) -> bool:
    """True is a failure."""
    tmp = rtw89_read_rf(rtwdev, path, RR_TXMO, RFREG_MASK)
    core_i = u32_get_bits(tmp, RR_TXMO_COI)
    core_q = u32_get_bits(tmp, RR_TXMO_COQ)
    logger.debug("[IQK][FineLOK] S%x, 0x58 = 0x%x, i = 0x%x, q = 0x%x", path, tmp, core_i, core_q)
    return core_i < 0x2 or core_i > 0x1d or core_q < 0x2 or core_q > 0x1d


def _iqk_lok(rtwdev: rtw89_dev, path: int) -> bool:
    iqk_info = rtwdev.iqk
    itqt = 0x12

    if iqk_info.iqk_band[path] == RTW89_BAND_2G:
        rtw89_write_rf(rtwdev, path, RR_GAINTX, RR_GAINTX_ALL, 0xe5e0)
        itqt = 0x09
    elif iqk_info.iqk_band[path] == RTW89_BAND_5G:
        rtw89_write_rf(rtwdev, path, RR_GAINTX, RR_GAINTX_ALL, 0xe4e0)
        itqt = 0x12
    rtwdev.phy_write32_set(R_IQK_CFG, B_IQK_CFG_SET)
    rf0 = rtw89_read_rf(rtwdev, path, RR_MOD, RFREG_MASK)
    rtwdev.phy_write32_mask(R_IQK_DIF1, B_IQK_DIF1_TXPI, rf0 | iqk_info.syn1to2)
    rtwdev.phy_write32_clr(R_IQK_RES + (path << 8), B_IQK_RES_TXCFIR)
    rtwdev.phy_write32_mask(R_CFIR_LUT + (path << 8), B_CFIR_LUT_SEL, 0x1)
    rtwdev.phy_write32_mask(R_CFIR_LUT + (path << 8), B_CFIR_LUT_G3, 0x1)
    rtwdev.phy_write32_mask(R_CFIR_LUT + (path << 8), B_CFIR_LUT_GP, 0x0)
    rtwdev.phy_write32_set(R_IOQ_IQK_DPK, B_IOQ_IQK_DPK_EN)
    rtwdev.phy_write32_clr(R_NCTL_N1, B_NCTL_N1_CIP)
    rtwdev.phy_write32_mask(R_KIP_IQP + (path << 8), MASKDWORD, itqt)
    _iqk_one_shot(rtwdev, path, ID_FLOK_COARSE)
    rtwdev.phy_write32_mask(R_KIP_IQP + (path << 8), MASKDWORD, itqt)
    _iqk_one_shot(rtwdev, path, ID_FLOK_FINE)
    return _lok_finetune_check(rtwdev, path)


def _iqk_txk_setting(rtwdev: rtw89_dev, path: int) -> None:
    iqk_info = rtwdev.iqk

    rtwdev.phy_write32_set(R_P0_NRBW + (path << 13), B_P0_NRBW_DBG)
    rtwdev.phy_write32_mask(R_ANAPAR_PW15, B_ANAPAR_PW15, 0x1f)
    rtwdev.phy_write32_mask(R_ANAPAR_PW15, B_ANAPAR_PW15, 0x13)
    rtwdev.phy_write32_mask(R_ANAPAR, B_ANAPAR_15, 0x0001)
    rtwdev.phy_write32_mask(R_ANAPAR, B_ANAPAR_15, 0x0041)
    rtwdev.phy_write32_mask(R_ADC_FIFO, B_ADC_FIFO_RXK, 0x0303)
    rtwdev.phy_write32_mask(R_ADC_FIFO, B_ADC_FIFO_RXK, 0x0000)
    if iqk_info.iqk_band[path] == RTW89_BAND_2G:
        rtw89_write_rf(rtwdev, path, RR_XALNA2, RR_XALNA2_SW, 0x00)
        rtw89_write_rf(rtwdev, path, RR_RCKD, RR_RCKD_POW, 0x3f)
        rtw89_write_rf(rtwdev, path, RR_TXG1, RR_TXG1_ATT2, 0x0)
        rtw89_write_rf(rtwdev, path, RR_TXG1, RR_TXG1_ATT1, 0x1)
        rtw89_write_rf(rtwdev, path, RR_TXG2, RR_TXG2_ATT0, 0x1)
        rtw89_write_rf(rtwdev, path, RR_TXGA, RR_TXGA_LOK_EN, 0x0)
        rtw89_write_rf(rtwdev, path, RR_LUTWE, RR_LUTWE_LOK, 0x1)
        rtw89_write_rf(rtwdev, path, RR_LUTDBG, RR_LUTDBG_LOK, 0x0)
        rtw89_write_rf(rtwdev, path, RR_LUTWA, RR_LUTWA_MASK, 0x000)
        rtw89_write_rf(rtwdev, path, RR_RSV2, RFREG_MASK, 0x80200)
        rtw89_write_rf(rtwdev, path, RR_DTXLOK, RFREG_MASK, 0x80200)
        rtw89_write_rf(rtwdev, path, RR_MOD, RFREG_MASK, 0x403e0 | iqk_info.syn1to2)
    elif iqk_info.iqk_band[path] == RTW89_BAND_5G:
        rtw89_write_rf(rtwdev, path, RR_XGLNA2, RR_XGLNA2_SW, 0x00)
        rtw89_write_rf(rtwdev, path, RR_RCKD, RR_RCKD_POW, 0x3f)
        rtw89_write_rf(rtwdev, path, RR_BIASA, RR_BIASA_A, 0x7)
        rtw89_write_rf(rtwdev, path, RR_TXGA, RR_TXGA_LOK_EN, 0x0)
        rtw89_write_rf(rtwdev, path, RR_LUTWE, RR_LUTWE_LOK, 0x1)
        rtw89_write_rf(rtwdev, path, RR_LUTDBG, RR_LUTDBG_LOK, 0x0)
        rtw89_write_rf(rtwdev, path, RR_LUTWA, RR_LUTWA_MASK, 0x100)
        rtw89_write_rf(rtwdev, path, RR_RSV2, RFREG_MASK, 0x80200)
        rtw89_write_rf(rtwdev, path, RR_DTXLOK, RFREG_MASK, 0x80200)
        rtw89_write_rf(rtwdev, path, RR_LUTWD0, RFREG_MASK, 0x1)
        rtw89_write_rf(rtwdev, path, RR_LUTWD0, RFREG_MASK, 0x0)
        rtw89_write_rf(rtwdev, path, RR_MOD, RFREG_MASK, 0x403e0 | iqk_info.syn1to2)


def _iqk_txclk_setting(rtwdev: rtw89_dev, path: int) -> None:
    rtwdev.phy_write32_mask(R_CFIR_SYS + (path << 8), MASKDWORD, 0xce000a08)


def _iqk_info_iqk(rtwdev: rtw89_dev, path: int) -> None:
    iqk_info = rtwdev.iqk

    rtwdev.phy_write32_mask(R_IQKINF, 1 << 0 << path * 4, 0x0)      # lok_cor_fail
    rtwdev.phy_write32_mask(R_IQKINF, 1 << 1 << path * 4, 0x0)      # lok_fin_fail
    rtwdev.phy_write32_mask(R_IQKINF, 1 << 2 << path * 4, 0x0)      # iqk_tx_fail
    rtwdev.phy_write32_mask(R_IQKINF, 1 << 3 << path * 4, 0x0)      # iqk_rx_fail

    bp_iqkenable = rtwdev.phy_read32_mask(R_IQK_RES + (path << 8), MASKDWORD)
    bp_txkresult = rtwdev.phy_read32_mask(R_TXIQC + (path << 8), MASKDWORD)
    bp_rxkresult = rtwdev.phy_read32_mask(R_RXIQC + (path << 8), MASKDWORD)
    logger.debug("[IQK]S%d enable 0x%x, TXK 0x%x, RXK 0x%x", path, bp_iqkenable, bp_txkresult, bp_rxkresult)

    rtwdev.phy_write32_mask(R_IQKINF2, B_IQKINF2_KCNT, iqk_info.iqk_times)

    tmp = rtwdev.phy_read32_mask(R_IQKINF, 0x0000000f << path * 4)
    if tmp != 0x0:
        iqk_info.iqk_fail_cnt += 1
    rtwdev.phy_write32_mask(R_IQKINF2, 0x00ff0000 << path * 4, iqk_info.iqk_fail_cnt)


def _iqk_by_path(rtwdev: rtw89_dev, path: int) -> None:
    """No _iqk_nbtxk: is_nbiqk is always false."""
    iqk_info = rtwdev.iqk

    _iqk_txclk_setting(rtwdev, path)
    for ibias in range(0x1, 0x4):
        _lok_res_table(rtwdev, path, ibias)
        _iqk_txk_setting(rtwdev, path)
        lok_is_fail = _iqk_lok(rtwdev, path)
        if not lok_is_fail:
            break
    _txk_group_sel(rtwdev, path)

    _iqk_rxclk_setting(rtwdev, path)
    _iqk_rxk_setting(rtwdev, path)
    if iqk_info.iqk_band[path] == RTW89_BAND_2G:
        _iqk_nbrxk(rtwdev, path)
    else:
        _rxk_group_sel(rtwdev, path)

    _iqk_info_iqk(rtwdev, path)


def _iqk_get_ch_info(rtwdev: rtw89_dev, path: int) -> None:
    """No search for an empty iqk_mcc_ch slot: the C drops the result."""
    iqk_info = rtwdev.iqk
    chan = rtw89_chan_get(rtwdev, RTW89_CHANCTX_0)

    reg_rf18 = rtw89_read_rf(rtwdev, path, RR_CFGCH, RFREG_MASK)
    logger.debug("[IQK]cfg ch = %d", reg_rf18)
    reg_35c = rtwdev.phy_read32_mask(0x35c, 0x00000c00)

    iqk_info.iqk_band[path] = chan.band_type
    iqk_info.syn1to2 = 0x1 if reg_35c == 0x01 else 0x0

    rtwdev.phy_write32_mask(R_IQKINF, B_IQKINF_VER, RTW8852A_IQK_VER)
    rtwdev.phy_write32_mask(R_IQKCH, 0x000f << path * 16, iqk_info.iqk_band[path])
    rtwdev.phy_write32_mask(R_IQKCH, 0x00f0 << path * 16, chan.band_width)
    rtwdev.phy_write32_mask(R_IQKCH, 0xff00 << path * 16, chan.channel)

    rtwdev.phy_write32_mask(R_IQKINF2, 0x000000ff, RTW8852A_NCTL_VER)


def _iqk_restore(rtwdev: rtw89_dev, path: int) -> None:
    iqk_info = rtwdev.iqk

    rtwdev.phy_write32_mask(R_TXIQC + (path << 8), MASKDWORD, iqk_info.nb_txcfir[path])
    rtwdev.phy_write32_mask(R_RXIQC + (path << 8), MASKDWORD, iqk_info.nb_rxcfir[path])
    rtwdev.phy_write32_clr(R_NCTL_RPT, MASKDWORD)
    rtwdev.phy_write32_clr(R_MDPK_RX_DCK, MASKDWORD)
    rtwdev.phy_write32_mask(R_KIP_SYSCFG, MASKDWORD, 0x80000000)
    rtwdev.phy_write32_clr(R_KPATH_CFG, MASKDWORD)
    rtwdev.phy_write32_clr(R_GAPK, B_GAPK_ADR)
    rtwdev.phy_write32_mask(R_CFIR_SYS + (path << 8), MASKDWORD, 0x10010000)
    rtwdev.phy_write32_clr(R_KIP + (path << 8), B_KIP_RFGAIN)
    rtwdev.phy_write32_mask(R_CFIR_MAP + (path << 8), MASKDWORD, 0xe4e4e4e4)
    rtwdev.phy_write32_clr(R_CFIR_LUT + (path << 8), B_CFIR_LUT_SEL)
    rtwdev.phy_write32_clr(R_KIP_IQP + (path << 8), B_KIP_IQP_IQSW)
    rtwdev.phy_write32_mask(R_LOAD_COEF + (path << 8), MASKDWORD, 0x00000002)
    rtw89_write_rf(rtwdev, path, RR_LUTWE, RR_LUTWE_LOK, 0x0)
    rtw89_write_rf(rtwdev, path, RR_RCKD, RR_RCKD_POW, 0x0)
    rtw89_write_rf(rtwdev, path, RR_LUTWE, RR_LUTWE_LOK, 0x0)
    rtw89_write_rf(rtwdev, path, RR_MOD, RR_MOD_MASK, RR_MOD_V_RX)
    rtw89_write_rf(rtwdev, path, RR_TXRSV, RR_TXRSV_GAPK, 0x0)
    rtw89_write_rf(rtwdev, path, RR_BIAS, RR_BIAS_GAPK, 0x0)
    rtw89_write_rf(rtwdev, path, RR_RSV1, RR_RSV1_RST, 0x1)


def _iqk_preset(rtwdev: rtw89_dev, path: int) -> None:
    idx = 0x0       # iqk_table_idx: the C never sets another

    rtwdev.phy_write32_mask(R_COEF_SEL + (path << 8), B_COEF_SEL_IQC, idx)
    rtwdev.phy_write32_mask(R_CFIR_LUT + (path << 8), B_CFIR_LUT_G2, idx)
    rtw89_write_rf(rtwdev, path, RR_RSV1, RR_RSV1_RST, 0x0)
    rtwdev.phy_write32_mask(R_NCTL_RPT, MASKDWORD, 0x00000080)
    rtwdev.phy_write32_clr(R_NCTL_RW, MASKDWORD)
    rtwdev.phy_write32_mask(R_KIP_SYSCFG, MASKDWORD, 0x81ff010a)
    rtwdev.phy_write32_mask(R_KPATH_CFG, MASKDWORD, 0x00200000)
    rtwdev.phy_write32_mask(R_MDPK_RX_DCK, MASKDWORD, 0x80000000)
    rtwdev.phy_write32_clr(R_LOAD_COEF + (path << 8), MASKDWORD)


def _doiqk(rtwdev: rtw89_dev, path: int) -> None:
    iqk_info = rtwdev.iqk

    iqk_info.iqk_times = iqk_info.iqk_times + 1 & 0xff
    _iqk_get_ch_info(rtwdev, path)
    backup_bb_val = _rfk_backup_bb_reg(rtwdev)
    backup_rf_val = _rfk_backup_rf_reg(rtwdev, path)
    rtw89_rfk_parser(rtwdev, rtw8852a_rfk_iqk_set_defs_nondbcc_path01)          # _iqk_macbb_setting
    _iqk_preset(rtwdev, path)
    _iqk_by_path(rtwdev, path)
    _iqk_restore(rtwdev, path)
    rtw89_rfk_parser(rtwdev, rtw8852a_rfk_iqk_restore_defs_nondbcc_path01)      # _iqk_afebb_restore
    _rfk_restore_bb_reg(rtwdev, backup_bb_val)
    _rfk_restore_rf_reg(rtwdev, backup_rf_val, path)


def _rck(rtwdev: rtw89_dev, path: int) -> None:
    rf_reg5 = rtw89_read_rf(rtwdev, path, RR_RSV1, RFREG_MASK)

    rtw89_write_rf(rtwdev, path, RR_RSV1, RR_RSV1_RST, 0x0)
    rtw89_write_rf(rtwdev, path, RR_MOD, RR_MOD_MASK, RR_MOD_V_RX)
    logger.debug("[RCK] RF0x00 = 0x%x", rtw89_read_rf(rtwdev, path, RR_MOD, RFREG_MASK))

    # RCK trigger
    rtw89_write_rf(rtwdev, path, RR_RCKC, RFREG_MASK, 0x00240)
    ok, _ = read_poll_timeout_atomic(lambda: rtw89_read_rf(rtwdev, path, 0x1c, 1 << 3), bool, 2, 20)
    if not ok:
        logger.debug("[RCK] RCK timeout")

    rck_val = rtw89_read_rf(rtwdev, path, RR_RCKC, RR_RCKC_CA)
    rtw89_write_rf(rtwdev, path, RR_RCKC, RFREG_MASK, rck_val)

    # RCK_ADC_OFFSET
    rtw89_write_rf(rtwdev, path, RR_RCKO, RR_RCKO_OFF, 0x4)

    rtw89_write_rf(rtwdev, path, RR_RFC, RR_RFC_CKEN, 0x1)
    rtw89_write_rf(rtwdev, path, RR_RFC, RR_RFC_CKEN, 0x0)

    rtw89_write_rf(rtwdev, path, RR_RSV1, RFREG_MASK, rf_reg5)

    # The C reads these as arguments of rtw89_debug, which gcc evaluates last to first.
    rcko = rtw89_read_rf(rtwdev, path, RR_RCKO, RFREG_MASK)
    rcks = rtw89_read_rf(rtwdev, path, RR_RCKS, RFREG_MASK)
    rckc = rtw89_read_rf(rtwdev, path, RR_RCKC, RFREG_MASK)
    logger.debug("[RCK] RF 0x1b / 0x1c / 0x1d = 0x%x / 0x%x / 0x%x", rckc, rcks, rcko)


def _set_rx_dck(rtwdev: rtw89_dev, path: int, is_afe: bool) -> None:
    ori_val = rtwdev.phy_read32_mask(R_P0_RXCK + (path << 13), MASKDWORD)

    if is_afe:
        rtwdev.phy_write32_set(R_P0_NRBW + (path << 13), B_P0_NRBW_DBG)
        rtwdev.phy_write32_set(R_P0_RXCK + (path << 13), B_P0_RXCK_ON)
        rtwdev.phy_write32_mask(R_P0_RXCK + (path << 13), B_P0_RXCK_VAL, 0x3)
        rtwdev.phy_write32_set(R_S0_RXDC2 + (path << 13), B_S0_RXDC2_MEN)
        rtwdev.phy_write32_mask(R_S0_RXDC2 + (path << 13), B_S0_RXDC2_AVG, 0x3)
        rtwdev.phy_write32_mask(R_ANAPAR_PW15, B_ANAPAR_PW15_H, 0x3)
        rtwdev.phy_write32_clr(R_ANAPAR, B_ANAPAR_ADCCLK)
        rtwdev.phy_write32_clr(R_ANAPAR, B_ANAPAR_FLTRST)
        rtwdev.phy_write32_set(R_ANAPAR, B_ANAPAR_FLTRST)
        rtwdev.phy_write32_mask(R_ANAPAR, B_ANAPAR_CRXBB, 0x1)

    rtw89_write_rf(rtwdev, path, RR_DCK2, RR_DCK2_CYCLE, 0x3f)
    rtw89_write_rf(rtwdev, path, RR_DCK1, RR_DCK1_SEL, is_afe)

    rtw89_write_rf(rtwdev, path, RR_DCK, RR_DCK_LV, 0x0)
    rtw89_write_rf(rtwdev, path, RR_DCK, RR_DCK_LV, 0x1)
    time.sleep(0.0006)      # the calibration runs meanwhile: nothing polls for its end, and one USB read is too short
    rtw89_write_rf(rtwdev, path, RR_DCK, RR_DCK_LV, 0x0)

    if is_afe:
        rtwdev.phy_write32_clr(R_P0_NRBW + (path << 13), B_P0_NRBW_DBG)
        rtwdev.phy_write32_mask(R_P0_RXCK + (path << 13), MASKDWORD, ori_val)


def _rx_dck(rtwdev: rtw89_dev, is_afe: bool) -> None:
    for path in range(RF_PATH_NUM_8852A):
        rf_reg5 = rtw89_read_rf(rtwdev, path, RR_RSV1, RFREG_MASK)
        dck_tune = rtw89_read_rf(rtwdev, path, RR_DCK, RR_DCK_FINE)

        if rtwdev.is_tssi_mode[path]:
            rtwdev.phy_write32_set(0x5818 + (path << 13), 1 << 30)      # TSSI pause

        rtw89_write_rf(rtwdev, path, RR_RSV1, RR_RSV1_RST, 0x0)
        rtw89_write_rf(rtwdev, path, RR_DCK, RR_DCK_FINE, 0x0)
        rtw89_write_rf(rtwdev, path, RR_MOD, RR_MOD_MASK, RR_MOD_V_RX)
        _set_rx_dck(rtwdev, path, is_afe)
        rtw89_write_rf(rtwdev, path, RR_DCK, RR_DCK_FINE, dck_tune)
        rtw89_write_rf(rtwdev, path, RR_RSV1, RFREG_MASK, rf_reg5)

        if rtwdev.is_tssi_mode[path]:
            rtwdev.phy_write32_clr(0x5818 + (path << 13), 1 << 30)      # TSSI resume


def _dpk_bkup_kip(rtwdev: rtw89_dev, path: int) -> list[int]:
    return [rtwdev.phy_read32_mask(reg + (path << 8), MASKDWORD) for reg in kip_reg]


def _dpk_reload_kip(rtwdev: rtw89_dev, reg_bkup: list[int], path: int) -> None:
    for reg, val in zip(kip_reg, reg_bkup):
        rtwdev.phy_write32_mask(reg + (path << 8), MASKDWORD, val)


def _dpk_one_shot(rtwdev: rtw89_dev, path: int, id_: int) -> None:
    """No result: no caller in the C looks at it."""
    dpk_cmd = id_ << 8 | 0x19 + (path << 4)

    rtwdev.phy_write32_mask(R_NCTL_CFG, MASKDWORD, dpk_cmd)
    rtwdev.phy_write32_set(R_DPK_CTL, B_DPK_CTL_EN)

    ok, _ = read_poll_timeout_atomic(lambda: rtwdev.phy_read32_mask(0xbff8, MASKBYTE0),
                                     lambda val: val == 0x55, 10, 20000)

    rtwdev.phy_write32_clr(R_NCTL_N1, MASKBYTE0)
    logger.debug("[DPK] one-shot 0x%x (ok = %s)", dpk_cmd, ok)


def _dpk_information(rtwdev: rtw89_dev, path: int) -> None:
    dpk = rtwdev.dpk
    chan = rtw89_chan_get(rtwdev, RTW89_CHANCTX_0)
    kidx = dpk.cur_idx[path]

    dpk.bp[path][kidx].band = chan.band_type
    dpk.bp[path][kidx].ch = chan.channel
    logger.debug("[DPK] S%d[%d]: TSSI %s, CH%d", path, kidx, rtwdev.is_tssi_mode[path], chan.channel)


def _dpk_tssi_pause(rtwdev: rtw89_dev, path: int, is_pause: bool) -> None:
    rtwdev.phy_write32_mask(R_P0_TSSI_TRK + (path << 13), B_P0_TSSI_TRK_EN, is_pause)


def _dpk_kip_setting(rtwdev: rtw89_dev, path: int, kidx: int) -> None:
    rtwdev.phy_write32_mask(R_NCTL_RPT, MASKDWORD, 0x00000080)
    rtwdev.phy_write32_mask(R_KIP_CLK, MASKDWORD, 0x00093f3f)
    rtwdev.phy_write32_mask(R_KIP_SYSCFG, MASKDWORD, 0x807f030a)
    rtwdev.phy_write32_mask(R_CFIR_SYS + (path << 8), MASKDWORD, 0xce000a08)
    rtwdev.phy_write32_mask(R_DPK_CFG, B_DPK_CFG_IDX, 0x2)
    rtwdev.phy_write32_mask(R_NCTL_CFG, B_NCTL_CFG_SPAGE, path)     # subpage_id
    rtwdev.phy_write32_mask(R_DPD_CH0 + (path << 8) + (kidx << 2), MASKDWORD, 0x003f2e2e)
    rtwdev.phy_write32_mask(R_DPD_CH0A + (path << 8) + (kidx << 2), MASKDWORD, 0x005b5b5b)


def _dpk_kip_restore(rtwdev: rtw89_dev, path: int) -> None:
    rtwdev.phy_write32_clr(R_NCTL_RPT, MASKDWORD)
    rtwdev.phy_write32_mask(R_KIP_SYSCFG, MASKDWORD, 0x80000000)
    rtwdev.phy_write32_mask(R_CFIR_SYS + (path << 8), MASKDWORD, 0x10010000)
    rtwdev.phy_write32_clr(R_KIP_CLK, MASKDWORD)

    if rtwdev.hal.cv > CHIP_CBV:
        rtwdev.phy_write32_mask(R_DPD_COM + (path << 8), 1 << 15, 0x1)


def _dpk_get_thermal(rtwdev: rtw89_dev, kidx: int, path: int) -> None:
    ther_dpk = ewma_thermal_read(rtwdev.phystat.avg_thermal[path])
    rtwdev.dpk.bp[path][kidx].ther_dpk = ther_dpk
    logger.debug("[DPK] thermal@DPK = 0x%x", ther_dpk)


def _dpk_rf_setting(rtwdev: rtw89_dev, path: int, kidx: int) -> None:
    if rtwdev.dpk.bp[path][kidx].band == RTW89_BAND_2G:
        rtw89_write_rf(rtwdev, path, RR_MOD, RR_MOD_DPK, 0x280b)
        rtw89_write_rf(rtwdev, path, RR_RXBB, RR_RXBB_ATTC, 0x0)
        rtw89_write_rf(rtwdev, path, RR_RXBB, RR_RXBB_ATTR, 0x4)
        rtw89_write_rf(rtwdev, path, RR_MIXER, RR_MIXER_GN, 0x0)
    else:
        rtw89_write_rf(rtwdev, path, RR_MOD, RR_MOD_DPK, 0x282e)
        rtw89_write_rf(rtwdev, path, RR_BIASA2, RR_BIASA2_LB, 0x7)
        rtw89_write_rf(rtwdev, path, RR_TXATANK, RR_TXATANK_LBSW, 0x3)
        rtw89_write_rf(rtwdev, path, RR_RXA, RR_RXA_DPK, 0x3)
    rtw89_write_rf(rtwdev, path, RR_RCKD, RR_RCKD_BW, 0x1)
    rtw89_write_rf(rtwdev, path, RR_BTC, RR_BTC_TXBB, RTW89_CHANNEL_WIDTH_20 + 1)
    rtw89_write_rf(rtwdev, path, RR_BTC, RR_BTC_RXBB, 0x0)

    # Arguments of one rtw89_debug: last to first, as in _rck.
    btc = rtw89_read_rf(rtwdev, path, RR_BTC, RFREG_MASK)
    modopt = rtw89_read_rf(rtwdev, path, RR_MODOPT, RFREG_MASK)
    mod = rtw89_read_rf(rtwdev, path, RR_MOD, RFREG_MASK)
    logger.debug("[DPK] RF 0x0/0x1/0x1a = 0x%x/ 0x%x/ 0x%x", mod, modopt, btc)


def _dpk_manual_txcfir(rtwdev: rtw89_dev, path: int, is_manual: bool) -> None:
    if is_manual:
        rtwdev.phy_write32_mask(R_KIP + (path << 8), B_KIP_RFGAIN, 0x1)
        tmp_pad = rtw89_read_rf(rtwdev, path, RR_GAINTX, RR_GAINTX_PAD)
        rtwdev.phy_write32_mask(R_RFGAIN + (path << 8), B_RFGAIN_PAD, tmp_pad)

        tmp_txbb = rtw89_read_rf(rtwdev, path, RR_GAINTX, RR_GAINTX_BB)
        rtwdev.phy_write32_mask(R_RFGAIN + (path << 8), B_RFGAIN_TXBB, tmp_txbb)

        rtwdev.phy_write32_mask(R_LOAD_COEF + (path << 8), B_LOAD_COEF_CFIR, 0x1)
        rtwdev.phy_write32_clr(R_LOAD_COEF + (path << 8), B_LOAD_COEF_CFIR)

        rtwdev.phy_write32_mask(R_LOAD_COEF + (path << 8), 1 << 1, 0x1)
        logger.debug("[DPK] PAD_man / TXBB_man = 0x%x / 0x%x", tmp_pad, tmp_txbb)
    else:
        rtwdev.phy_write32_clr(R_KIP + (path << 8), B_KIP_RFGAIN)


def _dpk_bypass_rxcfir(rtwdev: rtw89_dev, path: int) -> None:
    """No is_bypass: nothing calls it with false."""
    rtwdev.phy_write32_mask(R_RXIQC + (path << 8), B_RXIQC_BYPASS2, 0x1)
    rtwdev.phy_write32_mask(R_RXIQC + (path << 8), B_RXIQC_BYPASS, 0x1)
    logger.debug("[DPK] Bypass RXIQC (0x8%d3c = 0x%x)", 1 + path,
                 rtwdev.phy_read32_mask(R_RXIQC + (path << 8), MASKDWORD))


def _dpk_table_select(rtwdev: rtw89_dev, path: int, kidx: int, gain: int) -> None:
    rtwdev.phy_write32_mask(R_DPD_CH0 + (path << 8), MASKBYTE3, 0x80 + kidx * 0x20 + gain * 0x10)


def _dpk_sync_check(rtwdev: rtw89_dev, path: int) -> bool:
    """True is a failure. dc_i, dc_q, corr_idx and corr_val are not kept: nothing reads them again."""
    rtwdev.phy_write32_clr(R_KIP_RPT1, B_KIP_RPT1_SEL)

    corr_idx = rtwdev.phy_read32_mask(R_RPT_COM, B_PRT_COM_CORI)
    corr_val = rtwdev.phy_read32_mask(R_RPT_COM, B_PRT_COM_CORV)
    logger.debug("[DPK] S%d Corr_idx / Corr_val = %d / %d", path, corr_idx, corr_val)

    rtwdev.phy_write32_mask(R_KIP_RPT1, B_KIP_RPT1_SEL, 0x9)

    dc_i = abs(sign_extend32(rtwdev.phy_read32_mask(R_RPT_COM, B_PRT_COM_DCI), 11))
    dc_q = abs(sign_extend32(rtwdev.phy_read32_mask(R_RPT_COM, B_PRT_COM_DCQ), 11))
    logger.debug("[DPK] S%d DC I/Q, = %d / %d", path, dc_i, dc_q)

    return dc_i > DPK_SYNC_TH_DC_I or dc_q > DPK_SYNC_TH_DC_Q or corr_val < DPK_SYNC_TH_CORR


def _dpk_sync(rtwdev: rtw89_dev, path: int) -> bool:
    rtwdev.phy_write32_mask(R_TPG_MOD, B_TPG_MOD_F, 0x1)        # _dpk_tpg_sel
    _dpk_one_shot(rtwdev, path, SYNC)
    return _dpk_sync_check(rtwdev, path)


def _dpk_dgain_read(rtwdev: rtw89_dev) -> int:
    rtwdev.phy_write32_clr(R_KIP_RPT1, B_KIP_RPT1_SEL)

    rtwdev.phy_read32_mask(R_RPT_COM, B_PRT_COM_SYNERR)

    dgain = rtwdev.phy_read32_mask(R_RPT_COM, B_PRT_COM_DCI)
    logger.debug("[DPK] DGain = 0x%x", dgain)
    return dgain


def _dpk_dgain_mapping(dgain: int) -> int:
    if dgain >= 0x783:
        return 0x6
    if dgain >= 0x551:
        return 0x3
    if dgain >= 0x3c4:
        return 0x0
    if dgain >= 0x2aa:
        return -3
    if dgain >= 0x1e3:
        return -6
    if dgain >= 0x156:
        return -9
    return -12


def _dpk_gainloss_read(rtwdev: rtw89_dev) -> int:
    rtwdev.phy_write32_mask(R_KIP_RPT1, B_KIP_RPT1_SEL, 0x6)
    rtwdev.phy_write32_mask(R_DPK_CFG2, B_DPK_CFG2_ST, 0x1)
    return rtwdev.phy_read32_mask(R_RPT_COM, B_PRT_COM_GL)


def _dpk_gainloss(rtwdev: rtw89_dev, path: int, kidx: int) -> None:
    _dpk_table_select(rtwdev, path, kidx, 1)
    _dpk_one_shot(rtwdev, path, GAIN_LOSS)


def _dpk_set_offset(rtwdev: rtw89_dev, path: int, gain_offset: int) -> int:
    txagc = rtw89_read_rf(rtwdev, path, RR_MODOPT, RFREG_MASK) & 0xff

    if txagc - gain_offset < DPK_TXAGC_LOWER:
        txagc = DPK_TXAGC_LOWER
    elif txagc - gain_offset > DPK_TXAGC_UPPER:
        txagc = DPK_TXAGC_UPPER
    else:
        txagc = txagc - gain_offset

    rtw89_write_rf(rtwdev, path, RR_MODOPT, RFREG_MASK, txagc)
    logger.debug("[DPK] tmp_txagc (GL=%d) = 0x%x", gain_offset, txagc)
    return txagc


def _dpk_pas_read(rtwdev: rtw89_dev) -> bool:
    """No is_check: nothing calls it with false."""
    rtw89_rfk_parser(rtwdev, rtw8852a_rfk_dpk_pas_read_defs)

    rtwdev.phy_write32_mask(R_DPK_CFG3, MASKBYTE3, 0x00)
    val1_i = abs(sign_extend32(rtwdev.phy_read32_mask(R_RPT_COM, MASKHWORD), 11))
    val1_q = abs(sign_extend32(rtwdev.phy_read32_mask(R_RPT_COM, MASKLWORD), 11))
    rtwdev.phy_write32_mask(R_DPK_CFG3, MASKBYTE3, 0x1f)
    val2_i = abs(sign_extend32(rtwdev.phy_read32_mask(R_RPT_COM, MASKHWORD), 11))
    val2_q = abs(sign_extend32(rtwdev.phy_read32_mask(R_RPT_COM, MASKLWORD), 11))

    return val1_i * val1_i + val1_q * val1_q >= (val2_i * val2_i + val2_q * val2_q) * 8 // 5


def _dpk_agc(rtwdev: rtw89_dev, path: int, kidx: int, init_txagc: int) -> int:
    """No loss_only: its only caller passes false. No _dpk_lbk_rxiqk: only 80 MHz channels take it."""
    tmp_txagc = init_txagc
    tmp_rxbb = 0
    tmp_gl_idx = 0
    agc_cnt = 0
    limited_rxbb = False
    dgain = 0
    step = DPK_AGC_STEP_SYNC_DGAIN
    goout = False

    while True:
        if step == DPK_AGC_STEP_SYNC_DGAIN:
            if _dpk_sync(rtwdev, path):
                tmp_txagc = DPK_TXAGC_INVAL
                goout = True
            else:
                dgain = _dpk_dgain_read(rtwdev)
                step = DPK_AGC_STEP_GAIN_LOSS_IDX if limited_rxbb else DPK_AGC_STEP_GAIN_ADJ

        elif step == DPK_AGC_STEP_GAIN_ADJ:
            tmp_rxbb = rtw89_read_rf(rtwdev, path, RR_MOD, RR_MOD_M_RXBB)
            offset = _dpk_dgain_mapping(dgain)

            if tmp_rxbb + offset > DPK_RXBB_UPPER:
                tmp_rxbb = DPK_RXBB_UPPER
                limited_rxbb = True
            elif tmp_rxbb + offset < DPK_RXBB_LOWER:
                tmp_rxbb = DPK_RXBB_LOWER
                limited_rxbb = True
            else:
                tmp_rxbb = tmp_rxbb + offset

            rtw89_write_rf(rtwdev, path, RR_MOD, RR_MOD_M_RXBB, tmp_rxbb)
            logger.debug("[DPK] Adjust RXBB (%d) = 0x%x", offset, tmp_rxbb)
            if offset != 0 or agc_cnt == 0:
                _dpk_bypass_rxcfir(rtwdev, path)
            if dgain > DPK_DGAIN_UPPER or dgain < DPK_DGAIN_LOWER:
                step = DPK_AGC_STEP_SYNC_DGAIN
            else:
                step = DPK_AGC_STEP_GAIN_LOSS_IDX
            agc_cnt += 1

        elif step == DPK_AGC_STEP_GAIN_LOSS_IDX:
            _dpk_gainloss(rtwdev, path, kidx)
            tmp_gl_idx = _dpk_gainloss_read(rtwdev)

            if (tmp_gl_idx == 0 and _dpk_pas_read(rtwdev)) or tmp_gl_idx > DPK_GL_CRIT:
                step = DPK_AGC_STEP_GL_GT_CRITERION
            elif tmp_gl_idx == 0:
                step = DPK_AGC_STEP_GL_LT_CRITERION
            else:
                step = DPK_AGC_STEP_SET_TX_GAIN

        elif step == DPK_AGC_STEP_GL_GT_CRITERION:
            if tmp_txagc == DPK_TXAGC_LOWER:
                goout = True
                logger.debug("[DPK] Txagc@lower bound!!")
            else:
                tmp_txagc = _dpk_set_offset(rtwdev, path, 3)
            step = DPK_AGC_STEP_GAIN_LOSS_IDX
            agc_cnt += 1

        elif step == DPK_AGC_STEP_GL_LT_CRITERION:
            if tmp_txagc == DPK_TXAGC_UPPER:
                goout = True
                logger.debug("[DPK] Txagc@upper bound!!")
            else:
                tmp_txagc = _dpk_set_offset(rtwdev, path, -2)
            step = DPK_AGC_STEP_GAIN_LOSS_IDX
            agc_cnt += 1

        elif step == DPK_AGC_STEP_SET_TX_GAIN:
            tmp_txagc = _dpk_set_offset(rtwdev, path, tmp_gl_idx)
            goout = True
            agc_cnt += 1

        if goout or agc_cnt >= DPK_AGC_ADJ_LMT:
            break

    logger.debug("[DPK] Txagc / RXBB for DPK = 0x%x / 0x%x", tmp_txagc, tmp_rxbb)
    return tmp_txagc


def _dpk_set_mdpd_para(rtwdev: rtw89_dev) -> None:
    """order 0, the only one the C asks for."""
    rtwdev.phy_write32_mask(R_LDL_NORM, B_LDL_NORM_OP, 0)
    rtwdev.phy_write32_mask(R_LDL_NORM, B_LDL_NORM_PN, 0x3)
    rtwdev.phy_write32_mask(R_MDPK_SYNC, B_MDPK_SYNC_MAN, 0x1)


def _dpk_idl_mpa(rtwdev: rtw89_dev, path: int, kidx: int) -> None:
    _dpk_set_mdpd_para(rtwdev)
    _dpk_table_select(rtwdev, path, kidx, 1)
    _dpk_one_shot(rtwdev, path, MDPK_IDL)


def _dpk_fill_result(rtwdev: rtw89_dev, path: int, kidx: int, gain: int, txagc: int) -> None:
    pwsf = 0x78

    rtwdev.phy_write32_mask(R_COEF_SEL + (path << 8), B_COEF_SEL_MDPD, kidx)
    logger.debug("[DPK] Fill txagc/ pwsf = 0x%x/ 0x%x", txagc, pwsf)

    rtwdev.phy_write32_mask(R_TXAGC_RFK + (path << 8), 0x3F << (gain << 3) + (kidx << 4), txagc)

    rtwdev.dpk.bp[path][kidx].pwsf = pwsf
    rtwdev.phy_write32_mask(R_DPD_BND + (path << 8) + (kidx << 2), 0x1FF << (gain << 4), pwsf)

    rtwdev.phy_write32_mask(R_LOAD_COEF + (path << 8), B_LOAD_COEF_MDPD, 0x1)
    rtwdev.phy_write32_clr(R_LOAD_COEF + (path << 8), B_LOAD_COEF_MDPD)

    rtwdev.phy_write32_mask(R_DPD_CH0A + (path << 8) + (kidx << 2), MASKDWORD, 0x065b5b5b)

    rtwdev.phy_write32_clr(R_DPD_V1 + (path << 8), MASKDWORD)

    rtwdev.phy_write32_clr(R_MDPK_SYNC, B_MDPK_SYNC_SEL)


def _dpk_main(rtwdev: rtw89_dev, path: int, gain: int) -> bool:
    """True is a failure."""
    dpk = rtwdev.dpk
    kidx = dpk.cur_idx[path]
    txagc = 0x38

    rtw89_write_rf(rtwdev, path, RR_RSV1, RR_RSV1_RST, 0x0)         # _rf_direct_cntrl
    rtw89_write_rf(rtwdev, path, RR_MODOPT, RFREG_MASK, txagc)      # _dpk_set_tx_pwr
    _dpk_rf_setting(rtwdev, path, kidx)
    rtw89_write_rf(rtwdev, path, RR_RXBB2, RR_EN_TIA_IDA, 0x3)      # _dpk_rx_dck
    _set_rx_dck(rtwdev, path, False)

    _dpk_kip_setting(rtwdev, path, kidx)
    _dpk_manual_txcfir(rtwdev, path, True)
    txagc = _dpk_agc(rtwdev, path, kidx, txagc)
    is_fail = txagc == DPK_TXAGC_INVAL
    _dpk_get_thermal(rtwdev, kidx, path)

    _dpk_idl_mpa(rtwdev, path, kidx)
    rtw89_write_rf(rtwdev, path, RR_MOD, RR_MOD_MASK, RR_MOD_V_RX)
    _dpk_fill_result(rtwdev, path, kidx, gain, txagc)
    _dpk_manual_txcfir(rtwdev, path, False)

    dpk.bp[path][kidx].path_ok = not is_fail
    logger.debug("[DPK] S%d[%d] DPK %s", path, kidx, "Check" if is_fail else "Success")
    return is_fail


def _dpk_cal_select(rtwdev: rtw89_dev) -> None:
    """No _dpk_reload_check: is_dpk_reload_en is always false (rtw8852a_rfk.c:3693)."""
    dpk = rtwdev.dpk
    backup_rf_val = []
    kip_bkup = []

    for path in range(RF_PATH_NUM_8852A):
        dpk.cur_idx[path] = 0

    backup_bb_val = _rfk_backup_bb_reg(rtwdev)

    for path in range(RF_PATH_NUM_8852A):
        if rtwdev.is_tssi_mode[path]:
            _dpk_tssi_pause(rtwdev, path, True)
        kip_bkup.append(_dpk_bkup_kip(rtwdev, path))
        backup_rf_val.append(_rfk_backup_rf_reg(rtwdev, path))
        _dpk_information(rtwdev, path)

    rtw89_rfk_parser(rtwdev, rtw8852a_rfk_dpk_bb_afe_s_defs_ab)     # _dpk_bb_afe_setting

    for path in range(RF_PATH_NUM_8852A):
        is_fail = _dpk_main(rtwdev, path, 1)
        _dpk_onoff(rtwdev, path, is_fail)

    rtw89_rfk_parser(rtwdev, rtw8852a_rfk_dpk_bb_afe_r_defs_ab)     # _dpk_bb_afe_restore
    _rfk_restore_bb_reg(rtwdev, backup_bb_val)

    for path in range(RF_PATH_NUM_8852A):
        _dpk_kip_restore(rtwdev, path)
        _dpk_reload_kip(rtwdev, kip_bkup[path], path)
        _rfk_restore_rf_reg(rtwdev, backup_rf_val[path], path)
        if rtwdev.is_tssi_mode[path]:
            _dpk_tssi_pause(rtwdev, path, False)


def _dpk_bypass_check(rtwdev: rtw89_dev) -> bool:
    fem = rtwdev.fem
    chan = rtw89_chan_get(rtwdev, RTW89_CHANCTX_0)

    if fem.epa_2g and chan.band_type == RTW89_BAND_2G:
        logger.debug("[DPK] Skip DPK due to 2G_ext_PA exist!!")
        return True
    if fem.epa_5g and chan.band_type == RTW89_BAND_5G:
        logger.debug("[DPK] Skip DPK due to 5G_ext_PA exist!!")
        return True
    return False


def _dpk_force_bypass(rtwdev: rtw89_dev) -> None:
    for path in range(RF_PATH_NUM_8852A):
        _dpk_onoff(rtwdev, path, True)


def _dpk_onoff(rtwdev: rtw89_dev, path: int, off: bool) -> None:
    """No is_dpk_enable: rtw8852a_dpk sets it before the only calls."""
    dpk = rtwdev.dpk
    kidx = dpk.cur_idx[path]
    val = not off and dpk.bp[path][kidx].path_ok

    rtwdev.phy_write32_mask(R_DPD_CH0A + (path << 8) + (kidx << 2), MASKBYTE3, 0x6 | val)
    logger.debug("[DPK] S%d[%d] DPK %s !!!", path, kidx, "disable" if off else "enable")


def _tssi_rf_setting(rtwdev: rtw89_dev, path: int, chan: rtw89_chan) -> None:
    if chan.band_type == RTW89_BAND_2G:
        rtw89_write_rf(rtwdev, path, RR_TXPOW, RR_TXPOW_TXG, 0x1)
    else:
        rtw89_write_rf(rtwdev, path, RR_TXPOW, RR_TXPOW_TXA, 0x1)


def _tssi_set_sys(rtwdev: rtw89_dev, chan: rtw89_chan) -> None:
    rtw89_rfk_parser(rtwdev, rtw8852a_tssi_sys_defs)
    rtw89_rfk_parser(rtwdev, rtw8852a_tssi_sys_defs_2g if chan.band_type == RTW89_BAND_2G
                     else rtw8852a_tssi_sys_defs_5g)


def _tssi_ini_txpwr_ctrl_bb(rtwdev: rtw89_dev, path: int, chan: rtw89_chan) -> None:
    rtw89_rfk_parser(rtwdev, rtw8852a_tssi_txpwr_ctrl_bb_defs_a if path == RF_PATH_A
                     else rtw8852a_tssi_txpwr_ctrl_bb_defs_b)
    rtw89_rfk_parser(rtwdev, rtw8852a_tssi_txpwr_ctrl_bb_defs_2g if chan.band_type == RTW89_BAND_2G
                     else rtw8852a_tssi_txpwr_ctrl_bb_defs_5g)


def _tssi_set_tmeter_tbl(rtwdev: rtw89_dev, path: int, chan: rtw89_chan) -> None:
    """The C falls back to rtw89_8852a_trk_cfg without txpwr_trk. The firmware the port uploads always has that element:
    see rtw89_fw_recognize_elements."""
    if chan.subband_type == RTW89_CH_2G:
        up = (RTW89_FW_TXPWR_TRK_TYPE_2GA_P, RTW89_FW_TXPWR_TRK_TYPE_2GB_P)
        down = (RTW89_FW_TXPWR_TRK_TYPE_2GA_N, RTW89_FW_TXPWR_TRK_TYPE_2GB_N)
        idx = 0
    else:
        up = (RTW89_FW_TXPWR_TRK_TYPE_5GA_P, RTW89_FW_TXPWR_TRK_TYPE_5GB_P)
        down = (RTW89_FW_TXPWR_TRK_TYPE_5GA_N, RTW89_FW_TXPWR_TRK_TYPE_5GB_N)
        idx = (RTW89_CH_5G_BAND_1, RTW89_CH_5G_BAND_3, RTW89_CH_5G_BAND_4).index(chan.subband_type)
    trk = rtwdev.fw.elm_info.txpwr_trk
    thm_up = trk.delta[up[path]][idx]
    thm_down = trk.delta[down[path]][idx]

    # Path B's registers (R_P1_TMETER, R_P1_RFCTM, R_TSSI_THOF) are path A's + 0x2000, with the same fields.
    r_tmeter = R_P0_TMETER + (path << 13)
    r_rfctm = R_P0_RFCTM + (path << 13)
    r_tssi_base = R_P0_TSSI_BASE + (path << 13)
    thermal = rtwdev.tssi.thermal[path]
    logger.debug("[TSSI] ch=%d path=%d thermal=0x%x", chan.channel, path, thermal)

    rtwdev.phy_write32_mask(r_tmeter, B_P0_TMETER_DIS, 0x0)
    rtwdev.phy_write32_mask(r_tmeter, B_P0_TMETER_TRK, 0x1)

    if thermal == 0xff:
        thermal = 32
        thm_ofst = [0] * 64
    else:
        thm_ofst = [-thm_down[min(i, DELTA_SWINGIDX_SIZE - 1)] for i in range(32)]
        thm_ofst += [thm_up[min(i, DELTA_SWINGIDX_SIZE - 1)] for i in range(32, 0, -1)]

    rtwdev.phy_write32_mask(r_tmeter, B_P0_TMETER, thermal)
    rtwdev.phy_write32_mask(r_rfctm, B_P0_RFCTM_VAL, thermal)
    for i in range(0, 64, 4):
        rtwdev.phy_write32(r_tssi_base + i, int.from_bytes((ofst & 0xff for ofst in thm_ofst[i:i + 4]), "little"))

    rtwdev.phy_write32_mask(r_rfctm, R_P0_RFCTM_RDY, 0x1)
    rtwdev.phy_write32_mask(r_rfctm, R_P0_RFCTM_RDY, 0x0)


def _tssi_pak(rtwdev: rtw89_dev, path: int, chan: rtw89_chan) -> None:
    if chan.subband_type == RTW89_CH_5G_BAND_1:
        defs = rtw8852a_tssi_pak_defs_a_5g_1, rtw8852a_tssi_pak_defs_b_5g_1
    elif chan.subband_type == RTW89_CH_5G_BAND_3:
        defs = rtw8852a_tssi_pak_defs_a_5g_3, rtw8852a_tssi_pak_defs_b_5g_3
    elif chan.subband_type == RTW89_CH_5G_BAND_4:
        defs = rtw8852a_tssi_pak_defs_a_5g_4, rtw8852a_tssi_pak_defs_b_5g_4
    else:
        defs = rtw8852a_tssi_pak_defs_a_2g, rtw8852a_tssi_pak_defs_b_2g
    rtw89_rfk_parser(rtwdev, defs[path])


def _tssi_enable(rtwdev: rtw89_dev) -> None:
    """With _tssi_set_track and _tssi_set_txagc_offset_mv_avg."""
    for i in range(RF_PATH_NUM_8852A):
        rtw89_rfk_parser(rtwdev, rtw8852a_tssi_track_defs_a if i == RF_PATH_A else rtw8852a_tssi_track_defs_b)
        rtw89_rfk_parser(rtwdev, rtw8852a_tssi_txagc_ofst_mv_avg_defs_a if i == RF_PATH_A
                         else rtw8852a_tssi_txagc_ofst_mv_avg_defs_b)
        rtw89_rfk_parser(rtwdev, rtw8852a_tssi_enable_defs_a if i == RF_PATH_A else rtw8852a_tssi_enable_defs_b)

        rtwdev.is_tssi_mode[i] = True


def _tssi_disable(rtwdev: rtw89_dev) -> None:
    rtw89_rfk_parser(rtwdev, rtw8852a_tssi_disable_defs)

    rtwdev.is_tssi_mode[RF_PATH_A] = False
    rtwdev.is_tssi_mode[RF_PATH_B] = False


def _tssi_get_cck_group(ch: int) -> int:
    """0 on 5 GHz, as the C."""
    for first, last, group in ((1, 2, 0), (3, 5, 1), (6, 8, 2), (9, 11, 3), (12, 13, 4), (14, 14, 5)):
        if first <= ch <= last:
            return group
    return 0


def _tssi_get_ofdm_group(ch: int) -> int:
    """No TSSI_EXTRA_GROUP: only 40 and 80 MHz center channels fall between two groups."""
    for first, last, group in (
        (1, 2, 0), (3, 5, 1), (6, 8, 2), (9, 11, 3), (12, 14, 4), (36, 40, 5), (44, 48, 6), (52, 56, 7), (60, 64, 8),
        (100, 104, 9), (108, 112, 10), (116, 120, 11), (124, 128, 12), (132, 136, 13), (140, 144, 14), (149, 153, 15),
        (157, 161, 16), (165, 169, 17), (173, 177, 18),
    ):
        if first <= ch <= last:
            return group
    raise ValueError(f"channel {ch} has no TSSI OFDM group")


def _tssi_get_trim_group(ch: int) -> int:
    for first, last, group in ((1, 8, 0), (9, 14, 1), (36, 48, 2), (52, 64, 3), (100, 112, 4), (116, 128, 5),
                               (132, 144, 6), (149, 177, 7)):
        if first <= ch <= last:
            return group
    raise ValueError(f"channel {ch} has no TSSI trim group")


def _tssi_get_ofdm_de(rtwdev: rtw89_dev, path: int, chan: rtw89_chan) -> int:
    return rtwdev.tssi.tssi_mcs[path][_tssi_get_ofdm_group(chan.channel)]


def _tssi_get_ofdm_trim_de(rtwdev: rtw89_dev, path: int, chan: rtw89_chan) -> int:
    return rtwdev.tssi.tssi_trim[path][_tssi_get_trim_group(chan.channel)]


def _tssi_set_efuse_to_de(rtwdev: rtw89_dev, chan: rtw89_chan) -> None:
    __DE_MASK = 0x003ff000
    r_cck_long = (0x5858, 0x7858)
    r_cck_short = (0x5860, 0x7860)
    r_mcs_20m = (0x5838, 0x7838)
    r_mcs_40m = (0x5840, 0x7840)
    r_mcs_80m = (0x5848, 0x7848)
    r_mcs_80m_80m = (0x5850, 0x7850)
    r_mcs_5m = (0x5828, 0x7828)
    r_mcs_10m = (0x5830, 0x7830)

    for i in range(RF_PATH_NUM_8852A):
        trim_de = _tssi_get_ofdm_trim_de(rtwdev, i, chan)
        cck_de = rtwdev.tssi.tssi_cck[i][_tssi_get_cck_group(chan.channel)]
        logger.debug("[TSSI][TRIM]: ch=%d path=%d cck=%d trim=%d", chan.channel, i, cck_de, trim_de)

        for reg in (r_cck_long[i], r_cck_short[i]):
            rtwdev.phy_write32_mask(reg, __DE_MASK, cck_de + trim_de)
        logger.debug("[TSSI] Set TSSI CCK DE 0x%x[21:12]=0x%x", r_cck_long[i],
                     rtwdev.phy_read32_mask(r_cck_long[i], __DE_MASK))

        ofdm_de = _tssi_get_ofdm_de(rtwdev, i, chan)
        logger.debug("[TSSI][TRIM]: path=%d mcs=%d trim=%d", i, ofdm_de, trim_de)

        for reg in (r_mcs_20m[i], r_mcs_40m[i], r_mcs_80m[i], r_mcs_80m_80m[i], r_mcs_5m[i], r_mcs_10m[i]):
            rtwdev.phy_write32_mask(reg, __DE_MASK, ofdm_de + trim_de)
        logger.debug("[TSSI] Set TSSI MCS DE 0x%x[21:12]=0x%x", r_mcs_20m[i],
                     rtwdev.phy_read32_mask(r_mcs_20m[i], __DE_MASK))


def _tssi_hw_tx(rtwdev: rtw89_dev, pwr_dbm: int, enable: bool, chan: rtw89_chan) -> None:
    rtw8852a_bb_set_plcp_tx(rtwdev)
    rtw8852a_bb_cfg_tx_path(rtwdev)
    rtw8852a_bb_set_power(rtwdev, pwr_dbm)
    rtw8852a_bb_set_pmac_pkt_tx(rtwdev, enable, 20, 5000, chan)


def _tssi_pre_tx(rtwdev: rtw89_dev, chan: rtw89_chan) -> None:
    """Sends 20 packets on the tuned channel."""
    power = rtw89_phy_read_txpwr_limit(rtwdev, chan.band_type, RTW89_CHANNEL_WIDTH_20, RTW89_1TX, RTW89_RS_OFDM,
                                       RTW89_NONBF, chan.channel)
    if power * 100 >> rtwdev.chip.txpwr_factor_mac > 1800:
        xdbm = 68
    else:
        xdbm = power * 2
    logger.debug("[TSSI] _tssi_pre_tx: org_power=%d xdbm=%d", power, xdbm)

    rtw89_btc_ntfy_wl_rfk(rtwdev, BTC_WRFK_START)
    _, tx_en = rtw89_mac_stop_sch_tx(rtwdev)
    _wait_rx_mode(rtwdev)
    tx_counter = rtwdev.phy_read32_mask(R_TX_COUNTER, MASKLWORD)

    _tssi_hw_tx(rtwdev, xdbm, True, chan)
    time.sleep(0.015)
    _tssi_hw_tx(rtwdev, xdbm, False, chan)

    tx_counter = rtwdev.phy_read32_mask(R_TX_COUNTER, MASKLWORD) - tx_counter

    # The C keeps the last value in default_txagc_offset: see rtw89_tssi_info.
    for reg in (R_TXAGC_BB, R_TXAGC_BB_S1):
        if rtwdev.phy_read32_mask(reg, MASKHWORD) != 0xc000 and rtwdev.phy_read32_mask(reg, MASKHWORD) != 0x0:
            for _ in range(6):
                if rtwdev.phy_read32_mask(reg, MASKBYTE3) != 0x0:
                    break

    logger.debug("[TSSI] _tssi_pre_tx: tx counter=%d", tx_counter)

    rtw8852a_bb_tx_mode_switch(rtwdev)

    rtw89_mac_resume_sch_tx(rtwdev, tx_en)
    rtw89_btc_ntfy_wl_rfk(rtwdev, BTC_WRFK_STOP)


def rtw8852a_rck(rtwdev: rtw89_dev) -> None:
    for path in range(RF_PATH_NUM_8852A):
        _rck(rtwdev, path)


def rtw8852a_dack(rtwdev: rtw89_dev) -> None:
    rtw89_btc_ntfy_wl_rfk(rtwdev, BTC_WRFK_START)
    _dac_cal(rtwdev)
    rtw89_btc_ntfy_wl_rfk(rtwdev, BTC_WRFK_STOP)


def rtw8852a_iqk(rtwdev: rtw89_dev) -> None:
    """With _iqk_init and _iqk."""
    rtw89_btc_ntfy_wl_rfk(rtwdev, BTC_WRFK_START)
    _, tx_en = rtw89_mac_stop_sch_tx(rtwdev)
    _wait_rx_mode(rtwdev)

    rtwdev.phy_write32_clr(R_IQKINF, MASKDWORD)
    for path in range(RF_PATH_NUM_8852A):
        _doiqk(rtwdev, path)

    rtw89_mac_resume_sch_tx(rtwdev, tx_en)
    rtw89_btc_ntfy_wl_rfk(rtwdev, BTC_WRFK_STOP)


def rtw8852a_rx_dck(rtwdev: rtw89_dev, is_afe: bool) -> None:
    rtw89_btc_ntfy_wl_rfk(rtwdev, BTC_WRFK_START)
    _, tx_en = rtw89_mac_stop_sch_tx(rtwdev)
    _wait_rx_mode(rtwdev)

    _rx_dck(rtwdev, is_afe)

    rtw89_mac_resume_sch_tx(rtwdev, tx_en)
    rtw89_btc_ntfy_wl_rfk(rtwdev, BTC_WRFK_STOP)


def rtw8852a_dpk(rtwdev: rtw89_dev) -> None:
    """With _dpk."""
    rtw89_btc_ntfy_wl_rfk(rtwdev, BTC_WRFK_START)
    _, tx_en = rtw89_mac_stop_sch_tx(rtwdev)
    _wait_rx_mode(rtwdev)

    if _dpk_bypass_check(rtwdev):
        _dpk_force_bypass(rtwdev)
    else:
        _dpk_cal_select(rtwdev)

    rtw89_mac_resume_sch_tx(rtwdev, tx_en)
    rtw89_btc_ntfy_wl_rfk(rtwdev, BTC_WRFK_STOP)


def rtw8852a_dpk_track(rtwdev: rtw89_dev) -> None:
    """With _dpk_track: moves the DPK's power scaling by the temperature change since the calibration. No extra_ofst:
    always 0 without TSSI tracking, see rtw8852a_tssi."""
    ini_diff = 0        # path B keeps path A's when its own isn't worked out, as in the C
    for path in range(RF_PATH_NUM_8852A):
        kidx = rtwdev.dpk.cur_idx[path]
        bp = rtwdev.dpk.bp[path][kidx]
        cur_ther = ewma_thermal_read(rtwdev.phystat.avg_thermal[path])

        delta_ther = 0
        if bp.ch != 0 and cur_ther != 0:
            delta_ther = sign_extend32(bp.ther_dpk - cur_ther, 7)
        # int(): the C's division rounds towards 0. The result is an s8.
        delta_ther = sign_extend32(int(delta_ther * (3 if bp.band == RTW89_BAND_2G else 5) / 2), 7)

        txagc_rf = rtwdev.phy_read32_mask(R_TXAGC_BB + (path << 13), RR_MODOPT_M_TXPWR)

        if rtwdev.is_tssi_mode[path]:
            trk_idx = rtw89_read_rf(rtwdev, path, RR_TXA, RR_TXA_TRK)
            txagc_bb = sign_extend32(rtwdev.phy_read32_mask(R_TXAGC_BB + (path << 13), MASKBYTE2), 7)
            txagc_bb_tp = sign_extend32(rtwdev.phy_read32_mask(R_TXAGC_TP + (path << 13), B_TXAGC_TP), 7)
            txagc_ofst = sign_extend32(rtwdev.phy_read32_mask(R_TXAGC_BB + (path << 13), MASKBYTE3), 7)
            logger.debug("[DPK_TRK] S%d thermal %d, txagc_rf 0x%x, track_idx %d, txagc_bb_tp 0x%x, txagc_bb 0x%x, "
                         "txagc_offset %d, delta_ther %d", path, cur_ther, txagc_rf, trk_idx, txagc_bb_tp, txagc_bb,
                         txagc_ofst, delta_ther)

            if rtwdev.phy_read32_mask(R_DPD_COM + (path << 8), 1 << 15) == 0x1:
                txagc_ofst = 0
            if txagc_rf != 0 and cur_ther != 0:
                ini_diff = sign_extend32(txagc_ofst + delta_ther, 7)

            pwsf = bp.pwsf + ini_diff
            if rtwdev.phy_read32_mask(R_P0_TXDPD + (path << 13), B_P0_TXDPD) == 0x0:
                pwsf += txagc_bb_tp - txagc_bb
        else:
            pwsf = bp.pwsf + delta_ther

        if rtwdev.phy_read32_mask(R_DPK_TRK, B_DPK_TRK_DIS) == 0x0 and txagc_rf != 0:
            rtwdev.phy_write32_mask(R_DPD_BND + (path << 8) + (kidx << 2), 0x000001FF, pwsf)
            rtwdev.phy_write32_mask(R_DPD_BND + (path << 8) + (kidx << 2), 0x01FF0000, pwsf)


def rtw8852a_rfk_init(rtwdev: rtw89_dev) -> None:
    """rtw8852a.c:1486."""
    rtwdev.is_tssi_mode[RF_PATH_A] = False
    rtwdev.is_tssi_mode[RF_PATH_B] = False

    rtw8852a_rck(rtwdev)
    rtw8852a_dack(rtwdev)
    rtw8852a_rx_dck(rtwdev, True)


def rtw8852a_tssi(rtwdev: rtw89_dev) -> None:
    """With the C's functions that only write one table."""
    chan = rtw89_chan_get(rtwdev, RTW89_CHANCTX_0)

    _tssi_disable(rtwdev)

    for i in range(RF_PATH_NUM_8852A):
        _tssi_rf_setting(rtwdev, i, chan)
        _tssi_set_sys(rtwdev, chan)
        _tssi_ini_txpwr_ctrl_bb(rtwdev, i, chan)
        rtw89_rfk_parser(rtwdev, rtw8852a_tssi_txpwr_ctrl_bb_he_tb_defs_a if i == RF_PATH_A
                         else rtw8852a_tssi_txpwr_ctrl_bb_he_tb_defs_b)
        rtw89_rfk_parser(rtwdev, rtw8852a_tssi_dck_defs_a if i == RF_PATH_A else rtw8852a_tssi_dck_defs_b)
        _tssi_set_tmeter_tbl(rtwdev, i, chan)
        rtw89_rfk_parser(rtwdev, rtw8852a_tssi_dac_gain_tbl_defs_a if i == RF_PATH_A
                         else rtw8852a_tssi_dac_gain_tbl_defs_b)
        rtw89_rfk_parser(rtwdev, rtw8852a_tssi_slope_cal_org_defs_a if i == RF_PATH_A
                         else rtw8852a_tssi_slope_cal_org_defs_b)
        rtw89_rfk_parser(rtwdev, rtw8852a_tssi_rf_gap_tbl_defs_a if i == RF_PATH_A
                         else rtw8852a_tssi_rf_gap_tbl_defs_b)
        rtw89_rfk_parser(rtwdev, rtw8852a_tssi_slope_defs_a if i == RF_PATH_A else rtw8852a_tssi_slope_defs_b)
        _tssi_pak(rtwdev, i, chan)

    _tssi_enable(rtwdev)
    _tssi_set_efuse_to_de(rtwdev, chan)
    # rtw8852a_rfk.c:3519-3521, _tssi_high_power's other arm, needs xdbm > 1800: the limit is 63 at most, so 1575.
    rtw89_rfk_parser(rtwdev, rtw8852a_tssi_tracking_defs)
    _tssi_pre_tx(rtwdev, chan)


def rtw8852a_tssi_scan(rtwdev: rtw89_dev) -> None:
    """With rtw8852a_rfk_band_changed (rtw8852a.c:1514)."""
    if not rtwdev.is_tssi_mode[RF_PATH_A]:
        return
    if not rtwdev.is_tssi_mode[RF_PATH_B]:
        return
    chan = rtw89_chan_get(rtwdev, RTW89_CHANCTX_0)

    _tssi_disable(rtwdev)

    for i in range(RF_PATH_NUM_8852A):
        _tssi_rf_setting(rtwdev, i, chan)
        _tssi_set_sys(rtwdev, chan)
        _tssi_set_tmeter_tbl(rtwdev, i, chan)
        _tssi_pak(rtwdev, i, chan)

    _tssi_enable(rtwdev)
    _tssi_set_efuse_to_de(rtwdev, chan)


def rtw8852a_rfk_channel(rtwdev: rtw89_dev) -> None:
    """rtw8852a.c:1496. Left out, because without Bluetooth they change nothing: rtw89_btc_ntfy_conn_rfk, whose con_rfk
    only a WiFi scan or link checks, and rtw89_btc_ntfy_preserve_bt_time, which waits only for A2DP."""
    rtw8852a_rx_dck(rtwdev, True)
    rtw8852a_iqk(rtwdev)
    rtw8852a_tssi(rtwdev)
    rtw8852a_dpk(rtwdev)
