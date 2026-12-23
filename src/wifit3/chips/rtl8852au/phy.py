"""PHY of the rtw89 driver (phy.c)."""
import errno
import itertools
import logging
import math
import struct
import time
from typing import Any, Callable, Optional

from .bitfield import sign_extend32
from .chan import rtw89_chan_get
from .constants import (
    ABS_IGI_MIN, BYPASS_CR_DATA, B_ADC_FIFO_RST, B_AX_PWR_UL_CFO_MASK, B_AX_XTAL_SC_MASK, B_BANDEDGE_EN, B_CFO_TRK_MSK,
    B_CHBW_MOD_PRICH, B_CHBW_MOD_SBW, B_CH_IDX_SEG0, B_DCFO, B_FC0_BW_INV, B_FC0_BW_SET, B_MAC_SEL_DPD_EN,
    B_MAC_SEL_MOD, B_MAC_SEL_PWR_EN, B_NDP_RU_BRK, B_P0_EN_SOUND_WO_NDP, B_P0_NBIIDX_NOTCH_EN, B_P0_NBIIDX_VAL,
    B_P0_RSTB_WATCH_DOG, B_P0_TSSI_TRK_EN, B_P0_TXPW_RSTB_MANON, B_P1_EN_SOUND_WO_NDP, B_P1_MODE_SEL,
    B_P1_NBIIDX_NOTCH_EN, B_P1_NBIIDX_VAL, B_P1_TSSI_TRK_EN, B_P1_TXPW_RSTB_MANON, B_P1_TXPW_RSTB_TSSI,
    B_PATH0_IB_PBK_MSK, B_PATH0_IB_PKPW_MSK, B_PATH0_TIA_ERR_G1_SEL, B_PD_HIT_DIS, B_PHY_STS_BITMAP_MSK_52A,
    B_PMAC_GNT_RXEN, B_PMAC_GNT_TXEN, B_PMAC_OPT1_MSK, B_PMAC_PTX_EN, B_PMAC_RXMOD_MSK, B_PMAC_TXEN_DIS,
    B_PMAC_TX_CNT_MSK, B_PMAC_TX_PRD_MSK, B_RSTB_ASYNC_ALL, B_RXCCA_DIS, B_RXSCOBC_TH, B_RXSCOCCK_TH, B_SEG0CSI_EN,
    B_SEG0CSI_IDX, B_SPOOF_ASYNC_RST, B_STS_PARSING_TIME, B_TXFIR_C01, B_TXFIR_C23, B_TXFIR_C45, B_TXFIR_C67,
    B_TXFIR_C89, B_TXFIR_CAB, B_TXFIR_CCD, B_TXFIR_CEF, B_TXNSS_MAP_MSK, B_TXPATH_SEL_MSK, B_TXPWR_MSK, B_UPD_P0_EN,
    CCKPD_TH_MIN_RSSI, CCX_MAX_PERIOD, CCX_MAX_PERIOD_UNIT, CCX_US_BASE_RATIO, CFO_BOUND, CHIP_CCV, DIG_GAIN,
    DIG_GAIN_SHIFT, EDCCA_MAX, IB_PBK_BASE, IEEE80211_CONF_MONITOR, IFS_CLM_TH0_UPPER, IFS_CLM_TH_MUL,
    IFS_CLM_TH_START_IDX, IGI_OFFSET_MAX, IGI_OFFSET_MUL, IGI_RSSI_MAX, IGI_RSSI_MIN, INV_RF_DATA, LNA0_GAIN,
    LNA_IDX_MAX, MASKDWORD, MS_TO_4US_RATIO, PD_TH_BW20_CMP_VAL, PD_TH_MAX_RSSI, PD_TH_MIN_RSSI, PD_TH_SB_FLTR_CMP_VAL,
    PERMIL, PHY_COND_BRANCH_ELIF, PHY_COND_BRANCH_ELSE, PHY_COND_BRANCH_END, PHY_COND_BRANCH_IF, PHY_COND_CHECK,
    PHY_COND_DONT_CARE, PHY_HEADLINE_VALID, RFREG_MASK, RF_PATH_A, RF_PATH_B, RF_PATH_NUM_8852A, RR_BIASA, RR_BIASA_TXA,
    RR_BIASA_TXG, RR_CFGCH, RR_TM, RR_TM2, RR_TM2_OFF, RR_TM_TRI, RR_TM_VAL, RTW89_BAND_2G, RTW89_BF_NUM, RTW89_CCK_PKT,
    RTW89_CCX_16_US, RTW89_CCX_32_US, RTW89_CCX_4_US, RTW89_CCX_8_US, RTW89_CCX_EDCCA_BW20_0,
    RTW89_CFO_UL_OFDMA_ACC_ENABLE, RTW89_CHANCTX_0, RTW89_CHANNEL_WIDTH_20, RTW89_CHANNEL_WIDTH_40,
    RTW89_DIG_GAIN_LNA_A, RTW89_DIG_GAIN_LNA_G, RTW89_DIG_GAIN_LNA_IDX6, RTW89_DIG_GAIN_MAX, RTW89_DIG_GAIN_TIA_G,
    RTW89_DIG_GAIN_TIA_IDX0, RTW89_DIG_GAIN_TIA_IDX1, RTW89_DIG_NOISY_LEVEL0, RTW89_EHT_PKT, RTW89_FW_AFE_ACTION_DELAY,
    RTW89_FW_AFE_ACTION_POLL, RTW89_FW_AFE_ACTION_WRITE, RTW89_FW_AFE_CAT_AFEDIG, RTW89_FW_AFE_CAT_AFEDIG1,
    RTW89_FW_AFE_CAT_BB, RTW89_FW_AFE_CAT_BB1, RTW89_FW_AFE_CAT_MAC, RTW89_FW_AFE_CAT_MAC1, RTW89_FW_AFE_CLASS_CMN,
    RTW89_FW_AFE_CLASS_P0, RTW89_FW_AFE_CLASS_P1, RTW89_H2C_RF_PAGE_NUM, RTW89_H2C_RF_PAGE_SIZE, RTW89_HE_MU,
    RTW89_HE_PKT, RTW89_HT_PKT, RTW89_IFS_CLM_BACKGROUND, RTW89_IFS_CLM_INIT, RTW89_IFS_CLM_NUM, RTW89_NON_OFDMA,
    RTW89_NSS_1, RTW89_PHYSTS_BITMAP_NUM, RTW89_PHYSTS_IE01_CMN_OFDM, RTW89_PHYSTS_IE04_CMN_EXT_PATH_A,
    RTW89_PHYSTS_IE07_CMN_EXT_PATH_D, RTW89_PHYSTS_IE09_FTR_0, RTW89_PHYSTS_IE10_FTR_PLCP_EXT,
    RTW89_PHYSTS_IE13_DL_MU_DEF, RTW89_PHYSTS_IE20_DBG_OFDM_FD_USER_SEG_0, RTW89_PHY_0, RTW89_PHY_C2H_CLASS_DM,
    RTW89_PHY_C2H_CLASS_RA, RTW89_PHY_C2H_DM_FUNC_ENV_MNTR, RTW89_PHY_C2H_DM_FUNC_FW_SCAN,
    RTW89_PHY_C2H_DM_FUNC_LOWRT_RTY, RTW89_PHY_C2H_DM_FUNC_LPS, RTW89_PHY_C2H_FUNC_ACCELERATE_EN,
    RTW89_PHY_C2H_FUNC_STS_RPT, RTW89_PHY_C2H_FUNC_TX_HISTORY, RTW89_PHY_C2H_RFK_LOG, RTW89_PHY_C2H_RFK_LOG_FUNC_CIM3K,
    RTW89_PHY_C2H_RFK_LOG_FUNC_DACK, RTW89_PHY_C2H_RFK_LOG_FUNC_DPK, RTW89_PHY_C2H_RFK_LOG_FUNC_IQK,
    RTW89_PHY_C2H_RFK_LOG_FUNC_RXDCK, RTW89_PHY_C2H_RFK_LOG_FUNC_TAS_PWR, RTW89_PHY_C2H_RFK_LOG_FUNC_TSSI,
    RTW89_PHY_C2H_RFK_LOG_FUNC_TXGAPK, RTW89_PHY_C2H_RFK_LOG_FUNC_TXIQK, RTW89_PHY_C2H_RFK_REPORT,
    RTW89_PHY_C2H_RFK_REPORT_FUNC_STATE, RTW89_PHY_C2H_RFK_REPORT_FUNC_TAS_PWR, RTW89_PHY_DCFO_STATE_NORMAL,
    RTW89_RAC_LV_1, RTW89_RAC_RELEASE, RTW89_RATE_OFFSET_NUM_AX, RTW89_RFK_F_WC, RTW89_RFK_F_WM, RTW89_RFK_F_WRF,
    RTW89_RFK_F_WS, RTW89_RSVD_9, RTW89_RS_CCK, RTW89_RS_HEDCM, RTW89_RS_MCS, RTW89_RS_OFDM, RTW89_RS_OFFSET,
    RTW89_RU106, RTW89_RU26, RTW89_RU52, RTW89_RU_SEC_NUM_AX, RTW89_TP_BASED_AVG_MODE, RTW89_TRIG_BASE_PPDU,
    RTW89_TXPWR_LMT_PAGE_SIZE_AX, RTW89_VHT_MU, RTW89_VHT_PKT, RTW89_WW, RXB_IDX_MAX, RXB_IDX_MIN, R_ADC_FIFO,
    R_AX_PWR_BY_RATE, R_AX_PWR_COEXT_CTRL, R_AX_PWR_LMT, R_AX_PWR_MACID_LMT_TABLE0, R_AX_PWR_MACID_LMT_TABLE127,
    R_AX_PWR_RATE_CTRL, R_AX_PWR_RATE_OFST_CTRL, R_AX_PWR_RU_LMT, R_AX_PWR_UL_CTRL0, R_AX_PWR_UL_CTRL2, R_BANDEDGE,
    R_BRK_ASYNC_RST_EN_1, R_BRK_ASYNC_RST_EN_2, R_BRK_ASYNC_RST_EN_3, R_CFO_TRK0, R_CFO_TRK1, R_CHBW_MOD, R_DCFO,
    R_FC0_BW, R_GNT_BT_WGT_EN, R_IOQ_IQK_DPK, R_MAC_PIN_SEL, R_MAC_SEL, R_NCTL_CFG, R_NDP_BRK0, R_NDP_BRK1,
    R_P0_EN_SOUND_WO_NDP, R_P0_NBIIDX, R_P0_PATH_RST, R_P0_TSSI_TRK, R_P0_TXPW_RSTB, R_P1_EN_SOUND_WO_NDP, R_P1_MODE,
    R_P1_NBIIDX, R_P1_PATH_RST, R_P1_TSSI_TRK, R_P1_TXPW_RSTB, R_PATH0_IB_PBK, R_PATH0_IB_PKPW, R_PATH0_TIA_ERR_G1,
    R_PD_CTRL, R_PLCP_HISTOGRAM, R_PMAC_GNT, R_PMAC_RXMOD, R_PMAC_RX_CFG1, R_PMAC_TX_CNT, R_PMAC_TX_CTRL, R_PMAC_TX_PRD,
    R_RSTB_ASYNC, R_RSTB_WATCH_DOG, R_RXCCA, R_RXSCOBC, R_RXSCOCCK, R_SEG0CSI, R_SEG0CSI_EN, R_SPOOF_ASYNC_RST,
    R_TXFIR0, R_TXFIR2, R_TXFIR4, R_TXFIR6, R_TXFIR8, R_TXFIRA, R_TXFIRC, R_TXFIRE, R_TXNSS_MAP, R_TXPATH_SEL, R_TXPWR,
    R_UPD_P0, TIA0_GAIN_A, TIA0_GAIN_G, TIA_IDX_MAX, U4_MAX_BIT, U8_MAX_BIT, WB_RSSI_BASE,
)
from .firmware import rtw89_fw_c2h_dummy_handler, rtw89_fw_h2c_rf_reg, rtw89_fw_h2c_rf_reg_info
from .iopoll import read_poll_timeout
from .mac import rtw89_mac_txpwr_write32, rtw89_mac_txpwr_write32_mask
from .regd import rtw89_regd_get
from .rfk_tables import rtw8852a_pmac_ht20_mcs7_tbl, rtw89_reg5_def
from .state import (
    ewma_thermal, ewma_thermal_add, rtw89_agc_gaincode_set, rtw89_bb_ctx, rtw89_chan, rtw89_dev, rtw89_dig_info,
    rtw89_edcca_bak, rtw89_fw_c2h_attr, rtw89_info_once, rtw89_phy_table,
)
from .tables import (
    dynamic_igi_min, dynamic_pd_threshold_max, fa_th_2g, fa_th_5g, fa_th_nolink, igi_max_performance_mode, igi_rssi_th,
    pd_low_th_offset, rssi_nolink, rtw89_phy_reg3_tbl, rtw89_rs_idx_num_ax, rtw89_rs_nss_num_ax,
    rtw8852a_btc_preagc_dis_defs_tbl, rtw8852a_btc_preagc_en_defs_tbl, rtw8852a_sco_barker_threshold,
    rtw8852a_sco_cck_threshold,
)
from .txpwr import rtw89_phy_raw_byr_seek, rtw89_rate_desc

logger = logging.getLogger(__name__)

_PHY_AFE_INFO = struct.Struct("<6I")    # struct rtw89_phy_afe_info: action, cat, class, addr, mask, val

# Table addresses that are delays (phy.c:1409-1420).
_MDELAY = {0xFE: 50, 0xFD: 5, 0xFC: 1}
_UDELAY = (0xFB, 0xFA, 0xF9)            # 50, 5 and 1 us: no sleep


def rtw89_phy_init_bb_afe(rtwdev: rtw89_dev) -> None:
    afe = rtwdev.fw.elm_info.afe
    if afe is None:
        return
    n = len(afe) // _PHY_AFE_INFO.size
    for action, cat, class_, addr, mask, val in _PHY_AFE_INFO.iter_unpack(afe[:n * _PHY_AFE_INFO.size]):
        if class_ not in (RTW89_FW_AFE_CLASS_P0, RTW89_FW_AFE_CLASS_P1, RTW89_FW_AFE_CLASS_CMN):
            logger.warning("unexpected AFE class %u", class_)
            continue

        if action == RTW89_FW_AFE_ACTION_WRITE:
            if cat in (RTW89_FW_AFE_CAT_MAC, RTW89_FW_AFE_CAT_MAC1, RTW89_FW_AFE_CAT_AFEDIG, RTW89_FW_AFE_CAT_AFEDIG1):
                rtwdev.write32_mask(addr, mask, val)
            elif cat in (RTW89_FW_AFE_CAT_BB, RTW89_FW_AFE_CAT_BB1):    # one address: no DBCC on AX (phy.c:2176)
                rtwdev.phy_write32_mask(addr, mask, val)
            else:
                logger.warning("unexpected AFE writing action %u", action)
        elif action == RTW89_FW_AFE_ACTION_POLL:
            for _poll in range(11):
                if rtwdev.read32_mask(addr, mask) == val:
                    break
            else:
                logger.warning("failed to poll AFE cat=%u addr=0x%x mask=0x%x", cat, addr, mask)
        elif action == RTW89_FW_AFE_ACTION_DELAY:
            if addr >= 1000:
                time.sleep(addr / 1_000_000)


def rtw89_read_rf(rtwdev: rtw89_dev, rf_path: int, addr: int, mask: int) -> int:
    """rtw89_phy_read_rf (phy.c:983)."""
    if rf_path >= rtwdev.chip.rf_path_num:
        logger.error("unsupported rf path (%d)", rf_path)
        return INV_RF_DATA
    direct_addr = rtwdev.chip.rf_base_addr[rf_path] + ((addr & 0xFF) << 2)
    return rtwdev.phy_read32_mask(direct_addr, mask & RFREG_MASK)


def rtw89_write_rf(rtwdev: rtw89_dev, rf_path: int, addr: int, mask: int, data: int) -> None:
    """rtw89_phy_write_rf (phy.c:1183)."""
    if rf_path >= rtwdev.chip.rf_path_num:
        logger.error("unsupported rf path (%d)", rf_path)
        return
    direct_addr = rtwdev.chip.rf_base_addr[rf_path] + ((addr & 0xFF) << 2)
    rtwdev.phy_write32_mask(direct_addr, mask & RFREG_MASK, data)


def rtw8852a_ctrl_sco_cck(rtwdev: rtw89_dev, central_ch: int) -> None:
    ch_element = central_ch - 1
    rtwdev.phy_write32_mask(R_RXSCOBC, B_RXSCOBC_TH, rtw8852a_sco_barker_threshold[ch_element])
    rtwdev.phy_write32_mask(R_RXSCOCCK, B_RXSCOCCK_TH, rtw8852a_sco_cck_threshold[ch_element])


def rtw8852a_ch_setting(rtwdev: rtw89_dev, central_ch: int, path: int) -> None:
    val = rtw89_read_rf(rtwdev, path, RR_CFGCH, RFREG_MASK)
    if val == INV_RF_DATA:
        logger.warning("Invalid RF_0x18 for Path-%d", path)
        return
    val &= ~0x303ff
    val |= central_ch
    if central_ch > 14:
        val |= 1 << 16 | 1 << 8
    rtw89_write_rf(rtwdev, path, RR_CFGCH, RFREG_MASK, val)


def rtw8852a_sco_mapping(central_ch: int) -> int:
    if central_ch == 1:
        return 109
    if 2 <= central_ch <= 6:
        return 108
    if 7 <= central_ch <= 10:
        return 107
    if 11 <= central_ch <= 14:
        return 106
    if central_ch in (36, 38):
        return 51
    if 40 <= central_ch <= 58:
        return 50
    if 60 <= central_ch <= 64:
        return 49
    if central_ch in (100, 102):
        return 48
    if 104 <= central_ch <= 126:
        return 47
    if 128 <= central_ch <= 151:
        return 46
    if 153 <= central_ch <= 177:
        return 45
    return 0


def rtw8852a_ctrl_ch(rtwdev: rtw89_dev, central_ch: int) -> None:
    """For RTW89_PHY_0 without DBCC."""
    is_2g = central_ch <= 14

    rtw8852a_ch_setting(rtwdev, central_ch, RF_PATH_A)
    rtwdev.phy_write32_mask(R_PATH0_TIA_ERR_G1, B_PATH0_TIA_ERR_G1_SEL, 1 if is_2g else 0)
    rtw8852a_ch_setting(rtwdev, central_ch, RF_PATH_B)
    rtwdev.phy_write32_mask(R_P1_MODE, B_P1_MODE_SEL, 1 if is_2g else 0)
    rtwdev.phy_write32_mask(R_FC0_BW, B_FC0_BW_INV, rtw8852a_sco_mapping(central_ch))

    rtwdev.phy_write32_mask(R_BANDEDGE, B_BANDEDGE_EN, 1 if is_2g else 0)

    if central_ch == 14:
        rtwdev.phy_write32_mask(R_TXFIR0, B_TXFIR_C01, 0x3b13ff)
        rtwdev.phy_write32_mask(R_TXFIR2, B_TXFIR_C23, 0x1c42de)
        rtwdev.phy_write32_mask(R_TXFIR4, B_TXFIR_C45, 0xfdb0ad)
        rtwdev.phy_write32_mask(R_TXFIR6, B_TXFIR_C67, 0xf60f6e)
        rtwdev.phy_write32_mask(R_TXFIR8, B_TXFIR_C89, 0xfd8f92)
        rtwdev.phy_write32_mask(R_TXFIRA, B_TXFIR_CAB, 0x2d011)
        rtwdev.phy_write32_mask(R_TXFIRC, B_TXFIR_CCD, 0x1c02c)
        rtwdev.phy_write32_mask(R_TXFIRE, B_TXFIR_CEF, 0xfff00a)
    else:
        rtwdev.phy_write32_mask(R_TXFIR0, B_TXFIR_C01, 0x3d23ff)
        rtwdev.phy_write32_mask(R_TXFIR2, B_TXFIR_C23, 0x29b354)
        rtwdev.phy_write32_mask(R_TXFIR4, B_TXFIR_C45, 0xfc1c8)
        rtwdev.phy_write32_mask(R_TXFIR6, B_TXFIR_C67, 0xfdb053)
        rtwdev.phy_write32_mask(R_TXFIR8, B_TXFIR_C89, 0xf86f9a)
        rtwdev.phy_write32_mask(R_TXFIRA, B_TXFIR_CAB, 0xfaef92)
        rtwdev.phy_write32_mask(R_TXFIRC, B_TXFIR_CCD, 0xfe5fcc)
        rtwdev.phy_write32_mask(R_TXFIRE, B_TXFIR_CEF, 0xffdff5)


def rtw8852a_bw_setting(rtwdev: rtw89_dev, path: int) -> None:
    """RTW89_CHANNEL_WIDTH_20 only."""
    adc_sel = (0x12d0, 0x32d0)
    wbadc_sel = (0x12ec, 0x32ec)

    val = rtw89_read_rf(rtwdev, path, RR_CFGCH, RFREG_MASK)
    if val == INV_RF_DATA:
        logger.warning("Invalid RF_0x18 for Path-%d", path)
        return
    rtwdev.phy_write32_mask(adc_sel[path], 0x6000, 0x0)
    rtwdev.phy_write32_mask(wbadc_sel[path], 0x30, 0x2)
    val |= 1 << 11 | 1 << 10
    rtw89_write_rf(rtwdev, path, RR_CFGCH, RFREG_MASK, val)


def rtw8852a_ctrl_bw(rtwdev: rtw89_dev) -> None:
    """RTW89_CHANNEL_WIDTH_20 only, for RTW89_PHY_0 without DBCC."""
    rtwdev.phy_write32_mask(R_FC0_BW, B_FC0_BW_SET, 0x0)
    rtwdev.phy_write32_mask(R_CHBW_MOD, B_CHBW_MOD_SBW, 0x0)
    rtwdev.phy_write32_mask(R_CHBW_MOD, B_CHBW_MOD_PRICH, 0x0)

    rtw8852a_bw_setting(rtwdev, RF_PATH_A)
    rtw8852a_bw_setting(rtwdev, RF_PATH_B)


def rtw8852a_spur_elimination(rtwdev: rtw89_dev, central_ch: int) -> None:
    """No 151 and 155: center channels of 40 and 80 MHz."""
    if central_ch == 153:
        rtwdev.phy_write32_mask(R_P0_NBIIDX, B_P0_NBIIDX_VAL, 0x210)
        rtwdev.phy_write32_mask(R_P1_NBIIDX, B_P1_NBIIDX_VAL, 0x210)
        rtwdev.phy_write32_mask(R_SEG0CSI, B_SEG0CSI_IDX, 0x7c0)
        rtwdev.phy_write32_mask(R_P0_NBIIDX, B_P0_NBIIDX_NOTCH_EN, 0x1)
        rtwdev.phy_write32_mask(R_P1_NBIIDX, B_P1_NBIIDX_NOTCH_EN, 0x1)
        rtwdev.phy_write32_mask(R_SEG0CSI_EN, B_SEG0CSI_EN, 0x1)
    else:
        rtwdev.phy_write32_mask(R_P0_NBIIDX, B_P0_NBIIDX_NOTCH_EN, 0x0)
        rtwdev.phy_write32_mask(R_P1_NBIIDX, B_P1_NBIIDX_NOTCH_EN, 0x0)
        rtwdev.phy_write32_mask(R_SEG0CSI_EN, B_SEG0CSI_EN, 0x0)


def rtw8852a_bb_reset_all(rtwdev: rtw89_dev) -> None:
    rtwdev.phy_write32_mask(R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 1)
    rtwdev.phy_write32_mask(R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 0)
    rtwdev.phy_write32_mask(R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 1)


def rtw8852a_bb_reset_en(rtwdev: rtw89_dev, en: bool) -> None:
    rtwdev.phy_write32_mask(R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 1 if en else 0)


def rtw8852a_bb_reset(rtwdev: rtw89_dev) -> None:
    rtwdev.phy_write32_set(R_P0_TXPW_RSTB, B_P0_TXPW_RSTB_MANON)
    rtwdev.phy_write32_set(R_P0_TSSI_TRK, B_P0_TSSI_TRK_EN)
    rtwdev.phy_write32_set(R_P1_TXPW_RSTB, B_P1_TXPW_RSTB_MANON)
    rtwdev.phy_write32_set(R_P1_TSSI_TRK, B_P1_TSSI_TRK_EN)
    rtw8852a_bb_reset_all(rtwdev)
    rtwdev.phy_write32_clr(R_P0_TXPW_RSTB, B_P0_TXPW_RSTB_MANON)
    rtwdev.phy_write32_clr(R_P0_TSSI_TRK, B_P0_TSSI_TRK_EN)
    rtwdev.phy_write32_clr(R_P1_TXPW_RSTB, B_P1_TXPW_RSTB_MANON)
    rtwdev.phy_write32_clr(R_P1_TSSI_TRK, B_P1_TSSI_TRK_EN)


def rtw8852a_bbrst_for_rfk(rtwdev: rtw89_dev) -> None:
    rtwdev.phy_write32_set(R_P0_TSSI_TRK, B_P0_TSSI_TRK_EN)
    rtwdev.phy_write32_set(R_P1_TSSI_TRK, B_P1_TSSI_TRK_EN)
    rtw8852a_bb_reset_all(rtwdev)
    rtwdev.phy_write32_clr(R_P0_TSSI_TRK, B_P0_TSSI_TRK_EN)
    rtwdev.phy_write32_clr(R_P1_TSSI_TRK, B_P1_TSSI_TRK_EN)


def rtw8852a_set_channel_bb(rtwdev: rtw89_dev, chan: rtw89_chan) -> None:
    cck_en = chan.channel <= 14

    if cck_en:
        rtw8852a_ctrl_sco_cck(rtwdev, chan.channel)

    rtw8852a_ctrl_ch(rtwdev, chan.channel)
    rtw8852a_ctrl_bw(rtwdev)
    if cck_en:
        rtwdev.phy_write32_mask(R_RXCCA, B_RXCCA_DIS, 0)
    else:
        rtwdev.phy_write32_mask(R_RXCCA, B_RXCCA_DIS, 1)
        rtw8852a_bbrst_for_rfk(rtwdev)
    rtw8852a_spur_elimination(rtwdev, chan.channel)
    rtwdev.phy_write32_mask(R_MAC_PIN_SEL, B_CH_IDX_SEG0, chan.primary_channel)
    rtw8852a_bb_reset_all(rtwdev)


def rtw8852a_dfs_en(rtwdev: rtw89_dev, en: bool) -> None:
    rtwdev.phy_write32_mask(R_UPD_P0, B_UPD_P0_EN, 1 if en else 0)


def rtw8852a_tssi_cont_en(rtwdev: rtw89_dev, en: bool, path: int) -> None:
    tssi_trk = (0x5818, 0x7818)
    ctrl_bbrst = (0x58dc, 0x78dc)

    rtwdev.phy_write32_mask(ctrl_bbrst[path], 1 << 30, 0x0 if en else 0x1)
    rtwdev.phy_write32_mask(tssi_trk[path], 1 << 30, 0x0 if en else 0x1)


def rtw8852a_tssi_cont_en_phyidx(rtwdev: rtw89_dev, en: bool) -> None:
    """Without DBCC."""
    rtw8852a_tssi_cont_en(rtwdev, en, RF_PATH_A)
    rtw8852a_tssi_cont_en(rtwdev, en, RF_PATH_B)


def rtw8852a_adc_en(rtwdev: rtw89_dev, en: bool) -> None:
    rtwdev.phy_write32_mask(R_ADC_FIFO, B_ADC_FIFO_RST, 0x0 if en else 0xf)


def rtw8852a_init_txpwr_unit(rtwdev: rtw89_dev) -> int:
    ret = rtw89_mac_txpwr_write32(rtwdev, R_AX_PWR_UL_CTRL2, 0x07763333)
    if ret:
        return ret
    ret = rtw89_mac_txpwr_write32(rtwdev, R_AX_PWR_COEXT_CTRL, 0x01ebf004)
    if ret:
        return ret
    return rtw89_mac_txpwr_write32(rtwdev, R_AX_PWR_UL_CTRL0, 0x0002f8ff)


def rtw89_phy_config_bb_reg(rtwdev: rtw89_dev, addr: int, data: int, rf_path: int, extra_data: None) -> None:
    if addr in _MDELAY:
        time.sleep(_MDELAY[addr] / 1000)
    elif addr in _UDELAY:
        pass
    elif data == BYPASS_CR_DATA:
        logger.debug("Bypass CR 0x%x", addr)
    else:
        rtwdev.phy_write32(addr, data)


def rtw89_phy_cofig_rf_reg_store(addr: int, data: int, rf_path: int, info: rtw89_fw_h2c_rf_reg_info) -> None:
    regs = info.rtw89_phy_config_rf_h2c
    if len(regs) >= RTW89_H2C_RF_PAGE_NUM * RTW89_H2C_RF_PAGE_SIZE:
        logger.warning("RF parameters exceed size. path=%d, idx=%d", rf_path, len(regs))
        return
    regs.append((addr << 20 | data) & 0xFFFFFFFF)


def rtw89_phy_config_rf_reg_fw(rtwdev: rtw89_dev, info: rtw89_fw_h2c_rf_reg_info) -> int:
    for page in range(math.ceil(len(info.rtw89_phy_config_rf_h2c) / RTW89_H2C_RF_PAGE_SIZE)):
        ret = rtw89_fw_h2c_rf_reg(rtwdev, info, page)
        if ret:
            return ret
    return 0


def rtw89_phy_config_rf_reg(rtwdev: rtw89_dev, addr: int, data: int, rf_path: int,
                            extra_data: rtw89_fw_h2c_rf_reg_info) -> None:
    if addr in _MDELAY:
        time.sleep(_MDELAY[addr] / 1000)
    elif addr in _UDELAY:
        pass
    else:
        rtw89_write_rf(rtwdev, rf_path, addr, RFREG_MASK, data)
        rtw89_phy_cofig_rf_reg_store(addr, data, rf_path, extra_data)


def get_phy_cond(addr: int) -> int:
    """Also get_phy_headline."""
    return addr >> 28


def get_phy_target(addr: int) -> int:
    return addr & 0x0FFFFFFF


def get_phy_cond_rfe(addr: int) -> int:
    return addr >> 16 & 0xFF


def get_phy_cond_cv(addr: int) -> int:
    return addr & 0xFF


def get_phy_compare(rfe: int, cv: int) -> int:
    return rfe << 16 | cv


def rtw89_phy_sel_headline(table: rtw89_phy_table, rfe: int, cv: int) -> Optional[tuple[int, int]]:
    """Returns (headline_size, headline_idx), or None where the C returns -EINVAL."""
    headlines = [addr for addr, _ in itertools.takewhile(
        lambda reg: get_phy_cond(reg[0]) == PHY_HEADLINE_VALID, table.regs)]
    if not headlines:
        return 0, 0

    # case 1: RFE match, CV match; case 2: RFE match, CV don't care
    for compare in (get_phy_compare(rfe, cv), get_phy_compare(rfe, PHY_COND_DONT_CARE)):
        for i, addr in enumerate(headlines):
            if get_phy_target(addr) == compare:
                return len(headlines), i

    # case 3: RFE match, CV max in table; case 4: RFE don't care, CV max in table
    for rfe_para in (rfe, PHY_COND_DONT_CARE):
        cv_max = 0
        headline_idx = None
        for i, addr in enumerate(headlines):
            if get_phy_cond_rfe(addr) == rfe_para and get_phy_cond_cv(addr) >= cv_max:
                cv_max = get_phy_cond_cv(addr)
                headline_idx = i
        if headline_idx is not None:
            return len(headlines), headline_idx

    return None


def rtw89_phy_init_reg(rtwdev: rtw89_dev, table: rtw89_phy_table,
                       config: Callable[[rtw89_dev, int, int, int, Any], None], extra_data: Any) -> None:
    """No by_acv: only set for the 8922D (phy.c:2069)."""
    rfe = rtwdev.efuse.rfe_type
    cv = rtwdev.hal.cv
    headline = rtw89_phy_sel_headline(table, rfe, cv)
    if headline is None:
        logger.error("invalid PHY package: %d/%d", rfe, cv)
        return
    headline_size, headline_idx = headline

    cfg_target = get_phy_target(table.regs[headline_idx][0])
    target = 0
    is_matched = True
    target_found = False
    for addr, data in table.regs[headline_size:]:
        cond = get_phy_cond(addr)
        if cond in (PHY_COND_BRANCH_IF, PHY_COND_BRANCH_ELIF):
            target = get_phy_target(addr)
        elif cond == PHY_COND_BRANCH_ELSE:
            is_matched = False
            if not target_found:
                logger.warning("failed to load CR %x/%x", addr, data)
                return
        elif cond == PHY_COND_BRANCH_END:
            is_matched = True
            target_found = False
        elif cond == PHY_COND_CHECK:
            is_matched = not target_found and target == cfg_target
            target_found = target_found or is_matched
        elif is_matched:
            config(rtwdev, addr, data, table.rf_path, extra_data)


def rtw89_phy_init_bb_reg(rtwdev: rtw89_dev) -> None:
    """The C falls back to the tables of rtw8852a_table.c for the ones the firmware file lacks, here and in
    rtw89_phy_init_rf_reg: rtw89_fw_recognize_elements has already failed then. No BB gain table: the 8852A has no
    compiled one (rtw8852a.c:2393) and never reads bb_gain."""
    rtw89_phy_init_reg(rtwdev, rtwdev.fw.elm_info.bb_tbl, rtw89_phy_config_bb_reg, None)
    rtw8852a_init_txpwr_unit(rtwdev)
    rtw8852a_bb_reset(rtwdev)


def rtw89_phy_init_rf_reg(rtwdev: rtw89_dev) -> None:
    """No noio: only WoWLAN sets it (wow.c:1325)."""
    for path in range(rtwdev.chip.rf_path_num):
        rf_table = rtwdev.fw.elm_info.rf_radio[path]
        rf_reg_info = rtw89_fw_h2c_rf_reg_info(rf_table.rf_path)
        rtw89_phy_init_reg(rtwdev, rf_table, rtw89_phy_config_rf_reg, rf_reg_info)
        if rtw89_phy_config_rf_reg_fw(rtwdev, rf_reg_info):
            logger.warning("rf path %d reg h2c config failed", rf_reg_info.rf_path)


def rtw89_phy_nctl_poll(rtwdev: rtw89_dev) -> int:
    rtwdev.phy_write32(0x8080, 0x4)
    return rtwdev.phy_read32(0x8080)


def rtw89_phy_preinit_rf_nctl_ax(rtwdev: rtw89_dev) -> None:
    rtwdev.phy_write32_set(R_IOQ_IQK_DPK, 0x3)
    rtwdev.phy_write32_set(R_GNT_BT_WGT_EN, 0x1)
    rtwdev.phy_write32_set(R_P0_PATH_RST, 0x8000000)
    rtwdev.phy_write32_set(R_P1_PATH_RST, 0x8000000)

    rtwdev.phy_write32(R_NCTL_CFG, 0x8)

    ready, _ = read_poll_timeout(lambda: rtw89_phy_nctl_poll(rtwdev), lambda val: val == 0x4, 10, 1000)
    if not ready:
        logger.error("failed to poll nctl block")


def rtw89_phy_init_rf_nctl(rtwdev: rtw89_dev) -> None:
    """No nctl_post_table: the 8852A has none (rtw8852a.c:2397). The table: see rtw89_phy_init_bb_reg."""
    rtw89_phy_preinit_rf_nctl_ax(rtwdev)
    rtw89_phy_init_reg(rtwdev, rtwdev.fw.elm_info.rf_nctl, rtw89_phy_config_bb_reg, None)


def rtw89_rfk_parser(rtwdev: rtw89_dev, defs: tuple[rtw89_reg5_def, ...]) -> None:
    """RTW89_RFK_F_DELAY is 1 us in every table: no sleep."""
    for flag, path, addr, mask, data in defs:
        if flag == RTW89_RFK_F_WRF:
            rtw89_write_rf(rtwdev, path, addr, mask, data)
        elif flag == RTW89_RFK_F_WM:
            rtwdev.phy_write32_mask(addr, mask, data)
        elif flag == RTW89_RFK_F_WS:
            rtwdev.phy_write32_set(addr, mask)
        elif flag == RTW89_RFK_F_WC:
            rtwdev.phy_write32_clr(addr, mask)


def rtw89_phy_txpwr_rf_to_mac(rtwdev: rtw89_dev, txpwr_rf: int) -> int:
    """s8 in 0.25 dBm to s8 in 0.5 dBm, rounded down."""
    return txpwr_rf >> (rtwdev.chip.txpwr_factor_rf - rtwdev.chip.txpwr_factor_mac)


def rtw89_phy_read_txpwr_byrate(rtwdev: rtw89_dev, band: int, bw: int, rate_desc: rtw89_rate_desc) -> int:
    if rate_desc.rs == RTW89_RS_CCK:
        band = RTW89_BAND_2G
    byr, idx = rtw89_phy_raw_byr_seek(rtwdev.byr[band][bw], rate_desc)
    return rtw89_phy_txpwr_rf_to_mac(rtwdev, byr[idx])


def rtw89_channel_to_idx(channel: int) -> int:
    if 1 <= channel <= 14:
        return channel - 1
    if 36 <= channel <= 64:
        return (channel - 36) // 2
    if 100 <= channel <= 144:
        return (channel - 100) // 2 + 15
    if 149 <= channel <= 177:
        return (channel - 149) // 2 + 38
    logger.warning("unknown channel: %d", channel)
    return 0


def rtw89_phy_read_txpwr_limit(rtwdev: rtw89_dev, band: int, bw: int, ntx: int, rs: int, bf: int, ch: int) -> int:
    """No SAR or 6 GHz TPE limit: without a source for them both are 63 (sar.c:288, phy.c:2546), which no s8 table value
    exceeds after rf_to_mac. No antenna gain: the 8852A doesn't support it (rtw8852a.c:2416)."""
    rule = rtwdev.rfe_parms.rule_2ghz if band == RTW89_BAND_2G else rtwdev.rfe_parms.rule_5ghz
    ch_idx = rtw89_channel_to_idx(ch)
    lmt = rule.lmt[bw][ntx][rs][bf]
    return rtw89_phy_txpwr_rf_to_mac(rtwdev, lmt[rtw89_regd_get(rtwdev, band)][ch_idx] or lmt[RTW89_WW][ch_idx])


def rtw89_phy_fill_txpwr_limit_ax(rtwdev: rtw89_dev, chan: rtw89_chan, ntx: int) -> list[int]:
    """struct rtw89_txpwr_limit_ax, with rtw89_phy_fill_txpwr_limit_20m_ax. At 20 MHz the members after mcs_20m[0]
    stay 0."""
    lmt = [rtw89_phy_read_txpwr_limit(rtwdev, chan.band_type, bw, ntx, rs, bf, chan.channel)
           for bw, rs in ((RTW89_CHANNEL_WIDTH_20, RTW89_RS_CCK),       # cck_20m
                          (RTW89_CHANNEL_WIDTH_40, RTW89_RS_CCK),       # cck_40m
                          (RTW89_CHANNEL_WIDTH_20, RTW89_RS_OFDM),      # ofdm
                          (RTW89_CHANNEL_WIDTH_20, RTW89_RS_MCS))       # mcs_20m[0]
           for bf in range(RTW89_BF_NUM)]
    return lmt + [0] * (RTW89_TXPWR_LMT_PAGE_SIZE_AX - len(lmt))


def rtw89_phy_read_txpwr_limit_ru(rtwdev: rtw89_dev, band: int, ru: int, ntx: int, ch: int) -> int:
    """No SAR, TPE or antenna gain, as rtw89_phy_read_txpwr_limit."""
    rule = rtwdev.rfe_parms.rule_2ghz if band == RTW89_BAND_2G else rtwdev.rfe_parms.rule_5ghz
    ch_idx = rtw89_channel_to_idx(ch)
    lmt_ru = rule.lmt_ru[ru][ntx]
    return rtw89_phy_txpwr_rf_to_mac(rtwdev,
                                     lmt_ru[rtw89_regd_get(rtwdev, band)][ch_idx] or lmt_ru[RTW89_WW][ch_idx])


def rtw89_phy_fill_txpwr_limit_ru_ax(rtwdev: rtw89_dev, chan: rtw89_chan, ntx: int) -> list[int]:
    """struct rtw89_txpwr_limit_ru_ax: ru26, ru52, ru106. At 20 MHz only the first section of each is set."""
    lmt_ru = []
    for ru in RTW89_RU26, RTW89_RU52, RTW89_RU106:
        lmt_ru.append(rtw89_phy_read_txpwr_limit_ru(rtwdev, chan.band_type, ru, ntx, chan.channel))
        lmt_ru += [0] * (RTW89_RU_SEC_NUM_AX - 1)
    return lmt_ru


def rtw89_phy_set_txpwr_byrate_ax(rtwdev: rtw89_dev, chan: rtw89_chan) -> None:
    addr = R_AX_PWR_BY_RATE
    for nss in range(rtwdev.chip.rf_path_num):
        for rs in RTW89_RS_CCK, RTW89_RS_OFDM, RTW89_RS_MCS, RTW89_RS_HEDCM:
            if nss >= rtw89_rs_nss_num_ax[rs]:
                continue
            v = [rtw89_phy_read_txpwr_byrate(rtwdev, chan.band_type, 0, rtw89_rate_desc(nss, rs, RTW89_NON_OFDMA, idx))
                 for idx in range(rtw89_rs_idx_num_ax[rs])]
            for val, in struct.iter_unpack("<I", struct.pack(f"{len(v)}b", *v)):
                rtw89_mac_txpwr_write32(rtwdev, addr, val)
                addr += 4


def rtw89_phy_set_txpwr_offset_ax(rtwdev: rtw89_dev, chan: rtw89_chan) -> None:
    val = 0
    for idx in range(RTW89_RATE_OFFSET_NUM_AX):
        desc = rtw89_rate_desc(RTW89_NSS_1, RTW89_RS_OFFSET, RTW89_NON_OFDMA, idx)
        val |= (rtw89_phy_read_txpwr_byrate(rtwdev, chan.band_type, 0, desc) & 0xF) << 4 * idx
    rtw89_mac_txpwr_write32_mask(rtwdev, R_AX_PWR_RATE_OFST_CTRL, 0xFFFFF, val)


def rtw89_phy_set_txpwr_limit_ax(rtwdev: rtw89_dev, chan: rtw89_chan) -> None:
    addr = R_AX_PWR_LMT
    for ntx in range(rtwdev.chip.rf_path_num):
        lmt = rtw89_phy_fill_txpwr_limit_ax(rtwdev, chan, ntx)
        for val, in struct.iter_unpack("<I", struct.pack(f"{len(lmt)}b", *lmt)):
            rtw89_mac_txpwr_write32(rtwdev, addr, val)
            addr += 4


def rtw89_phy_set_txpwr_limit_ru_ax(rtwdev: rtw89_dev, chan: rtw89_chan) -> None:
    addr = R_AX_PWR_RU_LMT
    for ntx in range(rtwdev.chip.rf_path_num):
        lmt_ru = rtw89_phy_fill_txpwr_limit_ru_ax(rtwdev, chan, ntx)
        for val, in struct.iter_unpack("<I", struct.pack(f"{len(lmt_ru)}b", *lmt_ru)):
            rtw89_mac_txpwr_write32(rtwdev, addr, val)
            addr += 4


def rtw8852a_set_txpwr(rtwdev: rtw89_dev, chan: rtw89_chan) -> None:
    rtw89_phy_set_txpwr_byrate_ax(rtwdev, chan)
    rtw89_phy_set_txpwr_offset_ax(rtwdev, chan)
    rtw89_phy_set_txpwr_limit_ax(rtwdev, chan)
    rtw89_phy_set_txpwr_limit_ru_ax(rtwdev, chan)


def rtw8852a_bb_cal_txpwr_ref(ref: int) -> int:
    """ref: s16."""
    base_cw_0db = 0x27
    tssi_16dbm_cw = 0x12c

    pwr_s10_3 = (ref << 1) + (base_cw_0db << 3)
    bb_pwr_cw = pwr_s10_3 & 0x7
    rf_pwr_cw = min(max(pwr_s10_3 >> 3 & 0x3F, 15), 63)
    pwr_cw = rf_pwr_cw << 3 | bb_pwr_cw

    tssi_ofst_cw = tssi_16dbm_cw + (ref << 1) - (16 << 3)
    return tssi_ofst_cw << 18 | pwr_cw << 9 | ref & 0x1FF


def rtw8852a_set_txpwr_ctrl(rtwdev: rtw89_dev) -> None:
    """rtw8852a_set_txpwr_ref (rtw8852a.c:1585)."""
    ref_ofdm = 0
    ref_cck = 0
    rtw89_mac_txpwr_write32_mask(rtwdev, R_AX_PWR_RATE_CTRL, 0x0FFFFC00, 0x0)
    for ref, ofst in ((ref_ofdm, 0x4), (ref_cck, 0x8)):
        val = rtw8852a_bb_cal_txpwr_ref(ref)
        for addr in (0x5800, 0x7800):
            rtwdev.phy_write32_mask(addr + ofst, 0x7FFFFFF, val)


def rtw8852a_thermal_trim(rtwdev: rtw89_dev) -> None:
    info = rtwdev.pwr_trim
    if not info.pg_thermal_trim:
        logger.debug("[THERMAL][TRIM] no PG, do nothing")
        return
    for i in range(RF_PATH_NUM_8852A):
        raw = info.thermal_trim[i]
        rtw89_write_rf(rtwdev, i, RR_TM2, RR_TM2_OFF, (raw & 0x1) << 3 | (raw & 0x1F) >> 1)


def rtw8852a_pa_bias_trim(rtwdev: rtw89_dev) -> None:
    info = rtwdev.pwr_trim
    if not info.pg_pa_bias_trim:
        logger.debug("[PA_BIAS][TRIM] no PG, do nothing")
        return
    for i in range(RF_PATH_NUM_8852A):
        rtw89_write_rf(rtwdev, i, RR_BIASA, RR_BIASA_TXG, info.pa_bias_trim[i] & 0xF)
        rtw89_write_rf(rtwdev, i, RR_BIASA, RR_BIASA_TXA, info.pa_bias_trim[i] >> 4)


def rtw8852a_power_trim(rtwdev: rtw89_dev) -> None:
    rtw8852a_thermal_trim(rtwdev)
    rtw8852a_pa_bias_trim(rtwdev)


def rtw89_phy_write_reg3_tbl(rtwdev: rtw89_dev, tbl: rtw89_phy_reg3_tbl) -> None:
    for reg3 in tbl.reg3:
        rtwdev.phy_write32_mask(reg3.addr, reg3.mask, reg3.data)


def rtw8852a_bb_set_plcp_tx(rtwdev: rtw89_dev) -> None:
    for reg2 in rtw8852a_pmac_ht20_mcs7_tbl:
        rtwdev.phy_write32(reg2.addr, reg2.data)


def rtw8852a_bb_set_pmac_pkt_tx(rtwdev: rtw89_dev, enable: bool, tx_cnt: int, period: int, chan: rtw89_chan) -> None:
    """With rtw8852a_bb_set_pmac_tx, rtw8852a_start_pmac_tx and rtw8852a_stop_pmac_tx, whose mode is always PKTS_TX. No
    tx_time: the C never reads it."""
    if not enable:
        logger.debug("PMAC Stop Tx")
        rtwdev.phy_write32_mask(R_PMAC_TX_PRD, B_PMAC_PTX_EN, 0)
        rtwdev.phy_write32_mask(R_PD_CTRL, B_PD_HIT_DIS, 0)
        if chan.band_type == RTW89_BAND_2G:
            rtwdev.phy_write32_clr(R_RXCCA, B_RXCCA_DIS)
        return

    logger.debug("PMAC Tx Enable")
    rtwdev.phy_write32_mask(R_PMAC_GNT, B_PMAC_GNT_TXEN, 1)
    rtwdev.phy_write32_mask(R_PMAC_GNT, B_PMAC_GNT_RXEN, 1)
    rtwdev.phy_write32_mask(R_PMAC_RX_CFG1, B_PMAC_OPT1_MSK, 0x3f)
    rtwdev.phy_write32_mask(R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 0)
    rtwdev.phy_write32_mask(R_PD_CTRL, B_PD_HIT_DIS, 1)
    rtwdev.phy_write32_set(R_RXCCA, B_RXCCA_DIS)
    rtwdev.phy_write32_mask(R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 1)

    rtwdev.phy_write32_mask(R_PMAC_TX_PRD, B_PMAC_PTX_EN, 1)
    rtwdev.phy_write32_mask(R_PMAC_TX_PRD, B_PMAC_TX_PRD_MSK, period)
    rtwdev.phy_write32_mask(R_PMAC_TX_CNT, B_PMAC_TX_CNT_MSK, tx_cnt)
    logger.debug("PMAC PTx Start")
    rtwdev.phy_write32_mask(R_PMAC_TX_CTRL, B_PMAC_TXEN_DIS, 1)
    rtwdev.phy_write32_mask(R_PMAC_TX_CTRL, B_PMAC_TXEN_DIS, 0)


def rtw8852a_bb_set_power(rtwdev: rtw89_dev, pwr_dbm: int) -> None:
    """pwr_dbm: in 0.25 dBm."""
    logger.debug("PMAC CFG Tx PWR = %d", pwr_dbm)
    rtwdev.phy_write32_mask(R_MAC_SEL, B_MAC_SEL_PWR_EN, 1)
    rtwdev.phy_write32_mask(R_TXPWR, B_TXPWR_MSK, pwr_dbm)


def rtw8852a_bb_cfg_tx_path(rtwdev: rtw89_dev) -> None:
    """For RF_PATH_AB, the only tx_path the driver uses. Without DBCC."""
    rtwdev.phy_write32_mask(R_MAC_SEL, B_MAC_SEL_MOD, 7)
    rtwdev.phy_write32_mask(R_MAC_SEL, B_MAC_SEL_MOD, 7)        # RTW89_PHY_1: the same address without DBCC
    rtwdev.phy_write32_mask(R_TXPATH_SEL, B_TXPATH_SEL_MSK, 3)
    rtwdev.phy_write32_mask(R_TXNSS_MAP, B_TXNSS_MAP_MSK, 4)
    rst_mask1 = B_P1_TXPW_RSTB_MANON | B_P1_TXPW_RSTB_TSSI
    rtwdev.phy_write32_mask(R_P1_TXPW_RSTB, rst_mask1, 1)
    rtwdev.phy_write32_mask(R_P1_TXPW_RSTB, rst_mask1, 3)


def rtw8852a_bb_tx_mode_switch(rtwdev: rtw89_dev) -> None:
    """No mode: always 0."""
    logger.debug("Tx mode switch")
    rtwdev.phy_write32_mask(R_PMAC_GNT, B_PMAC_GNT_TXEN, 0)
    rtwdev.phy_write32_mask(R_PMAC_GNT, B_PMAC_GNT_RXEN, 0)
    rtwdev.phy_write32_mask(R_PMAC_RX_CFG1, B_PMAC_OPT1_MSK, 0)
    rtwdev.phy_write32_mask(R_PMAC_RXMOD, B_PMAC_RXMOD_MSK, 0)
    rtwdev.phy_write32_mask(R_MAC_SEL, B_MAC_SEL_DPD_EN, 0)
    rtwdev.phy_write32_mask(R_MAC_SEL, B_MAC_SEL_MOD, 0)
    rtwdev.phy_write32_mask(R_MAC_SEL, B_MAC_SEL_PWR_EN, 0)


def rtw8852a_ctrl_nbtg_bt_tx(rtwdev: rtw89_dev, en: bool) -> None:
    rtw89_phy_write_reg3_tbl(rtwdev, rtw8852a_btc_preagc_en_defs_tbl if en else rtw8852a_btc_preagc_dis_defs_tbl)


def rtw8852a_get_thermal(rtwdev: rtw89_dev, rf_path: int) -> int:
    if rtwdev.is_tssi_mode[rf_path]:
        return rtwdev.phy_read32_mask(0x1c10 + (rf_path << 13), 0x3F000000)

    rtw89_write_rf(rtwdev, rf_path, RR_TM, RR_TM_TRI, 0x1)
    rtw89_write_rf(rtwdev, rf_path, RR_TM, RR_TM_TRI, 0x0)
    rtw89_write_rf(rtwdev, rf_path, RR_TM, RR_TM_TRI, 0x1)

    time.sleep(0.0002)      # nothing polls for the end of the conversion

    return rtw89_read_rf(rtwdev, rf_path, RR_TM, RR_TM_VAL)


def rtw89_phy_stat_thermal_update(rtwdev: rtw89_dev) -> None:
    th_max = 0
    for i in range(rtwdev.chip.rf_path_num):
        th = rtw8852a_get_thermal(rtwdev, i)
        if th:
            ewma_thermal_add(rtwdev.phystat.avg_thermal[i], th)
        th_max = max(th_max, th)
    rtwdev.phystat.last_thermal_max = th_max


def rtw89_phy_stat_init(rtwdev: rtw89_dev) -> None:
    for i in range(rtwdev.chip.rf_path_num):
        rtwdev.phystat.avg_thermal[i] = ewma_thermal()
    rtw89_phy_stat_thermal_update(rtwdev)
    rtwdev.hal.thermal_prot_lv = 0


def rtw8852a_bb_macid_ctrl_init(rtwdev: rtw89_dev) -> None:
    for addr in range(R_AX_PWR_MACID_LMT_TABLE0, R_AX_PWR_MACID_LMT_TABLE127 + 1, 4):
        rtw89_mac_txpwr_write32(rtwdev, addr, 0)


def rtw8852a_bb_sethw(rtwdev: rtw89_dev) -> None:
    rtwdev.phy_write32_clr(R_P0_EN_SOUND_WO_NDP, B_P0_EN_SOUND_WO_NDP)
    rtwdev.phy_write32_clr(R_P1_EN_SOUND_WO_NDP, B_P1_EN_SOUND_WO_NDP)

    if rtwdev.hal.cv <= CHIP_CCV:
        rtwdev.phy_write32_set(R_RSTB_WATCH_DOG, B_P0_RSTB_WATCH_DOG)
        rtwdev.phy_write32(R_BRK_ASYNC_RST_EN_1, 0x864FA000)
        rtwdev.phy_write32(R_BRK_ASYNC_RST_EN_2, 0x43F)
        rtwdev.phy_write32(R_BRK_ASYNC_RST_EN_3, 0x7FFF)
        rtwdev.phy_write32_set(R_SPOOF_ASYNC_RST, B_SPOOF_ASYNC_RST)
        rtwdev.phy_write32_set(R_P0_TXPW_RSTB, B_P0_TXPW_RSTB_MANON)
        rtwdev.phy_write32_set(R_P1_TXPW_RSTB, B_P1_TXPW_RSTB_MANON)
        rtwdev.phy_write32_set(R_PLCP_HISTOGRAM, B_STS_PARSING_TIME)
    rtwdev.phy_write32_mask(R_CFO_TRK0, B_CFO_TRK_MSK, 0x1f)
    rtwdev.phy_write32_mask(R_CFO_TRK1, B_CFO_TRK_MSK, 0x0c)
    rtwdev.phy_write32_mask(R_MAC_SEL, B_MAC_SEL_MOD, 0x0)
    rtwdev.phy_write32_mask(R_MAC_SEL, B_MAC_SEL_MOD, 0x0)      # RTW89_PHY_1: the same address without DBCC
    rtwdev.phy_write32_clr(R_NDP_BRK0, B_NDP_RU_BRK)
    rtwdev.phy_write32_set(R_NDP_BRK1, B_NDP_RU_BRK)

    rtw8852a_bb_macid_ctrl_init(rtwdev)


def rtw89_phy_ccx_top_setting_init(rtwdev: rtw89_dev, bb: rtw89_bb_ctx) -> None:
    env = bb.env_monitor
    ccx = rtwdev.chip.phy_def.ccx

    env.ccx_manual_ctrl = False
    env.ccx_ongoing = False
    env.ccx_rac_lv = RTW89_RAC_RELEASE
    env.ccx_period = 0
    env.ccx_unit_idx = RTW89_CCX_32_US

    rtwdev.phy_write32_mask(ccx.setting_addr, ccx.en_mask, 1)
    rtwdev.phy_write32_mask(ccx.setting_addr, ccx.trig_opt_mask, 1)
    rtwdev.phy_write32_mask(ccx.setting_addr, ccx.measurement_trig_mask, 1)
    rtwdev.phy_write32_mask(ccx.setting_addr, ccx.edcca_opt_mask, RTW89_CCX_EDCCA_BW20_0)


def rtw89_phy_ccx_us_to_idx(bb: rtw89_bb_ctx, time_us: int) -> int:
    return time_us // CCX_US_BASE_RATIO >> bb.env_monitor.ccx_unit_idx


def rtw89_phy_ifs_clm_th_update_check(bb: rtw89_bb_ctx, ifs_clm_app: int) -> bool:
    """The thresholds are the same for every application but RTW89_IFS_CLM_DBG_MANUAL, which nothing in the C uses."""
    env = bb.env_monitor
    if env.ifs_clm_app == ifs_clm_app:
        return False

    # Set sampling threshold for 4 different regions, unit in idx_cnt.
    # low[i] = high[i-1] + 1
    # high[i] = high[i-1] * ifs_th_times
    ifs_th_h_us = IFS_CLM_TH0_UPPER
    env.ifs_clm_th_l[IFS_CLM_TH_START_IDX] = 0
    env.ifs_clm_th_h[IFS_CLM_TH_START_IDX] = rtw89_phy_ccx_us_to_idx(bb, ifs_th_h_us)
    for i in range(1, RTW89_IFS_CLM_NUM):
        env.ifs_clm_th_l[i] = env.ifs_clm_th_h[i - 1] + 1
        ifs_th_h_us *= IFS_CLM_TH_MUL
        env.ifs_clm_th_h[i] = rtw89_phy_ccx_us_to_idx(bb, ifs_th_h_us)
    return True


def rtw89_phy_ifs_clm_set_th_reg(rtwdev: rtw89_dev, bb: rtw89_bb_ctx) -> None:
    env = bb.env_monitor
    ccx = rtwdev.chip.phy_def.ccx

    rtwdev.phy_write32_mask(ccx.ifs_t1_addr, ccx.ifs_t1_th_l_mask, env.ifs_clm_th_l[0])
    rtwdev.phy_write32_mask(ccx.ifs_t2_addr, ccx.ifs_t2_th_l_mask, env.ifs_clm_th_l[1])
    rtwdev.phy_write32_mask(ccx.ifs_t3_addr, ccx.ifs_t3_th_l_mask, env.ifs_clm_th_l[2])
    rtwdev.phy_write32_mask(ccx.ifs_t4_addr, ccx.ifs_t4_th_l_mask, env.ifs_clm_th_l[3])

    rtwdev.phy_write32_mask(ccx.ifs_t1_addr, ccx.ifs_t1_th_h_mask, env.ifs_clm_th_h[0])
    rtwdev.phy_write32_mask(ccx.ifs_t2_addr, ccx.ifs_t2_th_h_mask, env.ifs_clm_th_h[1])
    rtwdev.phy_write32_mask(ccx.ifs_t3_addr, ccx.ifs_t3_th_h_mask, env.ifs_clm_th_h[2])
    rtwdev.phy_write32_mask(ccx.ifs_t4_addr, ccx.ifs_t4_th_h_mask, env.ifs_clm_th_h[3])


def rtw89_phy_ifs_clm_setting_init(rtwdev: rtw89_dev, bb: rtw89_bb_ctx) -> None:
    env = bb.env_monitor
    ccx = rtwdev.chip.phy_def.ccx

    env.ifs_clm_app = RTW89_IFS_CLM_BACKGROUND
    env.ifs_clm_mntr_time = 0

    if rtw89_phy_ifs_clm_th_update_check(bb, RTW89_IFS_CLM_INIT):
        rtw89_phy_ifs_clm_set_th_reg(rtwdev, bb)

    rtwdev.phy_write32_mask(ccx.ifs_cnt_addr, ccx.ifs_collect_en_mask, 1)
    rtwdev.phy_write32_mask(ccx.ifs_t1_addr, ccx.ifs_t1_en_mask, 1)
    rtwdev.phy_write32_mask(ccx.ifs_t2_addr, ccx.ifs_t2_en_mask, 1)
    rtwdev.phy_write32_mask(ccx.ifs_t3_addr, ccx.ifs_t3_en_mask, 1)
    rtwdev.phy_write32_mask(ccx.ifs_t4_addr, ccx.ifs_t4_en_mask, 1)


def rtw89_phy_env_monitor_init(rtwdev: rtw89_dev) -> None:
    bb = rtwdev.bbs[RTW89_PHY_0]
    rtw89_phy_ccx_top_setting_init(rtwdev, bb)
    rtw89_phy_ifs_clm_setting_init(rtwdev, bb)


def rtw89_phy_ccx_get_report(bb: rtw89_bb_ctx, report: int, score: int) -> int:
    """The share of the measured time, out of score."""
    ccx_period = bb.env_monitor.ccx_period
    if not ccx_period:
        return 0
    return min((report * score + (ccx_period >> 1)) // ccx_period, score - 1)


def rtw89_phy_ccx_ms_to_period_unit(time_ms: int) -> tuple[int, int]:
    """Returns period, unit_idx."""
    time_ms = min(time_ms, CCX_MAX_PERIOD)
    quotient = CCX_MAX_PERIOD_UNIT * time_ms // CCX_MAX_PERIOD
    if quotient < 4:
        unit_idx = RTW89_CCX_4_US
    elif quotient < 8:
        unit_idx = RTW89_CCX_8_US
    elif quotient < 16:
        unit_idx = RTW89_CCX_16_US
    else:
        unit_idx = RTW89_CCX_32_US
    return time_ms * MS_TO_4US_RATIO >> unit_idx, unit_idx


def rtw89_phy_ccx_racing_release(bb: rtw89_bb_ctx) -> None:
    bb.env_monitor.ccx_ongoing = False
    bb.env_monitor.ccx_rac_lv = RTW89_RAC_RELEASE
    bb.env_monitor.ifs_clm_app = RTW89_IFS_CLM_BACKGROUND


def rtw89_phy_ccx_racing_ctrl(bb: rtw89_bb_ctx, level: int) -> int:
    env = bb.env_monitor
    if env.ccx_ongoing:
        if level <= env.ccx_rac_lv:
            return -errno.EINVAL
        env.ccx_ongoing = False
    env.ccx_rac_lv = level
    return 0


def rtw89_phy_ccx_trigger(rtwdev: rtw89_dev, bb: rtw89_bb_ctx) -> None:
    """Never for RTW89_PHY_ENV_MON_NHM."""
    ccx = rtwdev.chip.phy_def.ccx
    rtwdev.phy_write32_mask(ccx.ifs_cnt_addr, ccx.ifs_clm_cnt_clear_mask, 0)
    rtwdev.phy_write32_mask(ccx.setting_addr, ccx.measurement_trig_mask, 0)
    rtwdev.phy_write32_mask(ccx.ifs_cnt_addr, ccx.ifs_clm_cnt_clear_mask, 1)
    rtwdev.phy_write32_mask(ccx.setting_addr, ccx.measurement_trig_mask, 1)
    bb.env_monitor.ccx_ongoing = True


def rtw89_phy_ifs_clm_get_result(rtwdev: rtw89_dev, bb: rtw89_bb_ctx) -> None:
    """With rtw89_phy_ifs_clm_get_utility. Keeps only the false alarms, for DIG. Of the others, debugfs shows most, and
    SAR reads the TX share where support_tas is set (sar.c:637); every register is still read, as in the C."""
    ccx = rtwdev.chip.phy_def.ccx
    if not rtwdev.phy_read32_mask(ccx.ifs_total_addr, ccx.ifs_cnt_done_mask):
        return

    for addr in ccx.ifs_clm_tx_cnt_addr, ccx.ifs_clm_tx_cnt_addr, ccx.ifs_clm_cca_addr, ccx.ifs_clm_cca_addr:
        rtwdev.phy_read32(addr)
    ifs_clm_cckfa = rtwdev.phy_read32_mask(ccx.ifs_clm_fa_addr, ccx.ifs_clm_cck_fa_mask)
    ifs_clm_ofdmfa = rtwdev.phy_read32_mask(ccx.ifs_clm_fa_addr, ccx.ifs_clm_ofdm_fa_mask)
    for addr in (ccx.ifs_his_addr, ccx.ifs_his_addr, ccx.ifs_his_addr2, ccx.ifs_his_addr2,
                 ccx.ifs_avg_l_addr, ccx.ifs_avg_l_addr, ccx.ifs_avg_h_addr, ccx.ifs_avg_h_addr,
                 ccx.ifs_cca_l_addr, ccx.ifs_cca_l_addr, ccx.ifs_cca_h_addr, ccx.ifs_cca_h_addr, ccx.ifs_total_addr):
        rtwdev.phy_read32(addr)

    bb.env_monitor.ifs_clm_cck_fa_permil = rtw89_phy_ccx_get_report(bb, ifs_clm_cckfa, PERMIL)
    bb.env_monitor.ifs_clm_ofdm_fa_permil = rtw89_phy_ccx_get_report(bb, ifs_clm_ofdmfa, PERMIL)


def rtw89_phy_edcca_clm_get_result(rtwdev: rtw89_dev) -> None:
    """Keeps nothing: the share only goes to rtw89_phy_edcca_diag, which counts for debugfs."""
    ccx = rtwdev.chip.phy_def.ccx
    if rtwdev.phy_read32_mask(ccx.edcca_clm_rdy, ccx.edcca_clm_rdy_mask):
        rtwdev.phy_read32(ccx.edcca_clm_cnt)


def rtw89_phy_ifs_clm_set(rtwdev: rtw89_dev, bb: rtw89_bb_ctx, mntr_time: int, rac_lv: int, ifs_clm_app: int) -> int:
    env = bb.env_monitor
    ccx = rtwdev.chip.phy_def.ccx
    ret = rtw89_phy_ccx_racing_ctrl(bb, rac_lv)
    if ret:
        return ret

    if mntr_time != env.ifs_clm_mntr_time:
        period, unit_idx = rtw89_phy_ccx_ms_to_period_unit(mntr_time)
        rtwdev.phy_write32_mask(ccx.ifs_cnt_addr, ccx.ifs_clm_period_mask, period)
        rtwdev.phy_write32_mask(ccx.ifs_cnt_addr, ccx.ifs_clm_cnt_unit_mask, unit_idx)
        env.ifs_clm_mntr_time = mntr_time
        env.ccx_period = period & 0xFFFF
        env.ccx_unit_idx = unit_idx

    if rtw89_phy_ifs_clm_th_update_check(bb, ifs_clm_app):
        env.ifs_clm_app = ifs_clm_app
        rtw89_phy_ifs_clm_set_th_reg(rtwdev, bb)
    return 0


def rtw89_phy_env_monitor_track(rtwdev: rtw89_dev) -> None:
    """Reads the measurement that the last call started, then starts the next one, 1.9 s long."""
    bb = rtwdev.bbs[RTW89_PHY_0]
    if bb.env_monitor.ccx_manual_ctrl:
        return
    rtw89_phy_ifs_clm_get_result(rtwdev, bb)
    rtw89_phy_edcca_clm_get_result(rtwdev)

    rtw89_phy_ccx_racing_release(bb)
    if rtw89_phy_ifs_clm_set(rtwdev, bb, 1900, RTW89_RAC_LV_1, RTW89_IFS_CLM_BACKGROUND) == 0:
        rtw89_phy_ccx_trigger(rtwdev, bb)


def rtw89_phy_nhm_setting_init(rtwdev: rtw89_dev) -> None:
    ccx = rtwdev.chip.phy_def.ccx
    rtwdev.phy_write32_set(ccx.nhm_config, ccx.nhm_en_mask)
    rtwdev.phy_write32_set(ccx.nhm_method, ccx.nhm_pwr_method_msk)


def rtw89_phy_get_ie_bitmap_addr(rtwdev: rtw89_dev, ie_page: int) -> int:
    """With rtw89_physts_ie_page_valid's remap (phy.c:7166); rtw89_physts_parsing_init skips the pages it rejects."""
    if ie_page > RTW89_RSVD_9:
        ie_page -= 1
    return rtwdev.chip.phy_def.physt_bmp_start + (ie_page << 2)


def rtw89_physts_get_ie_bitmap(rtwdev: rtw89_dev, ie_page: int) -> int:
    return rtwdev.phy_read32_mask(rtw89_phy_get_ie_bitmap_addr(rtwdev, ie_page), MASKDWORD)


def rtw89_physts_set_ie_bitmap(rtwdev: rtw89_dev, ie_page: int, val: int) -> None:
    val &= B_PHY_STS_BITMAP_MSK_52A
    rtwdev.phy_write32_mask(rtw89_phy_get_ie_bitmap_addr(rtwdev, ie_page), MASKDWORD, val)


def rtw89_physts_parsing_init(rtwdev: rtw89_dev) -> None:
    monitor_mode_mu_ies = 0
    monitor_mode_su_ies = 0
    if rtwdev.conf.flags & IEEE80211_CONF_MONITOR:
        monitor_mode_mu_ies = 1 << RTW89_PHYSTS_IE09_FTR_0 | 1 << RTW89_PHYSTS_IE10_FTR_PLCP_EXT
        monitor_mode_su_ies = 1 << RTW89_PHYSTS_IE09_FTR_0

    # rtw89_physts_enable_fail_report(false)
    physts = rtwdev.chip.phy_def.physts
    rtwdev.phy_write32_set(physts.setting_addr, physts.dis_trigger_fail_mask)
    rtwdev.phy_write32_set(physts.setting_addr, physts.dis_trigger_brk_mask)

    for i in range(RTW89_PHYSTS_BITMAP_NUM):
        if i in (RTW89_RSVD_9, RTW89_EHT_PKT):
            continue

        val = rtw89_physts_get_ie_bitmap(rtwdev, i)
        if i in (RTW89_HE_MU, RTW89_VHT_MU):
            val |= 1 << RTW89_PHYSTS_IE13_DL_MU_DEF
            val |= monitor_mode_mu_ies
        elif i == RTW89_TRIG_BASE_PPDU:
            val |= 1 << RTW89_PHYSTS_IE13_DL_MU_DEF | 1 << RTW89_PHYSTS_IE01_CMN_OFDM
        elif i >= RTW89_CCK_PKT:
            for ie in range(RTW89_PHYSTS_IE04_CMN_EXT_PATH_A, RTW89_PHYSTS_IE07_CMN_EXT_PATH_D + 1):
                val &= ~(1 << ie)

            if i == RTW89_CCK_PKT:
                val |= 1 << RTW89_PHYSTS_IE01_CMN_OFDM
            elif i >= RTW89_HT_PKT:
                val |= 1 << RTW89_PHYSTS_IE20_DBG_OFDM_FD_USER_SEG_0

        if i in (RTW89_HE_PKT, RTW89_VHT_PKT):
            val |= monitor_mode_su_ies

        rtw89_physts_set_ie_bitmap(rtwdev, i, val)


def rtw89_phy_dig_read_gain_table(rtwdev: rtw89_dev, bb: rtw89_bb_ctx, type_: int) -> None:
    dig = bb.dig
    dig_table = rtwdev.chip.dig_table
    if type_ == RTW89_DIG_GAIN_LNA_G:
        gain_arr = dig.lna_gain_g
        gain_base = LNA0_GAIN
        cfg = dig_table.cfg_lna_g
    elif type_ == RTW89_DIG_GAIN_TIA_G:
        gain_arr = dig.tia_gain_g
        gain_base = TIA0_GAIN_G
        cfg = dig_table.cfg_tia_g
    elif type_ == RTW89_DIG_GAIN_LNA_A:
        gain_arr = dig.lna_gain_a
        gain_base = LNA0_GAIN
        cfg = dig_table.cfg_lna_a
    else:
        gain_arr = dig.tia_gain_a
        gain_base = TIA0_GAIN_A
        cfg = dig_table.cfg_tia_a

    for i, reg in enumerate(cfg.table):
        tmp = rtwdev.phy_read32_mask(reg.addr, reg.mask) >> DIG_GAIN_SHIFT
        gain_arr[i] = sign_extend32(tmp, U4_MAX_BIT) + gain_base
        gain_base += DIG_GAIN


def rtw89_phy_dig_update_gain_para(rtwdev: rtw89_dev, bb: rtw89_bb_ctx) -> None:
    if not rtwdev.hal.support_igi:
        return

    tmp = rtwdev.phy_read32_mask(R_PATH0_IB_PKPW, B_PATH0_IB_PKPW_MSK)
    bb.dig.ib_pkpwr = sign_extend32(tmp >> DIG_GAIN_SHIFT, U8_MAX_BIT)
    bb.dig.ib_pbk = rtwdev.phy_read32_mask(R_PATH0_IB_PBK, B_PATH0_IB_PBK_MSK)

    for type_ in range(RTW89_DIG_GAIN_LNA_G, RTW89_DIG_GAIN_MAX):
        rtw89_phy_dig_read_gain_table(rtwdev, bb, type_)


def rtw89_phy_dig_update_para(rtwdev: rtw89_dev, bb: rtw89_bb_ctx) -> None:
    dig = bb.dig
    is_linked = rtwdev.total_sta_assoc > 0
    if rtw89_chan_get(rtwdev, RTW89_CHANCTX_0).band_type == RTW89_BAND_2G:
        dig.lna_gain = dig.lna_gain_g
        dig.tia_gain = dig.tia_gain_g
        dig.fa_th = fa_th_2g if is_linked else fa_th_nolink
        dig.force_gaincode_idx_en = False
        dig.dyn_pd_th_en = True
    else:
        dig.lna_gain = dig.lna_gain_a
        dig.tia_gain = dig.tia_gain_a
        dig.fa_th = fa_th_5g if is_linked else fa_th_nolink
        dig.force_gaincode_idx_en = True
        dig.dyn_pd_th_en = True
    dig.igi_rssi_th = igi_rssi_th


def rtw89_phy_dig_para_reset(bb: rtw89_bb_ctx) -> None:
    dig = bb.dig
    dig.cur_gaincode = rtw89_agc_gaincode_set(LNA_IDX_MAX, TIA_IDX_MAX, RXB_IDX_MAX)
    dig.force_gaincode = rtw89_agc_gaincode_set(LNA_IDX_MAX, TIA_IDX_MAX, RXB_IDX_MAX)

    dig.dyn_igi_max = igi_max_performance_mode
    dig.dyn_igi_min = dynamic_igi_min
    dig.dyn_pd_th_max = dynamic_pd_threshold_max
    dig.pd_low_th_ofst = pd_low_th_offset
    dig.is_linked_pre = False


def rtw89_phy_dig_set_igi_cr(rtwdev: rtw89_dev, set_: rtw89_agc_gaincode_set) -> None:
    """With rtw89_phy_dig_set_lna_idx, _tia_idx and _rxb_idx (phy.c:7593-7624)."""
    if not rtwdev.hal.support_igi:
        return
    dig_regs = rtwdev.chip.dig_regs
    rtwdev.phy_write32_mask(dig_regs.p0_lna_init.addr, dig_regs.p0_lna_init.mask, set_.lna_idx)
    rtwdev.phy_write32_mask(dig_regs.p1_lna_init.addr, dig_regs.p1_lna_init.mask, set_.lna_idx)
    rtwdev.phy_write32_mask(dig_regs.p0_tia_init.addr, dig_regs.p0_tia_init.mask, set_.tia_idx)
    rtwdev.phy_write32_mask(dig_regs.p1_tia_init.addr, dig_regs.p1_tia_init.mask, set_.tia_idx)
    rtwdev.phy_write32_mask(dig_regs.p0_rxb_init.addr, dig_regs.p0_rxb_init.mask, set_.rxb_idx)
    rtwdev.phy_write32_mask(dig_regs.p1_rxb_init.addr, dig_regs.p1_rxb_init.mask, set_.rxb_idx)


def rtw89_phy_dig_sdagc_follow_pagc_config(rtwdev: rtw89_dev, enable: bool) -> None:
    dig_regs = rtwdev.chip.dig_regs
    rtwdev.phy_write32_mask(dig_regs.p0_p20_pagcugc_en.addr, dig_regs.p0_p20_pagcugc_en.mask, enable)
    rtwdev.phy_write32_mask(dig_regs.p0_s20_pagcugc_en.addr, dig_regs.p0_s20_pagcugc_en.mask, enable)
    rtwdev.phy_write32_mask(dig_regs.p1_p20_pagcugc_en.addr, dig_regs.p1_p20_pagcugc_en.mask, enable)
    rtwdev.phy_write32_mask(dig_regs.p1_s20_pagcugc_en.addr, dig_regs.p1_s20_pagcugc_en.mask, enable)


def rtw89_phy_dig_cal_under_region(bb: rtw89_bb_ctx) -> int:
    """Always 20 MHz."""
    return bb.dig.pd_low_th_ofst + PD_TH_SB_FLTR_CMP_VAL + PD_TH_BW20_CMP_VAL


def __rtw89_phy_dig_dyn_pd_th(bb: rtw89_bb_ctx, rssi: int, enable: bool) -> int:
    dig = bb.dig
    under_region = rtw89_phy_dig_cal_under_region(bb)
    dig.dyn_pd_th_max = dig.igi_rssi

    final_rssi = min(rssi, dig.igi_rssi)
    ofdm_cca_th = min(max(final_rssi, PD_TH_MIN_RSSI + under_region), PD_TH_MAX_RSSI + under_region)

    if not enable:
        return 0
    return (ofdm_cca_th - under_region - PD_TH_MIN_RSSI) >> 1


def rtw89_phy_dig_dyn_pd_th(rtwdev: rtw89_dev, bb: rtw89_bb_ctx, rssi: int, enable: bool) -> None:
    """No fixed thresholds: only debugfs sets RTW89_DM_DIG_PD."""
    dig_regs = rtwdev.chip.dig_regs
    pd_val = __rtw89_phy_dig_dyn_pd_th(bb, rssi, enable)
    rtwdev.phy_write32_mask(dig_regs.seg0_pd_reg, dig_regs.pd_lower_bound_mask, pd_val)
    rtwdev.phy_write32_mask(dig_regs.seg0_pd_reg, dig_regs.pd_spatial_reuse_en, enable)

    if not rtwdev.hal.support_cckpd:
        return

    final_rssi = min(rssi, bb.dig.igi_rssi)
    cck_cca_th = max(final_rssi - rtw89_phy_dig_cal_under_region(bb), CCKPD_TH_MIN_RSSI)
    pd_val = cck_cca_th - IGI_RSSI_MAX
    rtwdev.phy_write32_mask(dig_regs.bmode_pd_reg, dig_regs.bmode_cca_rssi_limit_en, enable)
    rtwdev.phy_write32_mask(dig_regs.bmode_pd_lower_bound_reg, dig_regs.bmode_rssi_nocca_low_th_mask, pd_val)


def rtw89_phy_dig_reset(rtwdev: rtw89_dev, bb: rtw89_bb_ctx) -> None:
    bb.dig.bypass_dig = False
    rtw89_phy_dig_para_reset(bb)
    rtw89_phy_dig_set_igi_cr(rtwdev, bb.dig.force_gaincode)
    rtw89_phy_dig_dyn_pd_th(rtwdev, bb, rssi_nolink, False)
    rtw89_phy_dig_sdagc_follow_pagc_config(rtwdev, False)
    rtw89_phy_dig_update_para(rtwdev, bb)


def rtw89_phy_dig_init(rtwdev: rtw89_dev) -> None:
    bb = rtwdev.bbs[RTW89_PHY_0]
    rtw89_phy_dig_update_gain_para(rtwdev, bb)
    rtw89_phy_dig_reset(rtwdev, bb)


def rtw89_phy_dig_gaincode_by_rssi(dig: rtw89_dig_info, rssi: int) -> rtw89_agc_gaincode_set:
    """With rtw89_phy_dig_lna_idx_by_rssi, _tia_idx_by_rssi and _rxb_idx_by_rssi (phy.c:7478-7534)."""
    lna_idx = RTW89_DIG_GAIN_LNA_IDX6 - sum(rssi >= th for th in dig.igi_rssi_th)
    tia_idx = RTW89_DIG_GAIN_TIA_IDX1 if rssi < dig.igi_rssi_th[0] else RTW89_DIG_GAIN_TIA_IDX0
    wb_rssi = rssi + dig.lna_gain[lna_idx] + dig.tia_gain[tia_idx]
    rxb_idx = IB_PBK_BASE + WB_RSSI_BASE + dig.ib_pkpwr - dig.ib_pbk - wb_rssi
    return rtw89_agc_gaincode_set(lna_idx, tia_idx, min(max(rxb_idx, RXB_IDX_MIN), RXB_IDX_MAX))


def rtw89_phy_dig_igi_offset_by_env(bb: rtw89_bb_ctx) -> None:
    dig = bb.dig
    fa_ratio = bb.env_monitor.ifs_clm_cck_fa_permil + bb.env_monitor.ifs_clm_ofdm_fa_permil
    noisy_lv = RTW89_DIG_NOISY_LEVEL0 + sum(fa_ratio >= th for th in dig.fa_th)

    if noisy_lv == RTW89_DIG_NOISY_LEVEL0 and dig.fa_rssi_ofst < 2:
        igi_offset = 0
    else:
        igi_offset = dig.fa_rssi_ofst + noisy_lv * IGI_OFFSET_MUL
    dig.fa_rssi_ofst = min(igi_offset, IGI_OFFSET_MAX)


def rtw89_phy_cal_igi_fa_rssi(bb: rtw89_bb_ctx) -> None:
    """No rtw89_phy_dig_diag: it counts for debugfs."""
    dig = bb.dig
    rtw89_phy_dig_igi_offset_by_env(bb)

    igi_min = max(dig.igi_rssi - IGI_RSSI_MIN, 0)
    dig.dyn_igi_max = min(igi_min + IGI_OFFSET_MAX, igi_max_performance_mode)
    dig.dyn_igi_min = max(igi_min, ABS_IGI_MIN)

    if dig.dyn_igi_max >= dig.dyn_igi_min:
        dig.igi_fa_rssi = min(max(dig.igi_fa_rssi + dig.fa_rssi_ofst, dig.dyn_igi_min), dig.dyn_igi_max)
    else:
        dig.igi_fa_rssi = dig.dyn_igi_max


def rtw89_phy_dig_config_igi(rtwdev: rtw89_dev, bb: rtw89_bb_ctx) -> None:
    dig = bb.dig
    if not rtwdev.hal.support_igi:
        return
    if dig.force_gaincode_idx_en:
        rtw89_phy_dig_set_igi_cr(rtwdev, dig.force_gaincode)
    else:
        dig.cur_gaincode = rtw89_phy_dig_gaincode_by_rssi(dig, dig.igi_fa_rssi)
        rtw89_phy_dig_set_igi_cr(rtwdev, dig.cur_gaincode)


def rtw89_phy_dig(rtwdev: rtw89_dev) -> None:
    """Without a station: igi_rssi is always rssi_nolink, and nothing links or unlinks. pause_dig is set only with
    two channel contexts. bypass_dig: the first run after scan tunes, whose false alarms are from several channels."""
    bb = rtwdev.bbs[RTW89_PHY_0]
    dig = bb.dig
    if dig.bypass_dig:
        dig.bypass_dig = False
        return

    dig.igi_rssi = rssi_nolink      # rtw89_phy_dig_update_rssi_info
    rtw89_phy_cal_igi_fa_rssi(bb)
    rtw89_phy_dig_config_igi(rtwdev, bb)
    rtw89_phy_dig_dyn_pd_th(rtwdev, bb, dig.igi_fa_rssi, dig.dyn_pd_th_en)
    logger.debug("DIG: false alarms CCK %d, OFDM %d per mille, ofst=%d, igi_fa_rssi=%d",
                 bb.env_monitor.ifs_clm_cck_fa_permil, bb.env_monitor.ifs_clm_ofdm_fa_permil, dig.fa_rssi_ofst,
                 dig.igi_fa_rssi)
    rtw89_phy_dig_sdagc_follow_pagc_config(rtwdev, dig.dyn_pd_th_en and dig.igi_fa_rssi > dig.dyn_pd_th_max)


def rtw89_phy_cfo_set_crystal_cap(rtwdev: rtw89_dev, crystal_cap: int, force: bool) -> None:
    """With rtw89_phy_cfo_set_xcap_reg and _get_xcap_reg (phy.c:5039-5064)."""
    cfo = rtwdev.cfo_tracking
    if not force and cfo.crystal_cap == crystal_cap:
        return
    xtal = rtwdev.chip.xtal_info
    rtwdev.write32_mask(xtal.xcap_reg, xtal.sc_xo_mask, crystal_cap)
    rtwdev.write32_mask(xtal.xcap_reg, xtal.sc_xi_mask, crystal_cap)
    sc_xo_val = rtwdev.read32_mask(xtal.xcap_reg, xtal.sc_xo_mask)
    sc_xi_val = rtwdev.read32_mask(xtal.xcap_reg, xtal.sc_xi_mask)
    cfo.crystal_cap = sc_xi_val
    logger.debug("crystal cap: sc_xi=0x%x, sc_xo=0x%x, default 0x%x", sc_xi_val, sc_xo_val, cfo.def_x_cap)


def rtw89_phy_cfo_reset(rtwdev: rtw89_dev) -> None:
    cfo = rtwdev.cfo_tracking
    cfo.def_x_cap = cfo.crystal_cap_default & B_AX_XTAL_SC_MASK
    cfo.is_adjust = False
    if cfo.crystal_cap == cfo.def_x_cap:
        return
    cap = cfo.crystal_cap + (-1 if cfo.crystal_cap > cfo.def_x_cap else 1)
    rtw89_phy_cfo_set_crystal_cap(rtwdev, cap, False)


def rtw89_phy_cfo_track(rtwdev: rtw89_dev) -> None:
    """Without a station, rtw89_phy_cfo_dm only resets: nothing reads the counters of rtw89_phy_cfo_parse,
    which is not ported. No cfo_track_work: it repeats that reset every 250 ms while TX is above 100 Mbps."""
    rtw89_phy_cfo_reset(rtwdev)


def rtw89_dcfo_comp_init(rtwdev: rtw89_dev) -> None:
    """No chip->cfo_hw_comp on the 8852A."""
    cfo = rtwdev.chip.phy_def.cfo
    rtwdev.phy_write32_mask(cfo.comp_seg0, cfo.valid_0_mask, 1)
    rtwdev.phy_write32_mask(cfo.comp, cfo.weighting_mask, 8)
    rtwdev.phy_write32_mask(R_DCFO, B_DCFO, 1)
    rtwdev.write32_clr(R_AX_PWR_UL_CTRL2, B_AX_PWR_UL_CFO_MASK)


def rtw89_phy_cfo_init(rtwdev: rtw89_dev) -> None:
    cfo = rtwdev.cfo_tracking
    cfo.crystal_cap_default = rtwdev.efuse.xtal_cap & B_AX_XTAL_SC_MASK
    cfo.crystal_cap = cfo.crystal_cap_default
    cfo.def_x_cap = cfo.crystal_cap
    cfo.x_cap_ub = min(cfo.def_x_cap + CFO_BOUND, 0x7f)
    cfo.x_cap_lb = max(cfo.def_x_cap - CFO_BOUND, 0x1)
    cfo.is_adjust = False
    cfo.divergence_lock_en = False
    cfo.lock_cnt = 0
    cfo.rtw89_multi_cfo_mode = RTW89_TP_BASED_AVG_MODE
    rtw89_phy_cfo_set_crystal_cap(rtwdev, cfo.crystal_cap_default, True)
    rtw89_dcfo_comp_init(rtwdev)
    cfo.cfo_timer_ms = 2000
    cfo.cfo_trig_by_timer_en = False
    cfo.phy_cfo_trk_cnt = 0
    cfo.phy_cfo_status = RTW89_PHY_DCFO_STATE_NORMAL
    cfo.cfo_ul_ofdma_acc_mode = RTW89_CFO_UL_OFDMA_ACC_ENABLE


def rtw89_phy_edcca_init(rtwdev: rtw89_dev) -> None:
    edcca_regs = rtwdev.chip.edcca_regs
    rtwdev.bbs[RTW89_PHY_0].edcca_bak = rtw89_edcca_bak()
    rtwdev.phy_write32_mask(edcca_regs.tx_collision_t2r_st, edcca_regs.tx_collision_t2r_st_mask, 0x29)


def rtw89_phy_edcca_track(rtwdev: rtw89_dev) -> None:
    """With rtw89_phy_edcca_thre_calc, whose threshold is EDCCA_MAX without a station: only the first call writes. No
    rtw89_phy_edcca_log or rtw89_phy_edcca_diag: debug prints and debugfs."""
    edcca_regs = rtwdev.chip.edcca_regs
    edcca_bak = rtwdev.bbs[RTW89_PHY_0].edcca_bak
    th = EDCCA_MAX
    if th == edcca_bak.th_old:
        return
    edcca_bak.th_old = th
    rtwdev.phy_write32_mask(edcca_regs.edcca_level, edcca_regs.edcca_mask, th)
    rtwdev.phy_write32_mask(edcca_regs.edcca_level, edcca_regs.edcca_p_mask, th)
    rtwdev.phy_write32_mask(edcca_regs.ppdu_level, edcca_regs.ppdu_mask, th)


# class -> func -> handler. Every one is a dummy. RA: per-station rates and a debugfs counter. RFK_LOG, RFK_REPORT:
# calibrations run by the firmware, which the 8852A runs in the driver (rtw8852a_rfk.c). DM: power save, and prints.
rtw89_phy_c2h_handlers: dict[int, dict[int, Callable[[rtw89_dev, bytes, rtw89_fw_c2h_attr], None]]] = {
    RTW89_PHY_C2H_CLASS_RA: dict.fromkeys((
        RTW89_PHY_C2H_FUNC_STS_RPT, RTW89_PHY_C2H_FUNC_TX_HISTORY, RTW89_PHY_C2H_FUNC_ACCELERATE_EN,
    ), rtw89_fw_c2h_dummy_handler),
    RTW89_PHY_C2H_RFK_LOG: dict.fromkeys((
        RTW89_PHY_C2H_RFK_LOG_FUNC_IQK, RTW89_PHY_C2H_RFK_LOG_FUNC_DPK, RTW89_PHY_C2H_RFK_LOG_FUNC_DACK,
        RTW89_PHY_C2H_RFK_LOG_FUNC_RXDCK, RTW89_PHY_C2H_RFK_LOG_FUNC_TSSI, RTW89_PHY_C2H_RFK_LOG_FUNC_TXGAPK,
        RTW89_PHY_C2H_RFK_LOG_FUNC_TAS_PWR, RTW89_PHY_C2H_RFK_LOG_FUNC_TXIQK, RTW89_PHY_C2H_RFK_LOG_FUNC_CIM3K,
    ), rtw89_fw_c2h_dummy_handler),
    RTW89_PHY_C2H_RFK_REPORT: dict.fromkeys((
        RTW89_PHY_C2H_RFK_REPORT_FUNC_STATE, RTW89_PHY_C2H_RFK_REPORT_FUNC_TAS_PWR,
    ), rtw89_fw_c2h_dummy_handler),
    RTW89_PHY_C2H_CLASS_DM: dict.fromkeys((
        RTW89_PHY_C2H_DM_FUNC_LOWRT_RTY, RTW89_PHY_C2H_DM_FUNC_LPS, RTW89_PHY_C2H_DM_FUNC_ENV_MNTR,
        RTW89_PHY_C2H_DM_FUNC_FW_SCAN,
    ), rtw89_fw_c2h_dummy_handler),
}


def rtw89_phy_c2h_chk_atomic(class_: int, func: int) -> bool:
    if class_ == RTW89_PHY_C2H_RFK_LOG:
        return func in (RTW89_PHY_C2H_RFK_LOG_FUNC_IQK, RTW89_PHY_C2H_RFK_LOG_FUNC_DPK,
                        RTW89_PHY_C2H_RFK_LOG_FUNC_DACK, RTW89_PHY_C2H_RFK_LOG_FUNC_RXDCK,
                        RTW89_PHY_C2H_RFK_LOG_FUNC_TSSI, RTW89_PHY_C2H_RFK_LOG_FUNC_TXGAPK,
                        RTW89_PHY_C2H_RFK_LOG_FUNC_TXIQK)
    return class_ == RTW89_PHY_C2H_RFK_REPORT and func == RTW89_PHY_C2H_RFK_REPORT_FUNC_STATE


def rtw89_phy_c2h_handle(rtwdev: rtw89_dev, skb: bytes, attr: rtw89_fw_c2h_attr) -> None:
    handler = rtw89_phy_c2h_handlers.get(attr.class_, {}).get(attr.func)
    if handler is None:
        rtw89_info_once(rtwdev, "PHY c2h class %d func %d not support", attr.class_, attr.func)
        return
    handler(rtwdev, skb, attr)
