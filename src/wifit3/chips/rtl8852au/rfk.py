"""RF calibrations of the RTL8852A (rtw8852a_rfk.c). Left out everywhere, because AX chips have no DBCC (core.c:7095):
phy_idx and chanctx_idx, always 0, and _kpath, always RF_AB. The ONESHOT coex notifies: see rtw89_btc_ntfy_wl_rfk."""
import logging
import time

from .bitfield import sign_extend32, u32_get_bits
from .coex import rtw89_btc_ntfy_wl_rfk
from .constants import (
    BTC_WRFK_START, BTC_WRFK_STOP, B_ANAPAR_ADCCLK, B_ANAPAR_CRXBB, B_ANAPAR_FLTRST, B_ANAPAR_PW15_H, B_P0_NRBW_DBG,
    B_P0_RXCK_ON, B_P0_RXCK_VAL, B_P1_DBGMOD_ON, B_S0_ADDCK_I, B_S0_ADDCK_Q, B_S0_DACKI2_K, B_S0_DACKI7_K,
    B_S0_DACKI8_K, B_S0_DACKI_AR, B_S0_DACKI_EN, B_S0_DACKQ2_K, B_S0_DACKQ7_K, B_S0_DACKQ8_K, B_S0_DACKQ_AR,
    B_S0_DACKQ_EN, B_S0_RXDC2_AVG, B_S0_RXDC2_MEN, B_S0_RXDC2_Q2, B_S0_RXDC2_SEL, B_S0_RXDC_I, B_S0_RXDC_Q,
    B_S1_ADDCK_I, B_S1_ADDCK_Q, B_S1_DACKI2_K, B_S1_DACKI8_K, B_S1_DACKI_AR, B_S1_DACKI_EN, B_S1_DACKI_K, B_S1_DACKQ2_K,
    B_S1_DACKQ7_K, B_S1_DACKQ8_K, B_S1_DACKQ_AR, B_S1_DACKQ_EN, B_S1_RXDC2_EN, B_S1_RXDC2_Q2, B_S1_RXDC2_SEL,
    B_S1_RXDC_I, B_S1_RXDC_Q, MASKDWORD, RFREG_MASK, RF_PATH_A, RF_PATH_B, RF_PATH_NUM_8852A, RR_DCK, RR_DCK1,
    RR_DCK1_SEL, RR_DCK2, RR_DCK2_CYCLE, RR_DCK_FINE, RR_DCK_LV, RR_MOD, RR_MODOPT, RR_MOD_MASK, RR_MOD_V_RX, RR_RCKC,
    RR_RCKC_CA, RR_RCKO, RR_RCKO_OFF, RR_RCKS, RR_RFC, RR_RFC_CKEN, RR_RSV1, RR_RSV1_RST, RTW89_DACK_IDX_NR,
    RTW89_DACK_MSBK_NR, R_ANAPAR, R_ANAPAR_PW15, R_DBG32_D, R_P0_NRBW, R_P0_RXCK, R_P1_DBGMOD, R_S0_ADDCK, R_S0_DACKI,
    R_S0_DACKI2, R_S0_DACKI7, R_S0_DACKI8, R_S0_DACKQ, R_S0_DACKQ2, R_S0_DACKQ7, R_S0_DACKQ8, R_S0_RXDC, R_S0_RXDC2,
    R_S1_ADDCK, R_S1_DACKI, R_S1_DACKI2, R_S1_DACKI7, R_S1_DACKI8, R_S1_DACKQ, R_S1_DACKQ2, R_S1_DACKQ7, R_S1_DACKQ8,
    R_S1_RXDC, R_S1_RXDC2,
)
from .iopoll import read_poll_timeout_atomic
from .mac import rtw89_mac_resume_sch_tx, rtw89_mac_stop_sch_tx
from .phy import rtw89_read_rf, rtw89_rfk_parser, rtw89_write_rf
from .rfk_tables import (
    rtw8852a_rfk_addck_reset_defs_a, rtw8852a_rfk_addck_reset_defs_b, rtw8852a_rfk_addck_restore_defs_a,
    rtw8852a_rfk_addck_restore_defs_b, rtw8852a_rfk_addck_trigger_defs_a, rtw8852a_rfk_addck_trigger_defs_b,
    rtw8852a_rfk_afe_init_defs, rtw8852a_rfk_check_addc_defs_a, rtw8852a_rfk_check_addc_defs_b,
    rtw8852a_rfk_check_dadc_defs_f_a, rtw8852a_rfk_check_dadc_defs_f_b, rtw8852a_rfk_check_dadc_defs_r_a,
    rtw8852a_rfk_check_dadc_defs_r_b, rtw8852a_rfk_dack_defs_f_a, rtw8852a_rfk_dack_defs_f_b,
    rtw8852a_rfk_dack_defs_m_a, rtw8852a_rfk_dack_defs_m_b, rtw8852a_rfk_dack_defs_r_a, rtw8852a_rfk_dack_defs_r_b,
    rtw8852a_rfk_dack_reload_defs_a, rtw8852a_rfk_dack_reload_defs_b,
)
from .state import rtw89_dev

logger = logging.getLogger(__name__)

ADDC_T_AVG = 100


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


def rtw8852a_rck(rtwdev: rtw89_dev) -> None:
    for path in range(RF_PATH_NUM_8852A):
        _rck(rtwdev, path)


def rtw8852a_dack(rtwdev: rtw89_dev) -> None:
    rtw89_btc_ntfy_wl_rfk(rtwdev, BTC_WRFK_START)
    _dac_cal(rtwdev)
    rtw89_btc_ntfy_wl_rfk(rtwdev, BTC_WRFK_STOP)


def rtw8852a_rx_dck(rtwdev: rtw89_dev, is_afe: bool) -> None:
    rtw89_btc_ntfy_wl_rfk(rtwdev, BTC_WRFK_START)
    _, tx_en = rtw89_mac_stop_sch_tx(rtwdev)
    _wait_rx_mode(rtwdev)

    _rx_dck(rtwdev, is_afe)

    rtw89_mac_resume_sch_tx(rtwdev, tx_en)
    rtw89_btc_ntfy_wl_rfk(rtwdev, BTC_WRFK_STOP)


def rtw8852a_rfk_init(rtwdev: rtw89_dev) -> None:
    """rtw8852a.c:1486."""
    rtwdev.is_tssi_mode[RF_PATH_A] = False
    rtwdev.is_tssi_mode[RF_PATH_B] = False

    rtw8852a_rck(rtwdev)
    rtw8852a_dack(rtwdev)
    rtw8852a_rx_dck(rtwdev, True)


def rtw8852a_tssi_scan(rtwdev: rtw89_dev) -> None:
    """With rtw8852a_rfk_band_changed (rtw8852a.c:1514)."""
    if not rtwdev.is_tssi_mode[RF_PATH_A]:
        return
    if not rtwdev.is_tssi_mode[RF_PATH_B]:
        return
    raise NotImplementedError("rtw8852a_rfk.c:3749-3759, the rest of rtw8852a_tssi_scan, is unported")


def rtw8852a_rfk_channel(rtwdev: rtw89_dev) -> None:
    """rtw8852a.c:1496. Left out, because without Bluetooth they change nothing: rtw89_btc_ntfy_conn_rfk, whose con_rfk
    only a WiFi scan or link checks, and rtw89_btc_ntfy_preserve_bt_time, which waits only for A2DP."""
    rtw8852a_rx_dck(rtwdev, True)
    raise NotImplementedError("rtw8852a.c:1505-1509, rtw8852a_iqk, rtw8852a_tssi and rtw8852a_dpk, is unported")
