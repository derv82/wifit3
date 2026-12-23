"""PHY of the rtw89 driver (phy.c)."""
import itertools
import logging
import math
import struct
import time
from typing import Any, Callable, Optional

from .constants import (
    BYPASS_CR_DATA, B_P0_TSSI_TRK_EN, B_P0_TXPW_RSTB_MANON, B_P1_TSSI_TRK_EN, B_P1_TXPW_RSTB_MANON, B_RSTB_ASYNC_ALL,
    CFO_TRACK_MAX_USER, INV_RF_DATA, PHY_COND_BRANCH_ELIF, PHY_COND_BRANCH_ELSE, PHY_COND_BRANCH_END,
    PHY_COND_BRANCH_IF, PHY_COND_CHECK, PHY_COND_DONT_CARE, PHY_HEADLINE_VALID, RFREG_MASK, RTW89_FW_AFE_ACTION_DELAY,
    RTW89_FW_AFE_ACTION_POLL, RTW89_FW_AFE_ACTION_WRITE, RTW89_FW_AFE_CAT_AFEDIG, RTW89_FW_AFE_CAT_AFEDIG1,
    RTW89_FW_AFE_CAT_BB, RTW89_FW_AFE_CAT_BB1, RTW89_FW_AFE_CAT_MAC, RTW89_FW_AFE_CAT_MAC1, RTW89_FW_AFE_CLASS_CMN,
    RTW89_FW_AFE_CLASS_P0, RTW89_FW_AFE_CLASS_P1, RTW89_H2C_RF_PAGE_NUM, RTW89_H2C_RF_PAGE_SIZE,
    RTW89_PHY_C2H_CLASS_DM, RTW89_PHY_C2H_CLASS_RA, RTW89_PHY_C2H_DM_FUNC_ENV_MNTR, RTW89_PHY_C2H_DM_FUNC_FW_SCAN,
    RTW89_PHY_C2H_DM_FUNC_LOWRT_RTY, RTW89_PHY_C2H_DM_FUNC_LPS, RTW89_PHY_C2H_FUNC_ACCELERATE_EN,
    RTW89_PHY_C2H_FUNC_STS_RPT, RTW89_PHY_C2H_FUNC_TX_HISTORY, RTW89_PHY_C2H_RFK_LOG, RTW89_PHY_C2H_RFK_LOG_FUNC_CIM3K,
    RTW89_PHY_C2H_RFK_LOG_FUNC_DACK, RTW89_PHY_C2H_RFK_LOG_FUNC_DPK, RTW89_PHY_C2H_RFK_LOG_FUNC_IQK,
    RTW89_PHY_C2H_RFK_LOG_FUNC_RXDCK, RTW89_PHY_C2H_RFK_LOG_FUNC_TAS_PWR, RTW89_PHY_C2H_RFK_LOG_FUNC_TSSI,
    RTW89_PHY_C2H_RFK_LOG_FUNC_TXGAPK, RTW89_PHY_C2H_RFK_LOG_FUNC_TXIQK, RTW89_PHY_C2H_RFK_REPORT,
    RTW89_PHY_C2H_RFK_REPORT_FUNC_STATE, RTW89_PHY_C2H_RFK_REPORT_FUNC_TAS_PWR, R_AX_PWR_COEXT_CTRL, R_AX_PWR_UL_CTRL0,
    R_AX_PWR_UL_CTRL2, R_P0_TSSI_TRK, R_P0_TXPW_RSTB, R_P1_TSSI_TRK, R_P1_TXPW_RSTB, R_RSTB_ASYNC,
)
from .firmware import rtw89_fw_c2h_dummy_handler, rtw89_fw_h2c_rf_reg, rtw89_fw_h2c_rf_reg_info
from .mac import rtw89_mac_txpwr_write32
from .state import rtw89_dev, rtw89_fw_c2h_attr, rtw89_info_once, rtw89_phy_table, rtw89_rx_phy_ppdu
from .tables import rtw89_phy_reg3_tbl, rtw8852a_btc_preagc_dis_defs_tbl, rtw8852a_btc_preagc_en_defs_tbl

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


def rtw8852a_bb_reset_all(rtwdev: rtw89_dev) -> None:
    rtwdev.phy_write32_mask(R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 1)
    rtwdev.phy_write32_mask(R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 0)
    rtwdev.phy_write32_mask(R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 1)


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


def rtw89_phy_cfo_parse(rtwdev: rtw89_dev, cfo_val: int, phy_ppdu: rtw89_rx_phy_ppdu) -> None:
    macid = phy_ppdu.mac_id
    if macid >= CFO_TRACK_MAX_USER:
        logger.warning("mac_id %d is out of range", macid)
        return
    rtwdev.cfo_tracking.cfo_tail[macid] += cfo_val
    rtwdev.cfo_tracking.cfo_cnt[macid] += 1
    rtwdev.cfo_tracking.packet_count += 1


def rtw89_phy_write_reg3_tbl(rtwdev: rtw89_dev, tbl: rtw89_phy_reg3_tbl) -> None:
    for reg3 in tbl.reg3:
        rtwdev.phy_write32_mask(reg3.addr, reg3.mask, reg3.data)


def rtw8852a_ctrl_nbtg_bt_tx(rtwdev: rtw89_dev, en: bool) -> None:
    rtw89_phy_write_reg3_tbl(rtwdev, rtw8852a_btc_preagc_en_defs_tbl if en else rtw8852a_btc_preagc_dis_defs_tbl)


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
