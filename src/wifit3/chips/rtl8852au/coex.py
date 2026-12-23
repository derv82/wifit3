"""Coexistence of the rtw89 driver (coex.c)."""
import logging

from .constants import (
    BTC_ACT_NONE, BTC_BTGCTRL_BB_GNT_NOTFOUND, BTC_DEFAULT_SIR_THRES, BTC_MAX_TX_RETRY_DEF, BTC_MAX_TX_TIME_DEF,
    BTC_NCNT_POWER_ON, BTC_PREAGC_NOTFOUND, BTC_RESET_ALL, BTC_RESET_BTINFO, BTC_RESET_BTINFO2, BTC_RESET_CTRL,
    BTC_RESET_CX, BTC_RESET_DM, BTC_RESET_MDINFO, BTC_RSN_NONE, CXTD_OFF, FCXDEF_STEP, RTW89_BTC_BT_DEF_BR_TX_PWR,
    RTW89_BTC_BT_DEF_LE_TX_PWR, RTW89_BTC_DEFAULT_ANISO,
)
from .state import (
    RTW89_FW_SUIT_VER_CODE, rtw89_btc_ant_info, rtw89_btc_bt_info, rtw89_btc_ctrl, rtw89_btc_cx, rtw89_btc_dm,
    rtw89_btc_extsoc_info, rtw89_btc_module, rtw89_btc_wl_tx_limit_para, rtw89_dev,
)
from .tables import rtw89_btc_ver_defs, s_def, t_def

logger = logging.getLogger(__name__)


def rtw89_coex_recognize_ver(rtwdev: rtw89_dev) -> None:
    """The default row (coex.c:362) has chip_id 0 (RTL8852A) and version 0, so a row always matches."""
    suit_ver_code = RTW89_FW_SUIT_VER_CODE(rtwdev.fw.normal)
    rtwdev.btc.ver = next(ver for ver in rtw89_btc_ver_defs if suit_ver_code >= ver.fw_ver_code)
    logger.debug("[BTC] use version def 0x%08x", rtwdev.btc.ver.fw_ver_code)


def _reset_btc_var(rtwdev: rtw89_dev, type: int) -> None:
    """Left out: coex_info_map (debugfs), bt_slot_flood (checked in BT reports), fddr_info and fddt_info (never
    read)."""
    btc = rtwdev.btc
    if type & BTC_RESET_CX:
        btc.cx = rtw89_btc_cx(bt_ext=rtw89_btc_extsoc_info(max_tx_pwr=RTW89_BTC_BT_DEF_LE_TX_PWR,
                                                           ant_iso_to_wl=RTW89_BTC_DEFAULT_ANISO))
    if type & (BTC_RESET_BTINFO | BTC_RESET_BTINFO2):
        bt = rtw89_btc_bt_info(ant_iso_to_wl=RTW89_BTC_DEFAULT_ANISO)
        for link_info in (bt.link_info, bt.link_info_56g):
            link_info.bt_txpwr_desc.br_dbm = RTW89_BTC_BT_DEF_BR_TX_PWR
            link_info.bt_txpwr_desc.le_dbm = RTW89_BTC_BT_DEF_LE_TX_PWR
        if type & BTC_RESET_BTINFO:
            btc.cx.bt0 = bt
        else:       # so BTC_RESET_ALL leaves bt1 zeroed, as in the C
            btc.cx.bt1 = bt
    if type & BTC_RESET_CTRL:
        btc.ctrl = rtw89_btc_ctrl(trace_step=FCXDEF_STEP)
    if type & BTC_RESET_DM:
        btc.dm = rtw89_btc_dm(
            slot=list(s_def), slot_now=list(s_def), tdma=t_def[CXTD_OFF], tdma_now=t_def[CXTD_OFF],
            wl_tx_limit=rtw89_btc_wl_tx_limit_para(tx_time=BTC_MAX_TX_TIME_DEF, tx_retry=BTC_MAX_TX_RETRY_DEF),
            sir_thres=BTC_DEFAULT_SIR_THRES, wl_btg_rx_rb=BTC_BTGCTRL_BB_GNT_NOTFOUND,
            wl_pre_agc_rb=BTC_PREAGC_NOTFOUND)
    if type & BTC_RESET_MDINFO:
        btc.mdinfo = rtw89_btc_module(ant=rtw89_btc_ant_info(isolation=RTW89_BTC_DEFAULT_ANISO))


def rtw89_btc_init(rtwdev: rtw89_dev) -> None:
    _reset_btc_var(rtwdev, BTC_RESET_ALL)
    rtwdev.btc.dm.run_reason = BTC_RSN_NONE
    rtwdev.btc.dm.run_action = BTC_ACT_NONE
    rtwdev.btc.cx.wl.status.init_ok = True


def rtw89_btc_ntfy_poweron(rtwdev: rtw89_dev) -> None:
    rtwdev.btc.dm.cnt_notify[BTC_NCNT_POWER_ON] += 1
