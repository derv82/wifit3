"""Coexistence of the rtw89 driver (coex.c)."""
import errno
import logging

from .constants import (
    BTC_ACT_NONE, BTC_ALL_BT, BTC_ALL_BT_EZL, BTC_ANT_DEDICATED, BTC_ANT_SHARED, BTC_BREAK_PARAM,
    BTC_BTGCTRL_BB_GNT_NOTFOUND, BTC_BT_1ST, BTC_BT_2ND, BTC_BT_ALONE, BTC_BT_BTG, BTC_BT_SS_GROUP, BTC_BT_TX_GROUP,
    BTC_DEFAULT_SIR_THRES, BTC_H2C_MAXLEN, BTC_MAX_TX_RETRY_DEF, BTC_MAX_TX_TIME_DEF, BTC_MODE_BT, BTC_MODE_COTX,
    BTC_MODE_WL, BTC_MODE_WLOFF, BTC_NCNT_INIT_COEX, BTC_NCNT_POWER_ON, BTC_PREAGC_NOTFOUND, BTC_PRI_MASK_BEACON,
    BTC_PRI_MASK_TX_RESP, BTC_RESET_ALL, BTC_RESET_BTINFO, BTC_RESET_BTINFO2, BTC_RESET_CTRL, BTC_RESET_CX,
    BTC_RESET_DM, BTC_RESET_MDINFO, BTC_RF_NUM, BTC_RF_S1, BTC_RSN_NONE, BTC_SWITCH_INTERNAL, BTC_WSCB_ACTIVE,
    BTC_WSCB_BTLOG, BTC_WSCB_CTCODE, BTC_WSCB_ON, BTC_WSCB_RXGAIN, BTC_WSCB_RXGAIN_56G, BTC_WSCB_WLRFK, BTFC_SET,
    B_AX_BT_CNT_RST, B_AX_PTA_WL_PRI_MASK_BCNQ, B_AX_STATIS_BT_EN, B_BTC_PRI_MASK_TX_RESP_V1, CXDRVINFO_CTRL,
    CXDRVINFO_INIT, CXTD_OFF, FCXDEF_STEP, RF_PATH_A, RF_PATH_B, RR_LUTWA, RR_LUTWD0, RR_LUTWE, RR_WLSEL,
    RTW89_BTC_BT_DEF_BR_TX_PWR, RTW89_BTC_BT_DEF_LE_TX_PWR, RTW89_BTC_DEFAULT_ANISO, R_AX_CSR_MODE, R_AX_WL_PRI_MSK,
    R_BTC_BREAK_TABLE, R_BTC_BT_COEX_MSK_TABLE,
)
from .firmware import rtw89_fw_h2c_cxdrv_ctrl, rtw89_fw_h2c_cxdrv_init, rtw89_fw_h2c_raw_with_hdr
from .mac import rtw89_mac_cfg_sb, rtw89_mac_coex_init, rtw89_mac_get_ctrl_path
from .phy import rtw89_write_rf
from .state import (
    rtw89_btc_ant_info, rtw89_btc_bt_info, rtw89_btc_ctrl, rtw89_btc_cx, rtw89_btc_dm,
    rtw89_btc_extsoc_info, rtw89_btc_init_info, rtw89_btc_module, rtw89_btc_wl_tx_limit_para, rtw89_dev,
)
from .tables import s_def, t_def

logger = logging.getLogger(__name__)


def _send_fw_cmd(rtwdev: rtw89_dev, h2c_func: int, param: bytes) -> int:
    """Always sends at once: the 8852A has no BTC_FEAT_H2C_MACRO, so io_oflld_type is BTC_IO_OFLD_NO_SUPPORT, and
    h2c_class is BTFC_SET. Returns 0 if the H2C fails, as the C (coex.c:1107)."""
    wl = rtwdev.btc.cx.wl
    if len(param) > BTC_H2C_MAXLEN or not param:
        logger.debug("[BTC], _send_fw_cmd(): H2C of %d bytes", len(param))
        return -errno.EINVAL
    if not wl.status.init_ok:
        logger.debug("[BTC], _send_fw_cmd(): return by btc not init!!")
        return -errno.EINVAL
    if wl.status.rf_off_pre and wl.status.rf_off:
        logger.debug("[BTC], _send_fw_cmd(): return by wl off!!")
        return -errno.EINVAL
    rtw89_fw_h2c_raw_with_hdr(rtwdev, BTFC_SET, h2c_func, param, False, True)
    return 0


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


def _fw_set_drv_info(rtwdev: rtw89_dev, index: int) -> None:
    """For the versions in rtw89_btc_ver_defs: fcxinit 0, fcxctrl 0 or 1, drvinfo_ver 0."""
    if index == CXDRVINFO_INIT:
        rtw89_fw_h2c_cxdrv_init(rtwdev, index)
    elif index == CXDRVINFO_CTRL:
        rtw89_fw_h2c_cxdrv_ctrl(rtwdev, index)


def _write_scbd(rtwdev: rtw89_dev, bid: int, val: int, state: bool) -> None:
    """Only BTC_BT_1ST has a scoreboard: the 8852A has no BTC_FEAT_DUAL_BT."""
    wl = rtwdev.btc.cx.wl
    if not rtwdev.chip.scbd or bid == BTC_BT_2ND:
        return
    id = BTC_BT_1ST
    if state:
        scbd = wl.scbd[id] | val
    else:
        scbd = wl.scbd[id] & ~val
    if val & (BTC_WSCB_CTCODE | BTC_WSCB_RXGAIN | BTC_WSCB_RXGAIN_56G):
        wl.scbd[id] = scbd
        rtw89_mac_cfg_sb(rtwdev, wl.scbd[id])
    elif val & (BTC_WSCB_ACTIVE | BTC_WSCB_ON | BTC_WSCB_WLRFK) or scbd != wl.scbd[id]:
        wl.scbd[id] = scbd
        wl.scbd_chg[id] = True


def rtw8852a_btc_set_rfe(rtwdev: rtw89_dev) -> None:
    md = rtwdev.btc.mdinfo
    dm = rtwdev.btc.dm
    md.rfe_type = rtwdev.efuse.rfe_type
    md.kt_ver = rtwdev.hal.cv
    md.bt_solo = 0
    md.bt0_sw_type = BTC_SWITCH_INTERNAL
    if md.rfe_type > 0:
        md.ant.num = 2 if md.rfe_type % 2 else 3
    else:
        md.ant.num = 2
    md.ant.diversity = 0
    md.ant.isolation = 10

    dm.ant_xmap = [[0] * BTC_ALL_BT_EZL for _ in range(BTC_RF_NUM)]
    if md.ant.num == 3:
        md.ant.type = BTC_ANT_DEDICATED
        md.bt0_pos = BTC_BT_ALONE
    else:
        md.ant.type = BTC_ANT_SHARED
        md.bt0_pos = BTC_BT_BTG
        dm.ant_xmap[BTC_RF_S1][BTC_BT_1ST] = 1
    rtwdev.btc.btg_pos = md.ant.btg_pos
    rtwdev.btc.ant_type = md.ant.type


def rtw8852a_set_trx_mask(rtwdev: rtw89_dev, path: int, group: int, val: int) -> None:
    rtw89_write_rf(rtwdev, path, RR_LUTWE, 0xFFFFF, 0x20000)
    rtw89_write_rf(rtwdev, path, RR_LUTWA, 0xFFFFF, group)
    rtw89_write_rf(rtwdev, path, RR_LUTWD0, 0xFFFFF, val)
    rtw89_write_rf(rtwdev, path, RR_LUTWE, 0xFFFFF, 0x0)


def rtw8852a_btc_init_cfg(rtwdev: rtw89_dev) -> None:
    rtw89_mac_coex_init(rtwdev)

    rtw8852a_btc_set_wl_pri(rtwdev, BTC_PRI_MASK_TX_RESP, True)
    rtw8852a_btc_set_wl_pri(rtwdev, BTC_PRI_MASK_BEACON, True)

    rtw89_write_rf(rtwdev, RF_PATH_A, RR_WLSEL, 0xFFFFF, 0x0)
    rtw89_write_rf(rtwdev, RF_PATH_B, RR_WLSEL, 0xFFFFF, 0x0)

    if rtwdev.btc.ant_type == BTC_ANT_SHARED:
        rtw8852a_set_trx_mask(rtwdev, RF_PATH_A, BTC_BT_SS_GROUP, 0x5FF)
        rtw8852a_set_trx_mask(rtwdev, RF_PATH_B, BTC_BT_SS_GROUP, 0x5FF)
        rtw8852a_set_trx_mask(rtwdev, RF_PATH_A, BTC_BT_TX_GROUP, 0x5FF)
    else:
        rtw8852a_set_trx_mask(rtwdev, RF_PATH_A, BTC_BT_SS_GROUP, 0x5DF)
        rtw8852a_set_trx_mask(rtwdev, RF_PATH_B, BTC_BT_SS_GROUP, 0x5DF)

    rtwdev.write32(R_BTC_BREAK_TABLE, BTC_BREAK_PARAM)
    rtwdev.write32_set(R_AX_CSR_MODE, B_AX_BT_CNT_RST | B_AX_STATIS_BT_EN)


def rtw8852a_btc_set_wl_pri(rtwdev: rtw89_dev, map: int, state: bool) -> None:
    if map == BTC_PRI_MASK_TX_RESP:
        reg, bitmap = R_BTC_BT_COEX_MSK_TABLE, B_BTC_PRI_MASK_TX_RESP_V1
    elif map == BTC_PRI_MASK_BEACON:
        reg, bitmap = R_AX_WL_PRI_MSK, B_AX_PTA_WL_PRI_MASK_BCNQ
    else:
        return
    if state:
        rtwdev.write32_set(reg, bitmap)
    else:
        rtwdev.write32_clr(reg, bitmap)


def rtw89_btc_init(rtwdev: rtw89_dev) -> None:
    _reset_btc_var(rtwdev, BTC_RESET_ALL)
    rtwdev.btc.dm.run_reason = BTC_RSN_NONE
    rtwdev.btc.dm.run_action = BTC_ACT_NONE
    rtwdev.btc.cx.wl.status.init_ok = True


def rtw89_btc_ntfy_poweron(rtwdev: rtw89_dev) -> None:
    rtwdev.btc.dm.cnt_notify[BTC_NCNT_POWER_ON] += 1


def _set_init_info(rtwdev: rtw89_dev) -> None:
    """TODO: coex.c:9440-9445 is unported."""
    btc = rtwdev.btc
    btc.dm.init_info = rtw89_btc_init_info(
        wl_init_ok=btc.cx.wl.status.init_ok, dbcc_en=rtwdev.dbcc_en, cx_other=btc.cx.bt_ext.func_type,
        bt_only=btc.dm.bt_only, wl_only=btc.dm.wl_only, wl_guard_ch=rtwdev.chip.afh_guard_ch, module=btc.mdinfo)
    _fw_set_drv_info(rtwdev, CXDRVINFO_INIT)
    _fw_set_drv_info(rtwdev, CXDRVINFO_CTRL)


def rtw89_btc_ntfy_init(rtwdev: rtw89_dev, mode: int) -> None:
    """TODO: coex.c:9500-9506 is unported."""
    btc = rtwdev.btc
    wl = btc.cx.wl
    wl.coex_mode = mode
    btc.dm.cnt_notify[BTC_NCNT_INIT_COEX] += 1
    btc.dm.wl_only = mode == BTC_MODE_WL
    btc.dm.bt_only = mode == BTC_MODE_BT
    wl.status.rf_off = mode == BTC_MODE_WLOFF
    btc.ctrl.always_freerun = mode == BTC_MODE_COTX

    if not wl.status.init_ok:
        logger.debug("[BTC], rtw89_btc_ntfy_init(): return for WL init fail!!")
        return

    btc.cx.bt0.enable.now = True
    btc.cx.bt0.run_patch_code = True

    rtw8852a_btc_set_rfe(rtwdev)
    rtw8852a_btc_init_cfg(rtwdev)

    _write_scbd(rtwdev, BTC_ALL_BT, BTC_WSCB_ACTIVE | BTC_WSCB_ON | BTC_WSCB_BTLOG, True)

    if rtw89_mac_get_ctrl_path(rtwdev):
        logger.debug("[BTC], rtw89_btc_ntfy_init(): PTA owner warning!!")

    _set_init_info(rtwdev)
