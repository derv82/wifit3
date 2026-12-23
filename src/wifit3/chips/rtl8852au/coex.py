"""Coexistence of the rtw89 driver (coex.c)."""
import errno
import logging
import struct

from .constants import (
    BTC_ACT_NONE, BTC_ALL_BT, BTC_ALL_BT_EZL, BTC_ANT_DEDICATED, BTC_ANT_FREERUN, BTC_ANT_SHARED, BTC_ANT_WINIT,
    BTC_ANT_WOFF, BTC_ANT_WONLY, BTC_BREAK_PARAM, BTC_BTGCTRL_BB_GNT_NOTFOUND, BTC_BT_1ST, BTC_BT_2ND, BTC_BT_ALONE,
    BTC_BT_BTG, BTC_BT_SS_GROUP, BTC_BT_TX_GROUP, BTC_CTRL_BY_BT, BTC_CTRL_BY_WL, BTC_DEFAULT_SIR_THRES, BTC_GNT_HW,
    BTC_GNT_SW_HI, BTC_GNT_SW_LO, BTC_H2C_MAXLEN, BTC_MAX_TX_RETRY_DEF, BTC_MAX_TX_TIME_DEF, BTC_MODE_BT, BTC_MODE_COTX,
    BTC_MODE_WL, BTC_MODE_WLOFF, BTC_NCNT_INIT_COEX, BTC_NCNT_POWER_ON, BTC_PHY_0, BTC_PHY_ALL, BTC_PLT_GNT_WL,
    BTC_PREAGC_NOTFOUND, BTC_PRI_MASK_BEACON, BTC_PRI_MASK_TX_RESP, BTC_RESET_ALL, BTC_RESET_BTINFO, BTC_RESET_BTINFO2,
    BTC_RESET_CTRL, BTC_RESET_CX, BTC_RESET_DM, BTC_RESET_MDINFO, BTC_RF_NUM, BTC_RF_S1, BTC_RSN_NONE,
    BTC_RSN_NTFY_INIT, BTC_RSN_NTFY_POWEROFF, BTC_RSN_NTFY_RADIO_STATE, BTC_RSN_NTFY_WL_RFK, BTC_SWITCH_INTERNAL,
    BTC_WRFK_STOP, BTC_WSCB_ACTIVE, BTC_WSCB_BTLOG, BTC_WSCB_CTCODE, BTC_WSCB_ON, BTC_WSCB_RXGAIN, BTC_WSCB_RXGAIN_56G,
    BTC_WSCB_WLRFK, BTFC_SET, BTF_SET_SLOT_TABLE_VER, B_AX_BT_CNT_RST, B_AX_PTA_WL_PRI_MASK_BCNQ, B_AX_STATIS_BT_EN,
    B_BTC_PRI_MASK_TX_RESP_V1, CXDRVINFO_CTRL, CXDRVINFO_INIT, CXMREG_MAX, CXST_MAX, CXTD_OFF, FCXDEF_STEP, RF_PATH_A,
    RF_PATH_B, RR_LUTWA, RR_LUTWD0, RR_LUTWE, RR_WLSEL, RTW89_BTC_BT_DEF_BR_TX_PWR, RTW89_BTC_BT_DEF_LE_TX_PWR,
    RTW89_BTC_DEFAULT_ANISO, RTW89_MAC_0, R_AX_CSR_MODE, R_AX_WL_PRI_MSK, R_BTC_BREAK_TABLE, R_BTC_BT_COEX_MSK_TABLE,
    SET_MREG_TABLE, SET_SLOT_TABLE,
)
from .firmware import rtw89_fw_h2c_cxdrv_ctrl, rtw89_fw_h2c_cxdrv_init, rtw89_fw_h2c_raw_with_hdr
from .mac import (
    rtw89_mac_ax_gnt, rtw89_mac_cfg_ctrl_path, rtw89_mac_cfg_gnt, rtw89_mac_cfg_plt_ax, rtw89_mac_cfg_sb,
    rtw89_mac_coex_init, rtw89_mac_get_ctrl_path,
)
from .phy import rtw89_write_rf
from .state import (
    rtw89_btc_ant_info, rtw89_btc_bind_info, rtw89_btc_bt_info, rtw89_btc_ctrl, rtw89_btc_cx, rtw89_btc_dm,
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


def rtw89_btc_fw_set_slots(rtwdev: rtw89_dev) -> None:
    """struct rtw89_btc_btf_set_slot_table: fcxslots is 1 in every rtw89_btc_ver_defs row of the 8852A."""
    tbls = b"".join(struct.pack("<HIH", *slot) for slot in rtwdev.btc.dm.slot)
    _send_fw_cmd(rtwdev, SET_SLOT_TABLE, bytes((BTF_SET_SLOT_TABLE_VER, CXST_MAX)) + tbls)


def btc_fw_set_monreg(rtwdev: rtw89_dev) -> None:
    """struct rtw89_btc_btf_set_mon_reg_v1: fcxmreg is 1 in every rtw89_btc_ver_defs row of the 8852A."""
    n = rtwdev.chip.mon_reg_num
    if n > CXMREG_MAX:
        logger.debug("[BTC], btc_fw_set_monreg(): mon reg count %d > %d", n, CXMREG_MAX)
        return
    regs = b"".join(struct.pack("<HHI", *reg) for reg in rtwdev.chip.mon_reg)
    _send_fw_cmd(rtwdev, SET_MREG_TABLE, bytes((rtwdev.btc.ver.fcxmreg, n)) + regs)


def _set_gnt(rtwdev: rtw89_dev, wl_state: int, bt_state: int) -> None:
    """Both PHYs alike: only DBCC sets them apart. No wlact_state: the 8852A has no BTC_FEAT_WLAN_ACT_MUX."""
    gnt = rtw89_mac_ax_gnt(gnt_bt_sw_en=bt_state != BTC_GNT_HW, gnt_bt=bt_state == BTC_GNT_SW_HI,
                           gnt_wl_sw_en=wl_state != BTC_GNT_HW, gnt_wl=wl_state == BTC_GNT_SW_HI)
    rtw89_mac_cfg_gnt(rtwdev, (gnt, gnt))


def _set_bt_plut(rtwdev: rtw89_dev, phy_map: int, tx_val: int, rx_val: int) -> None:
    if phy_map & BTC_PHY_0:
        rtw89_mac_cfg_plt_ax(rtwdev, tx_val, rx_val)


def _set_ant(rtwdev: rtw89_dev, force_exec: bool, phy_map: int, type: int) -> None:
    """No BTC_ANT_WPOWERON: nothing in the C passes it. No BTC_ANT_FDD: only for a link on 5 GHz (coex.c:6478). No
    wl_btg_rx == 2 check: only a dual-band link sets that (coex.c:6550). TODO: BTC_ANT_WRFK and BTC_ANT_WRFK2
    (coex.c:6032-6041) are unported."""
    dm = rtwdev.btc.dm
    bt0 = rtwdev.btc.cx.bt0
    if dm.run_reason in (BTC_RSN_NTFY_POWEROFF, BTC_RSN_NTFY_RADIO_STATE):
        force_exec = True
    ant_path_type = (phy_map << 8) + type       # rtw89_get_antpath_type
    if not force_exec and ant_path_type == dm.set_ant_path:
        logger.debug("[BTC], _set_ant(): return by no change!!")
        return
    if dm.run_reason != BTC_RSN_NTFY_WL_RFK and rtwdev.btc.cx.wl.rfk_info.state != BTC_WRFK_STOP:
        logger.debug("[BTC], _set_ant(): return by wl rfk!!")
        return
    dm.set_ant_path = ant_path_type

    cx_ctrl = BTC_CTRL_BY_WL
    if type == BTC_ANT_WINIT:
        # To avoid BT MP driver case (bt_enable but no mailbox)
        if bt0.enable.now and bt0.run_patch_code:
            _set_gnt(rtwdev, BTC_GNT_SW_LO, BTC_GNT_SW_HI)
        else:
            _set_gnt(rtwdev, BTC_GNT_SW_HI, BTC_GNT_SW_LO)
    elif type == BTC_ANT_WONLY:
        _set_gnt(rtwdev, BTC_GNT_SW_HI, BTC_GNT_SW_LO)
    elif type == BTC_ANT_WOFF:
        cx_ctrl = BTC_CTRL_BY_BT
        _set_gnt(rtwdev, BTC_GNT_SW_LO, BTC_GNT_SW_HI)
    elif type == BTC_ANT_FREERUN:
        _set_gnt(rtwdev, BTC_GNT_SW_HI, BTC_GNT_SW_HI)
    else:       # BTC_ANT_PTA
        _set_gnt(rtwdev, BTC_GNT_HW, BTC_GNT_HW)

    rtw89_mac_cfg_ctrl_path(rtwdev, cx_ctrl == BTC_CTRL_BY_WL)
    _set_bt_plut(rtwdev, phy_map, BTC_PLT_GNT_WL, BTC_PLT_GNT_WL)


def _action_wl_only(rtwdev: rtw89_dev) -> None:
    _set_ant(rtwdev, True, BTC_PHY_ALL, BTC_ANT_WONLY)


def _action_wl_init(rtwdev: rtw89_dev) -> None:
    _set_ant(rtwdev, True, BTC_PHY_ALL, BTC_ANT_WINIT)


def _action_wl_off(rtwdev: rtw89_dev) -> None:
    """No BTC_ANT_PTA: that is for power save and Bluetooth's test mode."""
    _set_ant(rtwdev, False, BTC_PHY_ALL, BTC_ANT_WOFF)


def _action_freerun(rtwdev: rtw89_dev) -> None:
    _set_ant(rtwdev, True, BTC_PHY_ALL, BTC_ANT_FREERUN)


def _action_bt_off(rtwdev: rtw89_dev) -> None:
    _set_ant(rtwdev, True, BTC_PHY_ALL, BTC_ANT_WONLY)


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


def _set_coex_binding(rtwdev: rtw89_dev) -> None:
    """What the C ends up with while no Bluetooth report has set a BT rf_band_map: no band overlaps, so _set_bind_info
    takes its last branch (coex.c:8714), out_of_band is 1, and tdd_en and fdd_en are 0."""
    dm = rtwdev.btc.dm
    link_mode = rtwdev.btc.cx.wl.role_info.link_mode[RTW89_MAC_0]
    dm.tdd_bind = rtw89_btc_bind_info(wl_hwb_sel=1 << RTW89_MAC_0, wl_link_mode=link_mode)
    dm.fdd_bind = rtw89_btc_bind_info(wl_hwb_sel=1 << RTW89_MAC_0, wl_link_mode=link_mode)


def _run_coex(rtwdev: rtw89_dev, reason: int) -> None:
    """No arms for Bluetooth's test mode, its profiles or a WiFi scan. TODO: the scoreboard read (coex.c:9199), the RFK
    and link mode arms (coex.c:9242-9361), the actions' _set_policy (coex.c:5041) and _action_common (coex.c:7141) are
    unported."""
    btc = rtwdev.btc
    dm = btc.dm
    wl = btc.cx.wl
    dm.run_reason = reason

    if not wl.status.init_ok:
        logger.debug("[BTC], _run_coex(): return for WL init fail!!")
        return

    if wl.status.rf_off_pre == wl.status.rf_off:
        if reason in (BTC_RSN_NTFY_POWEROFF, BTC_RSN_NTFY_RADIO_STATE):
            logger.debug("[BTC], _run_coex(): return for WL rf off state no change!!")
            return
        if wl.status.rf_off:
            logger.debug("[BTC], _run_coex(): return for WL rf off state!!")
            return

    _set_coex_binding(rtwdev)

    if btc.ctrl.always_freerun:
        _action_freerun(rtwdev)
    elif dm.wl_only:
        _action_wl_only(rtwdev)
    elif wl.status.rf_off or dm.bt_only:
        _action_wl_off(rtwdev)
    elif reason == BTC_RSN_NTFY_INIT:
        _action_wl_init(rtwdev)
    elif not btc.cx.bt0.enable.now and not btc.cx.bt_ext.func_type:
        _action_bt_off(rtwdev)


def rtw89_btc_init(rtwdev: rtw89_dev) -> None:
    _reset_btc_var(rtwdev, BTC_RESET_ALL)
    rtwdev.btc.dm.run_reason = BTC_RSN_NONE
    rtwdev.btc.dm.run_action = BTC_ACT_NONE
    rtwdev.btc.cx.wl.status.init_ok = True


def rtw89_btc_ntfy_poweron(rtwdev: rtw89_dev) -> None:
    rtwdev.btc.dm.cnt_notify[BTC_NCNT_POWER_ON] += 1


def _set_init_info(rtwdev: rtw89_dev) -> None:
    """No _set_ext_interface: it returns at once for the 8852A's fcxgpiodbg 1. No _set_wl_tx_power, here or in
    rtw89_btc_ntfy_init: every caller passes RTW89_PHY_0, which is 0, as its phy_map bitmap, so it returns at
    coex.c:4110. No _update_sdm_map: its sit_xmap only counts where WiFi and Bluetooth bands overlap."""
    btc = rtwdev.btc
    btc.dm.init_info = rtw89_btc_init_info(
        wl_init_ok=btc.cx.wl.status.init_ok, dbcc_en=rtwdev.dbcc_en, cx_other=btc.cx.bt_ext.func_type,
        bt_only=btc.dm.bt_only, wl_only=btc.dm.wl_only, wl_guard_ch=rtwdev.chip.afh_guard_ch, module=btc.mdinfo)
    _fw_set_drv_info(rtwdev, CXDRVINFO_INIT)
    _fw_set_drv_info(rtwdev, CXDRVINFO_CTRL)
    rtw89_btc_fw_set_slots(rtwdev)
    btc_fw_set_monreg(rtwdev)


def rtw89_btc_ntfy_init(rtwdev: rtw89_dev, mode: int) -> None:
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
    btc_fw_set_monreg(rtwdev)
    rtw89_btc_fw_set_slots(rtwdev)
    _fw_set_drv_info(rtwdev, CXDRVINFO_INIT)
    _fw_set_drv_info(rtwdev, CXDRVINFO_CTRL)

    _run_coex(rtwdev, BTC_RSN_NTFY_INIT)
