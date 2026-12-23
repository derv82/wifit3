"""Coexistence of the rtw89 driver (coex.c)."""
import errno
import logging
import struct

from .chan import rtw89_chan_get
from .constants import (
    BTC_ACT_BT_OFF, BTC_ACT_FREERUN, BTC_ACT_NONE, BTC_ACT_WL_INIT, BTC_ACT_WL_NC, BTC_ACT_WL_OFF, BTC_ACT_WL_ONLY,
    BTC_ACT_WL_RFK, BTC_ALL_BT, BTC_ALL_BT_EZL, BTC_ANT_DEDICATED, BTC_ANT_FREERUN, BTC_ANT_SHARED, BTC_ANT_W2G,
    BTC_ANT_WINIT, BTC_ANT_WOFF, BTC_ANT_WONLY, BTC_ANT_WRFK, BTC_ANT_WRFK2, BTC_BREAK_PARAM, BTC_BSCB_ON,
    BTC_BSCB_PATCH_CODE, BTC_BTGCTRL_BB_GNT_NOTFOUND, BTC_BT_1ST, BTC_BT_2ND, BTC_BT_ALONE, BTC_BT_BTG, BTC_BT_SS_GROUP,
    BTC_BT_TX_GROUP, BTC_CTRL_BY_BT, BTC_CTRL_BY_WL, BTC_CXP_OFF_BT, BTC_CXP_OFF_EQ0, BTC_CXP_OFF_WL, BTC_CXP_OFF_WL2,
    BTC_DEFAULT_SIR_THRES, BTC_GNT_HW, BTC_GNT_SW_HI, BTC_GNT_SW_LO, BTC_H2C_MAXLEN, BTC_MAX_TX_RETRY_DEF,
    BTC_MAX_TX_TIME_DEF, BTC_MODE_BT, BTC_MODE_COTX, BTC_MODE_NORMAL, BTC_MODE_WL, BTC_MODE_WLOFF, BTC_NCNT_INIT_COEX,
    BTC_NCNT_POWER_OFF, BTC_NCNT_POWER_ON, BTC_NCNT_RADIO_STATE, BTC_NCNT_ROLE_INFO, BTC_NCNT_SWITCH_BAND,
    BTC_NCNT_WL_RFK, BTC_PHY_0, BTC_PHY_ALL, BTC_PLT_GNT_WL, BTC_PREAGC_NOTFOUND, BTC_PRI_MASK_BEACON,
    BTC_PRI_MASK_TX_RESP, BTC_RESET_ALL, BTC_RESET_BTINFO, BTC_RESET_BTINFO2, BTC_RESET_CTRL, BTC_RESET_CX,
    BTC_RESET_DM, BTC_RESET_MDINFO, BTC_RFCTRL_WL_OFF, BTC_RF_NUM, BTC_RF_S1, BTC_RPT_HDR_SIZE, BTC_RPT_TYPE_CTRL,
    BTC_RSN_NONE, BTC_RSN_NTFY_INIT, BTC_RSN_NTFY_POWEROFF, BTC_RSN_NTFY_RADIO_STATE, BTC_RSN_NTFY_SWBAND,
    BTC_RSN_NTFY_WL_RFK, BTC_SWITCH_INTERNAL, BTC_WRFK_START, BTC_WRFK_STOP, BTC_WSCB_ACTIVE, BTC_WSCB_ALL,
    BTC_WSCB_BTLOG, BTC_WSCB_CTCODE, BTC_WSCB_ON, BTC_WSCB_RXGAIN, BTC_WSCB_RXGAIN_56G, BTC_WSCB_RXSCAN_PRI,
    BTC_WSCB_TDMA, BTC_WSCB_WLRFK, BTFC_FW_EVENT, BTFC_SET, BTF_EVNT_RPT, BTF_SET_SLOT_TABLE_VER, BT_C2H_FUNC_BT2ND,
    B_AX_BT_CNT_RST, B_AX_PTA_WL_PRI_MASK_BCNQ, B_AX_STATIS_BT_EN, B_BTC_PRI_MASK_TX_RESP_V1, CXDRVINFO_CTRL,
    CXDRVINFO_INIT, CXDRVINFO_ROLE, CXMREG_MAX, CXPOLICY_SLOT, CXPOLICY_TDMA, CXST_MAX, CXST_OFF, CXTD_OFF, FCXDEF_STEP,
    RF_PATH_A, RF_PATH_B, RPT_EN_BT_AFH_MAP, RPT_EN_BT_AFH_MAP_LE, RPT_EN_BT_DEVICE_INFO, RPT_EN_BT_SCAN_INFO,
    RPT_EN_BT_TX_PWR_LVL, RPT_EN_BT_VER_INFO, RPT_EN_CYCLE, RPT_EN_MONITER, RPT_EN_MREG, RPT_EN_TDMA, RR_LUTWA,
    RR_LUTWD0, RR_LUTWE, RR_WLSEL, RTW89_BTC_BT_DEF_BR_TX_PWR, RTW89_BTC_BT_DEF_LE_TX_PWR, RTW89_BTC_DEFAULT_ANISO,
    RTW89_C2H_HEADER_LEN, RTW89_CHANCTX_0, RTW89_MAC_0, R_AX_CSR_MODE, R_AX_WL_PRI_MSK, R_BTC_BREAK_TABLE,
    R_BTC_BT_COEX_MSK_TABLE, SET_CX_POLICY, SET_MREG_TABLE, SET_REPORT_EN, SET_SLOT_TABLE, __BTC_RPT_TYPE_V0_MAX,
)
from .firmware import (
    rtw89_fw_h2c_cxdrv_ctrl, rtw89_fw_h2c_cxdrv_init, rtw89_fw_h2c_cxdrv_role, rtw89_fw_h2c_raw_with_hdr,
)
from .mac import (
    rtw89_mac_ax_gnt, rtw89_mac_cfg_ctrl_path, rtw89_mac_cfg_gnt, rtw89_mac_cfg_plt_ax, rtw89_mac_cfg_sb,
    rtw89_mac_coex_init, rtw89_mac_get_ctrl_path,
)
from .phy import rtw8852a_ctrl_nbtg_bt_tx, rtw89_write_rf
from .state import (
    rtw89_btc_ant_info, rtw89_btc_bind_info, rtw89_btc_bt_info, rtw89_btc_ctrl, rtw89_btc_cx, rtw89_btc_dm,
    rtw89_btc_extsoc_info, rtw89_btc_init_info, rtw89_btc_module, rtw89_btc_wl_tx_limit_para, rtw89_dev,
    rtw89_fw_c2h_attr,
)
from .tables import cxtbl, s_def, t_def

logger = logging.getLogger(__name__)

_FBTC_1SLOT = struct.Struct("<BBHIH")       # struct btc_fbtc_1slot
_SET_REPORT_V1 = struct.Struct("<BII")      # struct rtw89_btc_btf_set_report_v1
_PRPT = struct.Struct("<BH")                # struct rtw89_btc_prpt: type, len
_RPT_CTRL_V1 = struct.Struct("<16xI56x")    # struct rtw89_btc_fbtc_rpt_ctrl_v1: rpt_enable
_RPT_CTRL_V4 = struct.Struct("<8xI116x")    # struct rtw89_btc_fbtc_rpt_ctrl_v4: rpt_info.en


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
    """For the versions in rtw89_btc_ver_defs: fcxinit 0, fwlrole 0 or 1, fcxctrl 0 or 1,
    drvinfo_ver 0."""
    if index == CXDRVINFO_INIT:
        rtw89_fw_h2c_cxdrv_init(rtwdev, index)
    elif index == CXDRVINFO_ROLE:
        rtw89_fw_h2c_cxdrv_role(rtwdev, index)
    elif index == CXDRVINFO_CTRL:
        rtw89_fw_h2c_cxdrv_ctrl(rtwdev, index)


def _parse_btc_report(rtwdev: rtw89_dev, pbuf: bytes) -> None:
    """With _chk_btc_report (coex.c:1878). Only the report map of a control report matters here: the rest is for
    Bluetooth, debugfs or rtw89_btc_set_policy_v1. The C also stops at any other report with a wrong length."""
    ver = rtwdev.btc.ver
    rpt_ctrl = _RPT_CTRL_V1 if ver.fcxbtcrpt == 1 else _RPT_CTRL_V4
    index = 0
    while index + 2 < ver.info_buf and index + BTC_RPT_HDR_SIZE <= len(pbuf):
        rpt_type, rpt_len = _PRPT.unpack_from(pbuf, index)
        index += BTC_RPT_HDR_SIZE
        if index + rpt_len > len(pbuf):
            break
        if rpt_type == BTC_RPT_TYPE_CTRL:
            if rpt_len != rpt_ctrl.size:
                logger.debug("[BTC], _chk_btc_report(): %d rpt_len:%d!=req_len:%d", rpt_type, rpt_len, rpt_ctrl.size)
                break
            rtwdev.btc.fwinfo.rpt_en_map, = rpt_ctrl.unpack_from(pbuf, index)
        elif rpt_type >= __BTC_RPT_TYPE_V0_MAX:
            break
        index += rpt_len


def _append_tdma(rtwdev: rtw89_dev) -> bytes:
    """Returns the TLV, which the C appends to btc->policy. fcxtdma 1 or 3."""
    dm = rtwdev.btc.dm
    ver = rtwdev.btc.ver
    if dm.tdma == dm.tdma_now:
        return b""
    val = bytes(dm.tdma)
    if ver.fcxtdma != 1:
        val = bytes((ver.fcxtdma, 0, 0, 0)) + val       # struct rtw89_btc_fbtc_tdma_v3
    return bytes((CXPOLICY_TDMA, len(val))) + val


def _append_slot_v1(rtwdev: rtw89_dev) -> bytes:
    """Returns the TLVs, which the C appends to btc->policy."""
    dm = rtwdev.btc.dm
    tlvs = b""
    for i in range(CXST_MAX):
        if dm.slot[i] != dm.slot_now[i]:
            tlvs += bytes((CXPOLICY_SLOT, _FBTC_1SLOT.size))
            tlvs += _FBTC_1SLOT.pack(rtwdev.btc.ver.fcxslots, i, *dm.slot[i])
    return tlvs


def rtw89_btc_fw_rpt_ver(rtwdev: rtw89_dev, rpt_map: int) -> int:
    """frptmap 0 or 3."""
    v3 = rtwdev.btc.ver.frptmap == 3
    if rpt_map <= RPT_EN_BT_SCAN_INFO:
        return 1 << rpt_map
    if rpt_map == RPT_EN_BT_DEVICE_INFO:
        return 1 << 5 if v3 else 1 << 6
    if rpt_map == RPT_EN_BT_AFH_MAP:
        return 1 << 6 if v3 else 1 << 5
    if rpt_map == RPT_EN_BT_AFH_MAP_LE:
        return 1 << 7 if v3 else 0
    return 0    # RPT_EN_BT_TX_PWR_LVL


def rtw89_btc_fw_set_slots(rtwdev: rtw89_dev) -> None:
    """struct rtw89_btc_btf_set_slot_table: fcxslots is 1 in every rtw89_btc_ver_defs row of the 8852A."""
    tbls = b"".join(struct.pack("<HIH", *slot) for slot in rtwdev.btc.dm.slot)
    _send_fw_cmd(rtwdev, SET_SLOT_TABLE, bytes((BTF_SET_SLOT_TABLE_VER, CXST_MAX)) + tbls)


def rtw89_btc_fw_en_rpt(rtwdev: rtw89_dev, rpt_map: int) -> None:
    """fcxbtcrpt 1 or 4. No force_exec: every caller passes false."""
    fwinfo = rtwdev.btc.fwinfo
    if rpt_map == fwinfo.rpt_en_map:
        return
    ret = 0
    for i in range(RPT_EN_MONITER):
        ret = _send_fw_cmd(rtwdev, SET_REPORT_EN,
                           _SET_REPORT_V1.pack(rtwdev.btc.ver.fcxbtcrpt, i, rpt_map >> i & 1))
    if not ret:
        fwinfo.rpt_en_map = rpt_map


def btc_fw_set_monreg(rtwdev: rtw89_dev) -> None:
    """struct rtw89_btc_btf_set_mon_reg_v1: fcxmreg is 1 in every rtw89_btc_ver_defs row of the 8852A."""
    n = rtwdev.chip.mon_reg_num
    if n > CXMREG_MAX:
        logger.debug("[BTC], btc_fw_set_monreg(): mon reg count %d > %d", n, CXMREG_MAX)
        return
    regs = b"".join(struct.pack("<HHI", *reg) for reg in rtwdev.chip.mon_reg)
    _send_fw_cmd(rtwdev, SET_MREG_TABLE, bytes((rtwdev.btc.ver.fcxmreg, n)) + regs)


def _fw_set_policy(rtwdev: rtw89_dev, action: int) -> None:
    """No update_policy_force: only policies left out of rtw89_btc_set_policy set it. No btc_ctrl_lps: wifit3 has no
    power save."""
    dm = rtwdev.btc.dm
    dm.run_action = action
    policy = _append_tdma(rtwdev) + _append_slot_v1(rtwdev)
    if not policy:
        return
    if not _send_fw_cmd(rtwdev, SET_CX_POLICY, policy):
        dm.tdma_now = dm.tdma
        dm.slot_now = list(dm.slot)


def _set_tdma_bind(rtwdev: rtw89_dev, tdma_on: bool) -> None:
    """Without Bluetooth, tdd_en, fdd_en and bt_sel are 0 (see _set_coex_binding) and no TDMA has an rxflctrl."""
    dm = rtwdev.btc.dm
    _write_scbd(rtwdev, BTC_BT_1ST, BTC_WSCB_TDMA, tdma_on)
    dm.tdma = dm.tdma._replace(bind=dm.fdd_bind.wl_hwb_sel & 0x3)


def rtw89_btc_set_policy(rtwdev: rtw89_dev, policy_type: int) -> None:
    """The BTC_CXP_OFF policies that the actions without Bluetooth pick. Left out: coex.c:5120-5126 and 5143-5424. A
    policy without a case, like BTC_CXP_OFF_WL2, keeps s_def's table."""
    dm = rtwdev.btc.dm
    dm.tdma = t_def[CXTD_OFF]
    dm.slot[CXST_OFF] = s_def[CXST_OFF]
    if policy_type == BTC_CXP_OFF_BT:
        dm.slot[CXST_OFF] = s_def[CXST_OFF]._replace(cxtbl=cxtbl[2])
    elif policy_type == BTC_CXP_OFF_WL:
        dm.slot[CXST_OFF] = s_def[CXST_OFF]._replace(cxtbl=cxtbl[1])
    elif policy_type == BTC_CXP_OFF_EQ0:
        dm.slot[CXST_OFF] = s_def[CXST_OFF]._replace(cxtbl=cxtbl[0])
    _set_tdma_bind(rtwdev, False)


def _set_policy(rtwdev: rtw89_dev, policy_type: int, action: int) -> None:
    rtw89_btc_set_policy(rtwdev, policy_type)
    _fw_set_policy(rtwdev, action)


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
    wl_btg_rx == 2 check: only a dual-band link sets that (coex.c:6550)."""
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
    elif type in (BTC_ANT_WONLY, BTC_ANT_WRFK, BTC_ANT_WRFK2):     # apart only in the wlact_state
        _set_gnt(rtwdev, BTC_GNT_SW_HI, BTC_GNT_SW_LO)
    elif type == BTC_ANT_WOFF:
        cx_ctrl = BTC_CTRL_BY_BT
        _set_gnt(rtwdev, BTC_GNT_SW_LO, BTC_GNT_SW_HI)
    elif type == BTC_ANT_FREERUN:
        _set_gnt(rtwdev, BTC_GNT_SW_HI, BTC_GNT_SW_HI)
    else:       # BTC_ANT_W2G, BTC_ANT_PTA
        _set_gnt(rtwdev, BTC_GNT_HW, BTC_GNT_HW)

    rtw89_mac_cfg_ctrl_path(rtwdev, cx_ctrl == BTC_CTRL_BY_WL)
    _set_bt_plut(rtwdev, phy_map, BTC_PLT_GNT_WL, BTC_PLT_GNT_WL)


def _action_wl_only(rtwdev: rtw89_dev) -> None:
    _set_ant(rtwdev, True, BTC_PHY_ALL, BTC_ANT_WONLY)
    _set_policy(rtwdev, BTC_CXP_OFF_BT, BTC_ACT_WL_ONLY)


def _action_wl_init(rtwdev: rtw89_dev) -> None:
    _set_ant(rtwdev, True, BTC_PHY_ALL, BTC_ANT_WINIT)
    _set_policy(rtwdev, BTC_CXP_OFF_BT, BTC_ACT_WL_INIT)


def _action_wl_off(rtwdev: rtw89_dev) -> None:
    """No BTC_ANT_PTA: that is for power save and Bluetooth's test mode. out_of_band is 1: see _set_coex_binding."""
    _set_ant(rtwdev, False, BTC_PHY_ALL, BTC_ANT_WOFF)
    _set_policy(rtwdev, BTC_CXP_OFF_EQ0, BTC_ACT_WL_OFF)


def _action_freerun(rtwdev: rtw89_dev) -> None:
    _set_ant(rtwdev, True, BTC_PHY_ALL, BTC_ANT_FREERUN)
    _set_policy(rtwdev, BTC_CXP_OFF_BT, BTC_ACT_FREERUN)


def _action_bt_off(rtwdev: rtw89_dev) -> None:
    _set_ant(rtwdev, True, BTC_PHY_ALL, BTC_ANT_WONLY)
    _set_policy(rtwdev, BTC_CXP_OFF_BT, BTC_ACT_BT_OFF)


def _action_wl_nc(rtwdev: rtw89_dev) -> None:
    _set_ant(rtwdev, False, BTC_PHY_ALL, BTC_ANT_W2G)
    _set_policy(rtwdev, BTC_CXP_OFF_BT, BTC_ACT_WL_NC)


def _action_wl_rfk(rtwdev: rtw89_dev) -> None:
    """rfk_info.state is BTC_WRFK_START: nothing sets the ONESHOT states."""
    if rtwdev.btc.ant_type == BTC_ANT_SHARED:
        _set_ant(rtwdev, True, BTC_PHY_ALL, BTC_ANT_WRFK2)
        _set_policy(rtwdev, BTC_CXP_OFF_WL2, BTC_ACT_WL_RFK)
    else:
        _set_ant(rtwdev, True, BTC_PHY_ALL, BTC_ANT_WRFK)
        _set_policy(rtwdev, BTC_CXP_OFF_WL, BTC_ACT_WL_RFK)


def _set_wl_preagc_ctrl(rtwdev: rtw89_dev) -> None:
    """Always BTC_PREAGC_DISABLE without a link. In BTC_MODE_NORMAL each run writes it: wl_pre_agc_rb stays
    BTC_PREAGC_NOTFOUND, because the 8852A's mon_reg doesn't have the register it comes from (coex.c:1322). For the
    same reason there is no readback (coex.c:6628)."""
    if rtwdev.btc.cx.wl.coex_mode == BTC_MODE_NORMAL:
        rtw8852a_ctrl_nbtg_bt_tx(rtwdev, False)


def _set_bt_rx_scan_pri(rtwdev: rtw89_dev) -> None:
    """scan_rx_low_pri is false: only a WiFi scan or link sets it."""
    _write_scbd(rtwdev, BTC_ALL_BT, BTC_WSCB_RXSCAN_PRI, False)


def _set_fw_report_map(rtwdev: rtw89_dev) -> None:
    """Without Bluetooth its firmware version stays unknown and it has no links, so RPT_EN_BT_VER_INFO follows
    bt0.enable alone, and the AFH, TX power and device reports are off."""
    bt0 = rtwdev.btc.cx.bt0
    if rtwdev.btc.cx.wl.status.rf_off:
        rtw89_btc_fw_en_rpt(rtwdev, 0)
        return
    rpt_map = rtwdev.btc.fwinfo.rpt_en_map
    for rpt in (RPT_EN_TDMA, RPT_EN_CYCLE, RPT_EN_MREG):
        rpt_map |= rtw89_btc_fw_rpt_ver(rtwdev, rpt)
    for rpt, on in (
        (RPT_EN_BT_SCAN_INFO, bt0.run_patch_code and bt0.enable.now),
        (RPT_EN_BT_VER_INFO, bt0.enable.now),
        (RPT_EN_BT_AFH_MAP, False),
        (RPT_EN_BT_AFH_MAP_LE, False),
        (RPT_EN_BT_TX_PWR_LVL, False),
        (RPT_EN_BT_DEVICE_INFO, False),
    ):
        bitmap = rtw89_btc_fw_rpt_ver(rtwdev, rpt)
        rpt_map = rpt_map | bitmap if on else rpt_map & ~bitmap
    rtw89_btc_fw_en_rpt(rtwdev, rpt_map)


def _action_common(rtwdev: rtw89_dev) -> None:
    """Left out, because without a link or Bluetooth they change nothing: _wl_req_mac, _set_trx_nss,
    _update_zb_coex_tbl, _set_btg_ctrl, _set_wl_tx_limit, _set_phl_bt_slot_req, _set_bt_afh_info, _set_bt_rx_agc,
    _set_rf_trx_para, and the flags that coex.c:7179-7184 clears."""
    _set_wl_preagc_ctrl(rtwdev)
    _set_bt_rx_scan_pri(rtwdev)
    _set_fw_report_map(rtwdev)
    if rtwdev.btc.dm.run_reason in (BTC_RSN_NTFY_INIT, BTC_RSN_NTFY_RADIO_STATE, BTC_RSN_NTFY_POWEROFF):
        _fw_set_drv_info(rtwdev, CXDRVINFO_ROLE)
    _sned_h2c_w2bscbd(rtwdev)


def _sned_h2c_w2bscbd(rtwdev: rtw89_dev) -> None:
    """For BTC_BT_1ST: the 8852A has no BTC_FEAT_DUAL_BT. No force_exec: only BTC_FEAT_H2C_MACRO chips use it."""
    wl = rtwdev.btc.cx.wl
    if wl.scbd_chg[BTC_BT_1ST]:
        rtw89_mac_cfg_sb(rtwdev, wl.scbd[BTC_BT_1ST])
        wl.scbd_chg[BTC_BT_1ST] = False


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


def _update_bt_scbd(rtwdev: rtw89_dev) -> None:
    """For BTC_BT_1ST, with _read_scbd: the 8852A has no BTC_FEAT_DUAL_BT. Never from a C2H: only Bluetooth causes one.
    Left out: the BTC_RESET_BTINFO when Bluetooth comes back (coex.c:8326), because nothing here changes what it
    resets, and the state that only the Bluetooth actions and debugfs read. For rf_band_map see _set_coex_binding."""
    bt0 = rtwdev.btc.cx.bt0
    if not rtwdev.chip.scbd:
        return
    val = rtwdev.read32(rtwdev.chip.btc_sb.n[BTC_BT_1ST].get)
    if val == 0xFFFFFFFF:
        logger.debug("[BTC], _update_bt_scbd return by invalid scbd value")
        return
    bt0.enable.now = bool(val & BTC_BSCB_ON)
    bt0.run_patch_code = bool(val & BTC_BSCB_PATCH_CODE)


def _set_coex_binding(rtwdev: rtw89_dev) -> None:
    """What the C ends up with without a link: no band overlaps, so _set_bind_info takes its last branch (coex.c:8714),
    out_of_band is 1, and tdd_en and fdd_en are 0. A calibration would overlap once _update_bt_scbd has set BT's
    rf_band_map (coex.c:8635), but none runs between a radio-off and the next rtw89_btc_init."""
    dm = rtwdev.btc.dm
    link_mode = rtwdev.btc.cx.wl.role_info.link_mode[RTW89_MAC_0]
    dm.tdd_bind = rtw89_btc_bind_info(wl_hwb_sel=1 << RTW89_MAC_0, wl_link_mode=link_mode)
    dm.fdd_bind = rtw89_btc_bind_info(wl_hwb_sel=1 << RTW89_MAC_0, wl_link_mode=link_mode)


def _run_coex(rtwdev: rtw89_dev, reason: int) -> None:
    """No arms for Bluetooth's test mode, its profiles, a WiFi scan or a link: a monitor role never links, so the link
    mode is always BTC_WLINK_NOLINK."""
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

    if reason == BTC_RSN_NTFY_RADIO_STATE:
        _update_bt_scbd(rtwdev)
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
    elif wl.rfk_info.state != BTC_WRFK_STOP:
        _action_wl_rfk(rtwdev)
    else:
        _action_wl_nc(rtwdev)
    _action_common(rtwdev)


def rtw89_btc_init(rtwdev: rtw89_dev) -> None:
    _reset_btc_var(rtwdev, BTC_RESET_ALL)
    rtwdev.btc.dm.run_reason = BTC_RSN_NONE
    rtwdev.btc.dm.run_action = BTC_ACT_NONE
    rtwdev.btc.cx.wl.status.init_ok = True


def rtw89_btc_ntfy_poweron(rtwdev: rtw89_dev) -> None:
    rtwdev.btc.dm.cnt_notify[BTC_NCNT_POWER_ON] += 1


def rtw89_btc_ntfy_poweroff(rtwdev: rtw89_dev) -> None:
    """After BTC_RFCTRL_WL_OFF, _run_coex returns at once: the radio is off already."""
    wl = rtwdev.btc.cx.wl
    rtwdev.btc.dm.cnt_notify[BTC_NCNT_POWER_OFF] += 1
    wl.status.rf_off = True
    _write_scbd(rtwdev, BTC_ALL_BT, BTC_WSCB_ALL, False)
    _run_coex(rtwdev, BTC_RSN_NTFY_POWEROFF)
    wl.status.rf_off_pre = wl.status.rf_off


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


def rtw89_btc_ntfy_switch_band(rtwdev: rtw89_dev) -> None:
    """No phy_idx or band: only debug prints and DBCC use them."""
    rtwdev.btc.dm.cnt_notify[BTC_NCNT_SWITCH_BAND] += 1
    _run_coex(rtwdev, BTC_RSN_NTFY_SWBAND)


def rtw89_btc_ntfy_role_info(rtwdev: rtw89_dev) -> None:
    """With _ntfy_role_info (coex.c:9887), for BTC_ROLE_START, where the C returns before _run_coex. No rlink_info: it
    is only read for a connected role or a station, and a monitor role never links."""
    rtwdev.btc.dm.cnt_notify[BTC_NCNT_ROLE_INFO] += 1


def rtw89_btc_ntfy_radio_state(rtwdev: rtw89_dev, rf_state: int) -> None:
    """rf_state: BTC_RFCTRL_WL_ON or BTC_RFCTRL_WL_OFF; the others are for power save. The first BTC_RFCTRL_WL_ON after
    rtw89_btc_init ends in _run_coex's no-change return. No tdma_instant_excute: only
    rtw89_btc_set_policy_v1 reads it."""
    wl = rtwdev.btc.cx.wl
    rtwdev.btc.dm.cnt_notify[BTC_NCNT_RADIO_STATE] += 1
    wl.status.rf_off = rf_state == BTC_RFCTRL_WL_OFF
    if wl.status.rf_off:
        _write_scbd(rtwdev, BTC_ALL_BT, BTC_WSCB_ALL, False)
    else:
        _write_scbd(rtwdev, BTC_ALL_BT, BTC_WSCB_ACTIVE | BTC_WSCB_ON | BTC_WSCB_BTLOG, True)
        rtw8852a_btc_init_cfg(rtwdev)
    _run_coex(rtwdev, BTC_RSN_NTFY_RADIO_STATE)
    wl.status.rf_off_pre = wl.status.rf_off


def rtw89_btc_ntfy_wl_rfk(rtwdev: rtw89_dev, state: int) -> None:
    """With _ntfy_wl_rfk (coex.c:10128). state: BTC_WRFK_START or BTC_WRFK_STOP; the ONESHOT states only move a debugfs
    counter, so their calls are left out. No type or phy_map: only debug prints use them, and the band in phy_map is the
    tuned channel's. A start is always allowed, so there is no poll. No coex_rfk_chk_work: it ends a calibration whose
    stop never comes, and needs the wiphy lock that each calibration holds from start to stop."""
    wl = rtwdev.btc.cx.wl
    wl.rfk_info.band = rtw89_chan_get(rtwdev, RTW89_CHANCTX_0).band_type
    wl.rfk_info.state = state
    if state == BTC_WRFK_START:
        rtwdev.btc.dm.cnt_notify[BTC_NCNT_WL_RFK] += 1
    _write_scbd(rtwdev, BTC_ALL_BT, BTC_WSCB_WLRFK, state == BTC_WRFK_START)
    _run_coex(rtwdev, BTC_RSN_NTFY_WL_RFK)


def rtw89_btc_c2h_handle(rtwdev: rtw89_dev, skb: bytes, attr: rtw89_fw_c2h_attr) -> None:
    """Only the firmware's reports. The other events are Bluetooth's, or for debugfs. btc_fw_event does nothing after
    _parse_btc_report here: scbd_b2w_update is only set for newer firmware reports."""
    if attr.class_ == BTFC_FW_EVENT and attr.func & ~BT_C2H_FUNC_BT2ND == BTF_EVNT_RPT:
        _parse_btc_report(rtwdev, skb[RTW89_C2H_HEADER_LEN:attr.len])
