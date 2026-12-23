"""MAC setup of the rtw89 driver (mac.c)."""
import errno
import logging
import time
from typing import Callable, Optional

from .bitfield import u32_encode_bits, u32_get_bits, u32_replace_bits
from .chan import rtw89_set_entity_state
from .constants import (
    B_AX_APFN_ONMAC, B_AX_AUTO_WLPON, B_AX_BOOT_MODE, B_AX_CMAC1_FEN, B_AX_CMAC_EN, B_AX_DISPATCHER_CLK_EN,
    B_AX_DISPATCHER_EN, B_AX_DLE_PLE_CLK_EN, B_AX_DLE_PLE_EN, B_AX_DLE_WDE_CLK_EN, B_AX_DLE_WDE_EN, B_AX_DMAC_FUNC_EN,
    B_AX_HCI_FC_CH12_EN, B_AX_HCI_FC_CH12_FULL_COND_MASK, B_AX_HCI_FC_EN, B_AX_HCI_RXDMA_EN, B_AX_HCI_TXDMA_EN,
    B_AX_MAC_FUNC_EN, B_AX_PKT_BUF_EN, B_AX_PLE_FREE_PAGE_NUM_MASK, B_AX_PLE_MAX_SIZE_MASK, B_AX_PLE_MIN_SIZE_MASK,
    B_AX_PLE_PAGE_SEL_MASK, B_AX_PLE_START_BOUND_MASK, B_AX_PREC_PAGE_CH12_MASK, B_AX_R_DIS_PRST,
    B_AX_WDE_FREE_PAGE_NUM_MASK, B_AX_WDE_MAX_SIZE_MASK, B_AX_WDE_MIN_SIZE_MASK, B_AX_WDE_PAGE_SEL_MASK,
    B_AX_WDE_START_BOUND_MASK, B_AX_WLMAC_PWR_STE_MASK, DLE_BOUND_UNIT, MAC_AX_MAC_ON, MAC_AX_NOTIFY_PWR_MAJOR,
    MAC_AX_NOTIFY_TP_MAJOR, PLE_MGN_INI_RDY, PWR_CMD_DELAY, PWR_CMD_END, PWR_CMD_POLL, PWR_CMD_WRITE, PWR_DELAY_US,
    PWR_INTF_MSK_USB, PWR_POLL_CNT, RF_B, RTW89_C2HREG_PHYCAP_W0_RX_NSS, RTW89_C2HREG_PHYCAP_W1_TX_NSS,
    RTW89_C2HREG_PHYCAP_W3_ANT_RX_NUM, RTW89_C2HREG_PHYCAP_W3_ANT_TX_NUM, RTW89_CMAC_SEL, RTW89_DMAC_SEL,
    RTW89_DMA_CH_NUM, RTW89_FLAG_CMAC0_FUNC, RTW89_FLAG_CMAC0_PWR, RTW89_FLAG_CMAC1_FUNC, RTW89_FLAG_CMAC1_PWR,
    RTW89_FLAG_DMAC_FUNC, RTW89_FLAG_FW_RDY, RTW89_FLAG_POWERON, RTW89_FLAG_PROBE_DONE,
    RTW89_FWCMD_C2HREG_FUNC_PHY_CAP, RTW89_FWCMD_H2CREG_FUNC_GET_FEATURE, RTW89_MAC_0, RTW89_MAC_1,
    RTW89_MAC_C2H_CLASS_AP, RTW89_MAC_C2H_CLASS_FWDBG, RTW89_MAC_C2H_CLASS_INFO, RTW89_MAC_C2H_CLASS_MCC,
    RTW89_MAC_C2H_CLASS_MISC, RTW89_MAC_C2H_CLASS_MLO, RTW89_MAC_C2H_CLASS_MRC, RTW89_MAC_C2H_CLASS_OFLD,
    RTW89_MAC_C2H_CLASS_ROLE, RTW89_MAC_C2H_CLASS_WOW, RTW89_MAC_C2H_FUNC_AOAC_REPORT, RTW89_MAC_C2H_FUNC_BCNFLTR_RPT,
    RTW89_MAC_C2H_FUNC_BCN_CNT, RTW89_MAC_C2H_FUNC_BCN_RESEND, RTW89_MAC_C2H_FUNC_BCN_UPD_DONE,
    RTW89_MAC_C2H_FUNC_C2H_LOG, RTW89_MAC_C2H_FUNC_DONE_ACK, RTW89_MAC_C2H_FUNC_MACID_PAUSE,
    RTW89_MAC_C2H_FUNC_MCC_RCV_ACK, RTW89_MAC_C2H_FUNC_MCC_REQ_ACK, RTW89_MAC_C2H_FUNC_MCC_STATUS_RPT,
    RTW89_MAC_C2H_FUNC_MCC_TSF_RPT, RTW89_MAC_C2H_FUNC_MLO_LINK_CFG_STAT, RTW89_MAC_C2H_FUNC_MRC_STATUS_RPT,
    RTW89_MAC_C2H_FUNC_MRC_TSF_RPT, RTW89_MAC_C2H_FUNC_PKT_OFLD_RSP, RTW89_MAC_C2H_FUNC_PWR_INT_NOTIFY,
    RTW89_MAC_C2H_FUNC_REC_ACK, RTW89_MAC_C2H_FUNC_SCANOFLD_RSP, RTW89_MAC_C2H_FUNC_TSF32_TOGL_RPT,
    RTW89_MAC_C2H_FUNC_TX_DUTY_RPT, RTW89_MAC_C2H_FUNC_TX_REPORT, RTW89_PHY_0, RTW89_PHY_1, RTW89_PLE_PG_128,
    RTW89_PLE_PG_256, RTW89_QTA_DLFW, RTW89_QUIRK_1ANT, RTW89_R32_DEAD, RTW89_R32_EA, RTW89_WDE_PG_128,
    RTW89_WDE_PG_256, R_AX_CMAC_FUNC_EN, R_AX_DMAC_CLK_EN, R_AX_DMAC_FUNC_EN, R_AX_GPIO_MUXCFG, R_AX_IC_PWR_STATE,
    R_AX_PLE_INI_STATUS, R_AX_PLE_PKTBUF_CFG, R_AX_PLE_QTA0_CFG, R_AX_PLE_QTA10_CFG, R_AX_PLE_QTA1_CFG,
    R_AX_PLE_QTA2_CFG, R_AX_PLE_QTA3_CFG, R_AX_PLE_QTA4_CFG, R_AX_PLE_QTA5_CFG, R_AX_PLE_QTA6_CFG, R_AX_PLE_QTA7_CFG,
    R_AX_PLE_QTA8_CFG, R_AX_PLE_QTA9_CFG, R_AX_RSV_CTRL, R_AX_SYS_ISO_CTRL_EXTEND, R_AX_SYS_PW_CTRL, R_AX_SYS_STATUS1,
    R_AX_WDE_INI_STATUS, R_AX_WDE_PKTBUF_CFG, R_AX_WDE_QTA0_CFG, R_AX_WDE_QTA1_CFG, R_AX_WDE_QTA3_CFG,
    R_AX_WDE_QTA4_CFG, S_AX_PLE_PAGE_SEL_128, S_AX_PLE_PAGE_SEL_256, S_AX_WDE_PAGE_SEL_128, S_AX_WDE_PAGE_SEL_64,
    WDE_MGN_INI_RDY,
)
from .efuse import rtw89_efuse_read_fw_secure_ax
from .firmware import (
    rtw89_fw_c2h_dummy_handler, rtw89_fw_download, rtw89_fw_log_dump, rtw89_fw_msg_reg, rtw89_mac_c2h_info,
    rtw89_mac_h2c_info,
)
from .iopoll import read_poll_timeout
from .state import rtw89_dev, rtw89_fw_c2h_attr, rtw89_hfc_ch_info, rtw89_hfc_pub_info, rtw89_info_once
from .tables import rtw89_dle_mem, rtw89_ple_quota, rtw89_pwr_cfg, rtw89_wde_quota

logger = logging.getLogger(__name__)


def rtw89_mac_check_mac_en_ax(rtwdev: rtw89_dev, mac_idx: int, sel: int) -> int:
    if sel == RTW89_DMAC_SEL:
        r_val = rtwdev.read32(R_AX_DMAC_FUNC_EN)
        val = B_AX_MAC_FUNC_EN | B_AX_DMAC_FUNC_EN
    elif sel == RTW89_CMAC_SEL and mac_idx == RTW89_MAC_0:
        r_val = rtwdev.read32(R_AX_CMAC_FUNC_EN)
        val = B_AX_CMAC_EN
    elif sel == RTW89_CMAC_SEL and mac_idx == RTW89_MAC_1:
        r_val = rtwdev.read32(R_AX_SYS_ISO_CTRL_EXTEND)
        val = B_AX_CMAC1_FEN
    else:
        return -errno.EINVAL
    if r_val in (RTW89_R32_EA, RTW89_R32_DEAD) or (val & r_val) != val:
        return -errno.EFAULT
    return 0


def hfc_reset_param(rtwdev: rtw89_dev) -> int:
    param = rtwdev.mac.hfc_param
    param_inis = rtwdev.chip.qta_def.hfc_param_ini[rtwdev.hci.dle_type]
    if param_inis is None:
        return -errno.EINVAL
    param_ini = param_inis[rtwdev.mac.dle_info.qta_mode]
    param.en = False
    if param_ini.pub_cfg is not None:
        param.pub_cfg = param_ini.pub_cfg
    if param_ini.prec_cfg is not None:
        param.prec_cfg = param_ini.prec_cfg
    if param_ini.ch_cfg is not None:
        param.ch_cfg = param_ini.ch_cfg
    param.ch_info = [rtw89_hfc_ch_info() for _ in range(RTW89_DMA_CH_NUM)]
    param.pub_info = rtw89_hfc_pub_info()
    param.mode = param_ini.mode
    return 0


def hfc_h2c_cfg_ax(rtwdev: rtw89_dev) -> None:
    regs = rtwdev.chip.page_regs
    prec_cfg = rtwdev.mac.hfc_param.prec_cfg
    rtwdev.write32(regs.ch_page_ctrl, u32_encode_bits(prec_cfg.h2c_prec, B_AX_PREC_PAGE_CH12_MASK))
    rtwdev.write32_mask(regs.hci_fc_ctrl, B_AX_HCI_FC_CH12_FULL_COND_MASK, prec_cfg.h2c_full_cond)


def hfc_func_en_ax(rtwdev: rtw89_dev, en: bool, h2c_en: bool) -> None:
    regs = rtwdev.chip.page_regs
    param = rtwdev.mac.hfc_param
    val = rtwdev.read32(regs.hci_fc_ctrl)
    param.en = en
    param.h2c_en = h2c_en
    if en:
        val |= B_AX_HCI_FC_EN
    else:
        val &= ~B_AX_HCI_FC_EN
    if h2c_en:
        val |= B_AX_HCI_FC_CH12_EN
    else:
        val &= ~B_AX_HCI_FC_CH12_EN
    rtwdev.write32(regs.hci_fc_ctrl, val)


def rtw89_mac_hfc_init(rtwdev: rtw89_dev, reset: bool, en: bool, h2c_en: bool) -> int:
    if reset:
        ret = hfc_reset_param(rtwdev)
        if ret:
            return ret
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_DMAC_SEL)
    if ret:
        return ret

    hfc_func_en_ax(rtwdev, False, False)

    if not en and h2c_en:
        hfc_h2c_cfg_ax(rtwdev)
        hfc_func_en_ax(rtwdev, en, h2c_en)
        return 0
    # TODO: mac.c:1219-1245, the setup of every DMA channel, is unported.
    return -errno.EOPNOTSUPP


def pwr_cmd_poll(rtwdev: rtw89_dev, cfg: rtw89_pwr_cfg) -> int:
    done, val = read_poll_timeout(lambda: rtwdev.read8(cfg.addr), lambda val: not ((val ^ cfg.val) & cfg.msk),
                                  1000, 1000 * PWR_POLL_CNT)
    if done:
        return 0
    logger.warning("[ERR] Polling timeout: addr: %X, val: %X, %X", cfg.addr, val, cfg.val)
    return -errno.EBUSY


def rtw89_mac_sub_pwr_seq(rtwdev: rtw89_dev, cv_msk: int, intf_msk: int, cfg: tuple[rtw89_pwr_cfg, ...]) -> int:
    for cur_cfg in cfg:
        if cur_cfg.cmd == PWR_CMD_END:
            break
        if not cur_cfg.intf_msk & intf_msk or not cur_cfg.cv_msk & cv_msk:
            continue
        if cur_cfg.cmd == PWR_CMD_WRITE:
            val = rtwdev.read8(cur_cfg.addr)
            val &= ~cur_cfg.msk
            val |= cur_cfg.val & cur_cfg.msk
            rtwdev.write8(cur_cfg.addr, val)
        elif cur_cfg.cmd == PWR_CMD_POLL:
            if pwr_cmd_poll(rtwdev, cur_cfg):
                return -errno.EBUSY
        elif cur_cfg.cmd == PWR_CMD_DELAY:
            if cur_cfg.val != PWR_DELAY_US:
                time.sleep(cur_cfg.addr / 1000)
        else:
            return -errno.EINVAL
    return 0


def rtw89_mac_pwr_seq(rtwdev: rtw89_dev, cfg_seq: tuple[Optional[tuple[rtw89_pwr_cfg, ...]], ...]) -> int:
    for cfg in cfg_seq:
        if cfg is None:
            break
        if rtw89_mac_sub_pwr_seq(rtwdev, 1 << rtwdev.hal.cv, PWR_INTF_MSK_USB, cfg):
            return -errno.EBUSY
    return 0


def rtw89_mac_power_switch_boot_mode(rtwdev: rtw89_dev) -> None:
    boot_mode = rtwdev.read32_mask(R_AX_GPIO_MUXCFG, B_AX_BOOT_MODE)
    if not boot_mode:
        return
    rtwdev.write32_clr(R_AX_SYS_PW_CTRL, B_AX_APFN_ONMAC)
    rtwdev.write32_clr(R_AX_SYS_STATUS1, B_AX_AUTO_WLPON)
    rtwdev.write32_clr(R_AX_GPIO_MUXCFG, B_AX_BOOT_MODE)
    rtwdev.write32_clr(R_AX_RSV_CTRL, B_AX_R_DIS_PRST)


def rtw89_mac_update_scoreboard(rtwdev: rtw89_dev, val: int) -> None:
    for n in rtwdev.chip.btc_sb.n:
        if n.cfg:
            rtwdev.write8(n.cfg + 3, val)


def rtw89_mac_reset_pwr_state_ax(rtwdev: rtw89_dev) -> int:
    val = rtwdev.read32_mask(R_AX_IC_PWR_STATE, B_AX_WLMAC_PWR_STE_MASK)
    if val == MAC_AX_MAC_ON:
        # The card can stay powered on after its USB mass-storage stage: rtw89_mac_pwr_on switches it off and on.
        if RTW89_FLAG_PROBE_DONE not in rtwdev.flags:
            return -errno.EAGAIN
        logger.error("MAC has already powered on")
        return -errno.EBUSY
    return 0


def rtw89_mac_power_switch(rtwdev: rtw89_dev, on: bool) -> int:
    rtw89_mac_power_switch_boot_mode(rtwdev)

    if on:
        ret = rtw89_mac_reset_pwr_state_ax(rtwdev)
        if ret:
            return ret
        cfg_seq = rtwdev.chip.pwr_on_seq
    else:
        cfg_seq = rtwdev.chip.pwr_off_seq
    ret = rtw89_mac_pwr_seq(rtwdev, cfg_seq)
    if ret:
        return ret

    if on:
        if RTW89_FLAG_PROBE_DONE not in rtwdev.flags:
            rtw89_efuse_read_fw_secure_ax(rtwdev)
        rtwdev.flags |= {RTW89_FLAG_POWERON, RTW89_FLAG_DMAC_FUNC, RTW89_FLAG_CMAC0_FUNC}
        rtw89_mac_update_scoreboard(rtwdev, MAC_AX_NOTIFY_TP_MAJOR)
    else:
        rtwdev.flags -= {RTW89_FLAG_POWERON, RTW89_FLAG_DMAC_FUNC, RTW89_FLAG_CMAC0_FUNC, RTW89_FLAG_CMAC1_FUNC,
                         RTW89_FLAG_CMAC0_PWR, RTW89_FLAG_CMAC1_PWR, RTW89_FLAG_FW_RDY}
        rtw89_mac_update_scoreboard(rtwdev, MAC_AX_NOTIFY_PWR_MAJOR)
        rtw89_set_entity_state(rtwdev, RTW89_PHY_0, False)
        rtw89_set_entity_state(rtwdev, RTW89_PHY_1, False)
    return 0


def rtw89_mac_pwr_on(rtwdev: rtw89_dev) -> int:
    ret = rtw89_mac_power_switch(rtwdev, True)
    if ret:
        rtw89_mac_power_switch(rtwdev, False)
        ret = rtw89_mac_power_switch(rtwdev, True)
    return ret


def rtw89_mac_pwr_off(rtwdev: rtw89_dev) -> None:
    rtwdev.hal.thermal_prot_vlv = 0     # rtw89_mac_set_vcore_reset: AX chips have no set_vcore_cfg (mac_gen_ax)
    rtw89_mac_power_switch(rtwdev, False)


def get_dle_mem_cfg(rtwdev: rtw89_dev, mode: int) -> Optional[rtw89_dle_mem]:
    """Also sets mac.dle_info, which hfc_reset_param reads next. The rsvd_qt, dle_input and ple_free_pg of
    the C's dle_info are read on BE chips only."""
    dle_info = rtwdev.mac.dle_info
    cfgs = rtwdev.chip.qta_def.dle_mem[rtwdev.hci.dle_type]
    if cfgs is None:
        return None
    cfg = cfgs[mode]
    if cfg.mode != mode:
        logger.warning("qta mode unmatch!")
        return None
    dle_info.ple_pg_size = cfg.ple_size.pge_size
    dle_info.qta_mode = mode
    dle_info.c0_rx_qta = cfg.ple_min_qt.cma0_dma
    dle_info.c1_rx_qta = cfg.ple_min_qt.cma1_dma
    return cfg


def dle_used_size(cfg: rtw89_dle_mem) -> int:
    """The 8852A has no rsvd0_size / rsvd1_size to add."""
    wde = cfg.wde_size
    ple = cfg.ple_size
    return (wde.pge_size * (wde.lnk_pge_num + wde.unlnk_pge_num)
            + ple.pge_size * (ple.lnk_pge_num + ple.unlnk_pge_num))


def dle_func_en_ax(rtwdev: rtw89_dev, enable: bool) -> None:
    if enable:
        rtwdev.write32_set(R_AX_DMAC_FUNC_EN, B_AX_DLE_WDE_EN | B_AX_DLE_PLE_EN)
    else:
        rtwdev.write32_clr(R_AX_DMAC_FUNC_EN, B_AX_DLE_WDE_EN | B_AX_DLE_PLE_EN)


def dle_clk_en_ax(rtwdev: rtw89_dev, enable: bool) -> None:
    if enable:
        rtwdev.write32_set(R_AX_DMAC_CLK_EN, B_AX_DLE_WDE_CLK_EN | B_AX_DLE_PLE_CLK_EN)
    else:
        rtwdev.write32_clr(R_AX_DMAC_CLK_EN, B_AX_DLE_WDE_CLK_EN | B_AX_DLE_PLE_CLK_EN)


def dle_mix_cfg_ax(rtwdev: rtw89_dev, cfg: rtw89_dle_mem) -> int:
    val = rtwdev.read32(R_AX_WDE_PKTBUF_CFG)
    size_cfg = cfg.wde_size
    if size_cfg.pge_size == RTW89_WDE_PG_256:
        logger.error("[ERR]WDE DLE doesn't support 256 byte!")
        return -errno.EINVAL
    if size_cfg.pge_size == RTW89_WDE_PG_128:
        val = u32_replace_bits(val, S_AX_WDE_PAGE_SEL_128, B_AX_WDE_PAGE_SEL_MASK)
    else:
        val = u32_replace_bits(val, S_AX_WDE_PAGE_SEL_64, B_AX_WDE_PAGE_SEL_MASK)
    val = u32_replace_bits(val, 0, B_AX_WDE_START_BOUND_MASK)
    val = u32_replace_bits(val, size_cfg.lnk_pge_num, B_AX_WDE_FREE_PAGE_NUM_MASK)
    rtwdev.write32(R_AX_WDE_PKTBUF_CFG, val)

    val = rtwdev.read32(R_AX_PLE_PKTBUF_CFG)
    bound = (size_cfg.lnk_pge_num + size_cfg.unlnk_pge_num) * size_cfg.pge_size // DLE_BOUND_UNIT
    size_cfg = cfg.ple_size
    if size_cfg.pge_size == RTW89_PLE_PG_128:
        val = u32_replace_bits(val, S_AX_PLE_PAGE_SEL_128, B_AX_PLE_PAGE_SEL_MASK)
    elif size_cfg.pge_size == RTW89_PLE_PG_256:
        val = u32_replace_bits(val, S_AX_PLE_PAGE_SEL_256, B_AX_PLE_PAGE_SEL_MASK)
    else:
        logger.error("[ERR]PLE DLE doesn't support 64 byte!")
        return -errno.EINVAL
    val = u32_replace_bits(val, bound, B_AX_PLE_START_BOUND_MASK)
    val = u32_replace_bits(val, size_cfg.lnk_pge_num, B_AX_PLE_FREE_PAGE_NUM_MASK)
    rtwdev.write32(R_AX_PLE_PKTBUF_CFG, val)
    return 0


def chk_dle_rdy_ax(rtwdev: rtw89_dev, wde_or_ple: bool) -> int:
    if wde_or_ple:
        reg = R_AX_WDE_INI_STATUS
        mask = WDE_MGN_INI_RDY
    else:
        reg = R_AX_PLE_INI_STATUS
        mask = PLE_MGN_INI_RDY
    ready, _ini = read_poll_timeout(lambda: rtwdev.read32(reg), lambda ini: (ini & mask) == mask, 1, 2000)
    return 0 if ready else -errno.ETIMEDOUT


def wde_quota_cfg_ax(rtwdev: rtw89_dev, min_cfg: rtw89_wde_quota, max_cfg: rtw89_wde_quota,
                     ext_wde_min_qt_wcpu: Optional[int]) -> None:
    """ext_wde_min_qt_wcpu: None for the C's INVALID_QT_WCPU."""
    min_qt_wcpu = min_cfg.wcpu if ext_wde_min_qt_wcpu is None else ext_wde_min_qt_wcpu
    for reg, min_x, max_x in (
        (R_AX_WDE_QTA0_CFG, min_cfg.hif, max_cfg.hif),
        (R_AX_WDE_QTA1_CFG, min_qt_wcpu, max_cfg.wcpu),
        (R_AX_WDE_QTA3_CFG, min_cfg.pkt_in, max_cfg.pkt_in),
        (R_AX_WDE_QTA4_CFG, min_cfg.cpu_io, max_cfg.cpu_io),
    ):
        rtwdev.write32(reg, u32_encode_bits(min_x, B_AX_WDE_MIN_SIZE_MASK)
                       | u32_encode_bits(max_x, B_AX_WDE_MAX_SIZE_MASK))


def ple_quota_cfg_ax(rtwdev: rtw89_dev, min_cfg: rtw89_ple_quota, max_cfg: rtw89_ple_quota) -> None:
    for reg, min_x, max_x in (
        (R_AX_PLE_QTA0_CFG, min_cfg.cma0_tx, max_cfg.cma0_tx),
        (R_AX_PLE_QTA1_CFG, min_cfg.cma1_tx, max_cfg.cma1_tx),
        (R_AX_PLE_QTA2_CFG, min_cfg.c2h, max_cfg.c2h),
        (R_AX_PLE_QTA3_CFG, min_cfg.h2c, max_cfg.h2c),
        (R_AX_PLE_QTA4_CFG, min_cfg.wcpu, max_cfg.wcpu),
        (R_AX_PLE_QTA5_CFG, min_cfg.mpdu_proc, max_cfg.mpdu_proc),
        (R_AX_PLE_QTA6_CFG, min_cfg.cma0_dma, max_cfg.cma0_dma),
        (R_AX_PLE_QTA7_CFG, min_cfg.cma1_dma, max_cfg.cma1_dma),
        (R_AX_PLE_QTA8_CFG, min_cfg.bb_rpt, max_cfg.bb_rpt),
        (R_AX_PLE_QTA9_CFG, min_cfg.wd_rel, max_cfg.wd_rel),
        (R_AX_PLE_QTA10_CFG, min_cfg.cpu_io, max_cfg.cpu_io),
    ):
        rtwdev.write32(reg, u32_encode_bits(min_x, B_AX_PLE_MIN_SIZE_MASK)
                       | u32_encode_bits(max_x, B_AX_PLE_MAX_SIZE_MASK))


def rtw89_mac_dle_init(rtwdev: rtw89_dev, mode: int, ext_mode: int) -> int:
    ret = rtw89_mac_check_mac_en_ax(rtwdev, RTW89_MAC_0, RTW89_DMAC_SEL)
    if ret:
        return ret
    ret = _dle_cfg(rtwdev, mode, ext_mode)
    if ret:
        dle_func_en_ax(rtwdev, False)
        logger.error("[ERR]trxcfg wde 0x8900 = %x", rtwdev.read32(R_AX_WDE_INI_STATUS))
        logger.error("[ERR]trxcfg ple 0x8D00 = %x", rtwdev.read32(R_AX_PLE_INI_STATUS))
        return ret

    dle_func_en_ax(rtwdev, True)

    ret = chk_dle_rdy_ax(rtwdev, True)
    if ret:
        logger.error("[ERR]WDE cfg ready")
        return ret
    ret = chk_dle_rdy_ax(rtwdev, False)
    if ret:
        logger.error("[ERR]PLE cfg ready")
        return ret
    return 0


def _dle_cfg(rtwdev: rtw89_dev, mode: int, ext_mode: int) -> int:
    """The part of rtw89_mac_dle_init whose failures go to its error label (mac.c:2286-2318)."""
    cfg = get_dle_mem_cfg(rtwdev, mode)
    if cfg is None:
        logger.error("[ERR]get_dle_mem_cfg")
        return -errno.EINVAL

    ext_wde_min_qt_wcpu = None
    if mode == RTW89_QTA_DLFW:
        ext_cfg = get_dle_mem_cfg(rtwdev, ext_mode)
        if ext_cfg is None:
            logger.error("[ERR]get_dle_ext_mem_cfg %d", ext_mode)
            return -errno.EINVAL
        ext_wde_min_qt_wcpu = ext_cfg.wde_min_qt.wcpu

    # dle_expected_used_size (mac.c:2058): on USB the whole FIFO in every mode.
    if dle_used_size(cfg) != rtwdev.chip.fifo_size:
        logger.error("[ERR]wd/dle mem cfg")
        return -errno.EINVAL

    dle_func_en_ax(rtwdev, False)
    dle_clk_en_ax(rtwdev, True)

    ret = dle_mix_cfg_ax(rtwdev, cfg)
    if ret:
        logger.error("[ERR] dle mix cfg")
        return ret
    wde_quota_cfg_ax(rtwdev, cfg.wde_min_qt, cfg.wde_max_qt, ext_wde_min_qt_wcpu)
    ple_quota_cfg_ax(rtwdev, cfg.ple_min_qt, cfg.ple_max_qt)
    return 0


def rtw89_mac_ctrl_hci_dma_trx(rtwdev: rtw89_dev, enable: bool) -> None:
    if enable:
        rtwdev.write32_set(rtwdev.chip.hci_func_en_addr, B_AX_HCI_TXDMA_EN | B_AX_HCI_RXDMA_EN)
    else:
        rtwdev.write32_clr(rtwdev.chip.hci_func_en_addr, B_AX_HCI_TXDMA_EN | B_AX_HCI_RXDMA_EN)


def rtw89_mac_hci_func_en_ax(rtwdev: rtw89_dev) -> None:
    rtwdev.write32(R_AX_DMAC_FUNC_EN,
                   B_AX_MAC_FUNC_EN | B_AX_DMAC_FUNC_EN | B_AX_DISPATCHER_EN | B_AX_PKT_BUF_EN)


def rtw89_mac_dmac_func_pre_en_ax(rtwdev: rtw89_dev) -> None:
    rtwdev.write32(R_AX_DMAC_CLK_EN, B_AX_DISPATCHER_CLK_EN)


def rtw89_mac_dmac_pre_init(rtwdev: rtw89_dev) -> int:
    rtw89_mac_hci_func_en_ax(rtwdev)
    rtw89_mac_dmac_func_pre_en_ax(rtwdev)

    ret = rtw89_mac_dle_init(rtwdev, RTW89_QTA_DLFW, rtwdev.mac.qta_mode)
    if ret:
        logger.error("[ERR]DLE pre init %d", ret)
        return ret
    ret = rtw89_mac_hfc_init(rtwdev, True, False, True)
    if ret:
        logger.error("[ERR]HCI FC pre init %d", ret)
        return ret
    return 0


def rtw89_mac_read_phycap(rtwdev: rtw89_dev, c2h_info: rtw89_mac_c2h_info) -> int:
    """Part 0, the only part on AX chips. PART_NUM 0 and content_len 0 leave the H2C with its header alone."""
    h2c_info = rtw89_mac_h2c_info(id=RTW89_FWCMD_H2CREG_FUNC_GET_FEATURE, content_len=0)
    ret = rtw89_fw_msg_reg(rtwdev, h2c_info, c2h_info)
    if ret:
        return ret
    if c2h_info.id != RTW89_FWCMD_C2HREG_FUNC_PHY_CAP:
        return -errno.EINVAL
    return 0


def rtw89_mac_setup_phycap(rtwdev: rtw89_dev) -> int:
    """rtw89_mac_setup_phycap_part0 (mac.c:3222): AX chips have no part 1."""
    chip, hal = rtwdev.chip, rtwdev.hal
    c2h_info = rtw89_mac_c2h_info()
    ret = rtw89_mac_read_phycap(rtwdev, c2h_info)
    if ret:
        return ret

    w0, w1, _, w3 = c2h_info.c2hreg
    tx_nss = u32_get_bits(w1, RTW89_C2HREG_PHYCAP_W1_TX_NSS)
    rx_nss = u32_get_bits(w0, RTW89_C2HREG_PHYCAP_W0_RX_NSS)
    tx_ant = u32_get_bits(w3, RTW89_C2HREG_PHYCAP_W3_ANT_TX_NUM)
    rx_ant = u32_get_bits(w3, RTW89_C2HREG_PHYCAP_W3_ANT_RX_NUM)

    if rtwdev.quirks & 1 << RTW89_QUIRK_1ANT:
        tx_ant = 1
        rx_ant = 1

    hal.tx_nss = min(tx_nss, chip.tx_nss) if tx_nss else chip.tx_nss
    hal.rx_nss = min(rx_nss, chip.rx_nss) if rx_nss else chip.rx_nss

    if tx_ant == 1:
        hal.antenna_tx = RF_B
    if rx_ant == 1:
        hal.antenna_rx = RF_B

    if tx_nss == 1 and tx_ant == 2 and rx_ant == 2:
        hal.antenna_tx = RF_B
        hal.tx_path_diversity = True

    logger.debug("phycap hal/phy/chip: tx_nss=0x%x/0x%x/0x%x rx_nss=0x%x/0x%x/0x%x",
                 hal.tx_nss, tx_nss, chip.tx_nss, hal.rx_nss, rx_nss, chip.rx_nss)
    logger.debug("ant num/bitmap: tx=%d/0x%x rx=%d/0x%x", tx_ant, hal.antenna_tx, rx_ant, hal.antenna_rx)
    logger.debug("TX path diversity=%d", hal.tx_path_diversity)
    return 0


def rtw89_mac_partial_init(rtwdev: rtw89_dev) -> int:
    """No include_bb / bb_preinit: the 8852A has no BB MCU (bbmcu_nr 0). The AX MACs have no fwdl_preconfig."""
    rtw89_mac_ctrl_hci_dma_trx(rtwdev, True)
    ret = rtw89_mac_dmac_pre_init(rtwdev)
    if ret:
        return ret
    rtwdev.ops_mac_pre_init()
    return rtw89_fw_download(rtwdev)


def rtw89_mac_c2h_log(rtwdev: rtw89_dev, c2h: bytes, attr: rtw89_fw_c2h_attr) -> None:
    rtw89_fw_log_dump(rtwdev, c2h, attr.len)


# class -> func -> handler. A dummy where the C's handler is empty, only prints, or serves what wifit3 doesn't have:
# scan and packet offload, beaconing, MCC, MLO, TX status, WoWLAN, power save. DONE_ACK only ends the waits of their
# H2Cs.
rtw89_mac_c2h_handlers: dict[int, dict[int, Callable[[rtw89_dev, bytes, rtw89_fw_c2h_attr], None]]] = {
    RTW89_MAC_C2H_CLASS_INFO: {
        RTW89_MAC_C2H_FUNC_C2H_LOG: rtw89_mac_c2h_log,
        **dict.fromkeys((
            RTW89_MAC_C2H_FUNC_REC_ACK, RTW89_MAC_C2H_FUNC_DONE_ACK, RTW89_MAC_C2H_FUNC_BCN_CNT,
            RTW89_MAC_C2H_FUNC_BCN_UPD_DONE,
        ), rtw89_fw_c2h_dummy_handler),
    },
    RTW89_MAC_C2H_CLASS_OFLD: dict.fromkeys((
        RTW89_MAC_C2H_FUNC_PKT_OFLD_RSP, RTW89_MAC_C2H_FUNC_BCN_RESEND, RTW89_MAC_C2H_FUNC_MACID_PAUSE,
        RTW89_MAC_C2H_FUNC_SCANOFLD_RSP, RTW89_MAC_C2H_FUNC_TX_DUTY_RPT, RTW89_MAC_C2H_FUNC_TSF32_TOGL_RPT,
        RTW89_MAC_C2H_FUNC_BCNFLTR_RPT,
    ), rtw89_fw_c2h_dummy_handler),
    RTW89_MAC_C2H_CLASS_MCC: dict.fromkeys((
        RTW89_MAC_C2H_FUNC_MCC_RCV_ACK, RTW89_MAC_C2H_FUNC_MCC_REQ_ACK, RTW89_MAC_C2H_FUNC_MCC_TSF_RPT,
        RTW89_MAC_C2H_FUNC_MCC_STATUS_RPT,
    ), rtw89_fw_c2h_dummy_handler),
    RTW89_MAC_C2H_CLASS_MISC: dict.fromkeys((RTW89_MAC_C2H_FUNC_TX_REPORT,), rtw89_fw_c2h_dummy_handler),
    RTW89_MAC_C2H_CLASS_MLO: dict.fromkeys((RTW89_MAC_C2H_FUNC_MLO_LINK_CFG_STAT,), rtw89_fw_c2h_dummy_handler),
    RTW89_MAC_C2H_CLASS_MRC: dict.fromkeys((
        RTW89_MAC_C2H_FUNC_MRC_TSF_RPT, RTW89_MAC_C2H_FUNC_MRC_STATUS_RPT,
    ), rtw89_fw_c2h_dummy_handler),
    RTW89_MAC_C2H_CLASS_WOW: dict.fromkeys((RTW89_MAC_C2H_FUNC_AOAC_REPORT,), rtw89_fw_c2h_dummy_handler),
    RTW89_MAC_C2H_CLASS_AP: dict.fromkeys((RTW89_MAC_C2H_FUNC_PWR_INT_NOTIFY,), rtw89_fw_c2h_dummy_handler),
}


def rtw89_mac_c2h_chk_atomic(class_: int, func: int) -> bool:
    """No rtw89_mac_c2h_scanofld_rsp_atomic: wifit3 has no scan offload."""
    if class_ == RTW89_MAC_C2H_CLASS_INFO:
        return func in (RTW89_MAC_C2H_FUNC_REC_ACK, RTW89_MAC_C2H_FUNC_DONE_ACK)
    if class_ == RTW89_MAC_C2H_CLASS_OFLD:
        return func == RTW89_MAC_C2H_FUNC_PKT_OFLD_RSP
    if class_ == RTW89_MAC_C2H_CLASS_AP:
        return func == RTW89_MAC_C2H_FUNC_PWR_INT_NOTIFY
    return class_ in (RTW89_MAC_C2H_CLASS_MCC, RTW89_MAC_C2H_CLASS_MISC, RTW89_MAC_C2H_CLASS_MLO,
                      RTW89_MAC_C2H_CLASS_MRC, RTW89_MAC_C2H_CLASS_WOW)


def rtw89_mac_c2h_handle(rtwdev: rtw89_dev, skb: bytes, attr: rtw89_fw_c2h_attr) -> None:
    if attr.class_ in (RTW89_MAC_C2H_CLASS_FWDBG, RTW89_MAC_C2H_CLASS_ROLE):
        return
    handler = rtw89_mac_c2h_handlers.get(attr.class_, {}).get(attr.func)
    if handler is None:
        rtw89_info_once(rtwdev, "MAC c2h class %d func %d not support", attr.class_, attr.func)
        return
    handler(rtwdev, skb, attr)
