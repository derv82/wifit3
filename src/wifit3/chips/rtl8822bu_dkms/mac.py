"""RTL8822BU MAC power-on — pre-init system cfg, the HALMAC power switch, init system cfg.

``rtw_halmac_poweron`` [SRC] hal/hal_halmac.c:2705 drives three steps:
  1. ``pre_init_system_cfg_8822b`` — RSV_CTRL clear, PIN-mux, BB/RF disabled for power-on.
  2. ``mac_pwr_switch_usb_8822b(POWER_ON)`` — probe the power state, then run the 8822b
     ``card_en_flow`` power sequence. On a *warm* chip (already on) it returns PWR_UNCHANGE
     and the caller forces a power-OFF (``card_dis_flow``) then power-ON again — the
     "warm reboot but device not power off" workaround. A cold chip reads REG_CR == 0xEA
     and runs card-enable directly (no reset), which is what the cold captures show.
  3. ``init_system_cfg_8822b`` — WL platform reset, SYS_FUNC_EN, disable boot-from-flash.

Ported from:
  [SRC] hal/halmac/halmac_88xx/halmac_8822b/halmac_init_8822b.c:945  pre_init_system_cfg_8822b
  [SRC] hal/halmac/halmac_88xx/halmac_8822b/halmac_usb_8822b.c:32    mac_pwr_switch_usb_8822b
  [SRC] hal/halmac/halmac_88xx/halmac_8822b/halmac_init_8822b.c:715  init_system_cfg_8822b
  [SRC] hal/halmac/halmac_88xx/halmac_cfg_wmac_88xx.c:637            enable_bb_rf_88xx
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

from . import pwrseq
from .firmware import get_h2c_buf_free_space
from .mac_reg_tbl import MAC_REG_TBL
from .constants import (
    BIT_AAP,
    BIT_ACRC32,
    BIT_AICV,
    BIT_APP_FCS,
    BIT_APP_PHYSTS,
    BIT_AUTO_INIT_LLT_V1,
    BIT_BOOT_FSPI_EN,
    BIT_CTRLFLT13EN,
    BIT_DIS_ATIM_ROOT,
    BIT_DIS_TSF_UDT,
    BIT_EN_BCN_FUNCTION,
    BIT_EN_EOF_V1,
    BIT_EN_PRE_CALC,
    BIT_FSPI_EN,
    BIT_FWEN,
    BIT_MASK_BLK_DESC_NUM,
    BIT_P0_EN_RXBCN_RPT,
    BIT_R_DISABLE_CHECK_VHTSIGB_CRC,
    BIT_RXDMA_AGG_EN,
    BIT_SHIFT_BLK_DESC_NUM,
    BIT_SHIFT_DMA_AGG_TO,
    BIT_SHIFT_TXDMA_BEQ_MAP,
    BIT_SHIFT_TXDMA_BKQ_MAP,
    BIT_SHIFT_TXDMA_HIQ_MAP,
    BIT_SHIFT_TXDMA_MGQ_MAP,
    BIT_SHIFT_TXDMA_VIQ_MAP,
    BIT_SHIFT_TXDMA_VOQ_MAP,
    BIT_TCPOFLD_EN,
    BIT_WL_PLATFORM_RST,
    BLK_DESC_NUM,
    C2H_PKT_BUF,
    HALMAC_PG_NUM_2BULKOUT_8822B,
    HALMAC_PG_NUM_3BULKOUT_8822B,
    HALMAC_PG_NUM_4BULKOUT_8822B,
    HALMAC_PQ_MAP_BE,
    HALMAC_PQ_MAP_BK,
    HALMAC_PQ_MAP_HI,
    HALMAC_PQ_MAP_MG,
    HALMAC_PQ_MAP_VI,
    HALMAC_PQ_MAP_VO,
    HALMAC_RQPN_2BULKOUT_8822B,
    HALMAC_RQPN_3BULKOUT_8822B,
    HALMAC_RQPN_4BULKOUT_8822B,
    HALMAC_TRNSFER_NORMAL,
    MAC_TRX_ENABLE,
    MAX_BEACON_LEN,
    MCUFW_CTRL_FW_EXIST,
    REG_AFE_CTRL1,
    REG_AMPDU_MAX_TIME_V1,
    REG_AUTO_LLT_V1,
    REG_BAR_MODE_CTRL,
    REG_BCN_CTRL,
    REG_BCNDMATIM,
    REG_BCNQ1_BDNY_V1,
    REG_BCNQ_BDNY_V1,
    REG_CPU_DMEM_CON,
    REG_CR,
    REG_CR_DISABLED,
    REG_DIS_ATIM,
    REG_DRVERLYINT,
    REG_EDCA_VI_PARAM,
    REG_EDCA_VO_PARAM,
    REG_FAST_EDCA_BEBK_SETTING,
    REG_FAST_EDCA_VOVI_SETTING,
    REG_FIFOPAGE_CTRL_2,
    REG_FIFOPAGE_INFO_1,
    REG_FIFOPAGE_INFO_2,
    REG_FIFOPAGE_INFO_3,
    REG_FIFOPAGE_INFO_4,
    REG_FIFOPAGE_INFO_5,
    REG_FWFF_CTRL,
    REG_FWFF_PKT_INFO,
    REG_FWHW_TXQ_CTRL,
    REG_GPIO_MUXCFG,
    REG_H2C_HEAD,
    REG_H2C_INFO,
    REG_H2C_READ_ADDR,
    REG_H2C_TAIL,
    REG_H2CQ_CSR,
    REG_INIRTS_RATE_SEL,
    REG_LED_CFG,
    REG_MACID,
    REG_MCUFW_CTRL,
    REG_MSR,
    REG_PAD_CTRL1,
    REG_PIFS,
    REG_PRE_INIT_FE5B,
    REG_PROT_MODE_CTRL,
    REG_RCR,
    REG_RD_NAV_NXT,
    REG_RF_CTRL,
    REG_RPWM,
    REG_RQPN_CTRL_2,
    REG_RSV_CTRL,
    REG_RX_DRVINFO_SZ,
    REG_RX_PKT_LIMIT,
    REG_RXDMA_AGG_PG_TH,
    REG_RXDMA_STATUS,
    REG_RXFF_PTR_V1,
    REG_TRXFF_BNDY,
    REG_RXFF_BNDY,
    REG_RXFLTMAP0,
    REG_RXFLTMAP1,
    REG_RXFLTMAP2,
    REG_RXTSF_OFFSET_CCK,
    REG_SIFS,
    REG_SLOT,
    REG_SND_PTCL_CTRL,
    REG_SW_AMPDU_BURST_MODE_CTRL,
    REG_SW_MDIO,
    REG_SYS_CFG1,
    REG_SYS_CFG2,
    REG_SYS_FUNC_EN,
    REG_SYS_STATUS1,
    REG_TBTT_PROHIBIT,
    REG_TCR,
    REG_TIMER0_SRC_SEL,
    REG_TX_HANG_CTRL,
    REG_TX_PTCL_CTRL,
    REG_TXDMA_OFFSET_CHK,
    REG_TXDMA_PQ_MAP,
    REG_TXDMA_STATUS,
    REG_TXPAUSE,
    REG_WLRF1,
    REG_WMAC_FWPKT_CR,
    REG_WMAC_OPTION_FUNCTION,
    REG_WMAC_TRXPTCL_CTL,
    RSVD_PG_CPU_INSTRUCTION_NUM,
    RSVD_PG_CSIBUF_NUM,
    RSVD_PG_FW_TXBUF_NUM,
    RSVD_PG_H2C_EXTRAINFO_NUM,
    RSVD_PG_H2C_STATICINFO_NUM,
    RSVD_PG_H2CQ_NUM,
    RX_FIFO_SIZE_8822B,
    RXAGG_USB_SIZE,
    RXAGG_USB_TIMEOUT_OTHER,
    RXAGG_USB_TIMEOUT_USB3,
    SYS_FUNC_EN,
    TBTT_PROHIBIT_HOLD_TIME_STOP_BCN,
    TX_FIFO_SIZE_8822B,
    TX_PAGE_SIZE_88XX,
    TX_PAGE_SIZE_SHIFT,
    TXDESC_SIZE,
    WLAN_AMPDU_MAX_TIME,
    WLAN_BAR_MODE_CTRL_HI,
    WLAN_BCN_DMA_TIME,
    WLAN_DRV_EARLY_INT,
    WLAN_FAST_EDCA_TH,
    WLAN_MAC_OPT_FUNC2,
    WLAN_MAC_OPT_NORM_FUNC1,
    WLAN_NAV_CFG,
    WLAN_PIFS_TIME,
    WLAN_PROT_MODE_CTRL,
    WLAN_RCR_CFG,
    WLAN_RX_FILTER0,
    WLAN_RX_FILTER2,
    WLAN_RX_TSF_CFG,
    WLAN_RXPKT_MAX_SZ_512,
    WLAN_SIFS_CFG,
    WLAN_SLOT_TIME,
    WLAN_TBTT_TIME,
    WLAN_TX_FUNC_CFG1,
    WLAN_TX_FUNC_CFG2,
    WLAN_VI_TXOP_LIMIT,
    WLAN_VO_TXOP_LIMIT,
)

_SYS_CFG2_USB3 = 0x20            # REG_SYS_CFG2+3 value that marks a USB3 link

logger = logging.getLogger(__name__)


def _enable_bb_rf(t, enable: bool, pcb_info: int = 0) -> None:
    """enable_bb_rf_88xx [SRC] halmac_cfg_wmac_88xx.c:637 — gate BB/RF clocks.

    Power-on uses the disable path (enable=0): clear the BB enable bits of REG_SYS_FUNC_EN,
    REG_RF_CTRL, REG_WLRF1. The enable path first runs board_rf_fine_tune (a 2L-PCB XTAL tweak
    that only writes REG_AFE_CTRL1 when the EFUSE PCB-info byte == 0x0C; this card's is 0x03, so
    it is a no-op), then sets those same bits."""
    if enable:
        if pcb_info == 0x0C:                                      # board_rf_fine_tune_88xx
            t.write8(REG_AFE_CTRL1 + 1, t.read8(REG_AFE_CTRL1 + 1) | (1 << 1))
        t.write8(REG_SYS_FUNC_EN, t.read8(REG_SYS_FUNC_EN) | (1 << 0) | (1 << 1))
        t.write8(REG_RF_CTRL, t.read8(REG_RF_CTRL) | (1 << 0) | (1 << 1) | (1 << 2))
        t.write32(REG_WLRF1, t.read32(REG_WLRF1) | (1 << 24) | (1 << 25) | (1 << 26))
        return
    v = t.read8(REG_SYS_FUNC_EN)
    t.write8(REG_SYS_FUNC_EN, v & ~((1 << 0) | (1 << 1)))
    v = t.read8(REG_RF_CTRL)
    t.write8(REG_RF_CTRL, v & ~((1 << 0) | (1 << 1) | (1 << 2)))
    v = t.read32(REG_WLRF1)
    t.write32(REG_WLRF1, v & ~((1 << 24) | (1 << 25) | (1 << 26)))


def enable_bb_rf(t, pcb_info: int) -> None:
    """The set_hw_value(HALMAC_HW_EN_BB_RF) at the start of BB/RF init [SRC] hal_halmac.c:3643."""
    _enable_bb_rf(t, enable=True, pcb_info=pcb_info)


_DRV_INFO_SIZE = {"NONE": 0, "PHY_STATUS": 4, "PHY_SNIFFER": 5, "PHY_PLCP": 6}


def config_rx_info(t, drv_info: str = "PHY_STATUS") -> None:
    """cfg_drv_info_8822b [SRC] halmac_cfg_wmac_8822b.c:30 — set the DRVINFO size + the rxdesc-len-0
    fix, RCR app-phystatus, and the sniffer/plcp option bits, by drv_info mode. Cold init uses
    PHY_STATUS (4-byte phy status); monitor enter uses PHY_SNIFFER (+1-byte sniffer info, sets
    0x7d4[9]). Followed (in rtw_halmac_config_rx_info) by the driver's RCR-cache resync (REG_RCR read)."""
    t.write8(REG_RX_DRVINFO_SZ, _DRV_INFO_SIZE[drv_info])
    t.write8(REG_TRXFF_BNDY + 1, (t.read8(REG_TRXFF_BNDY + 1) & 0xF0) | 0x0F)
    rcr = t.read32(REG_RCR) & ~BIT_APP_PHYSTS
    if drv_info != "NONE":                                        # phy_status_en
        rcr |= BIT_APP_PHYSTS
    t.write32(REG_RCR, rcr)
    opt = t.read32(REG_WMAC_OPTION_FUNCTION + 4) & ~((1 << 8) | (1 << 9))
    if drv_info == "PHY_SNIFFER":                                # sniffer_en -> BIT(9)
        opt |= 1 << 9
    elif drv_info == "PHY_PLCP":                                 # plcp_hdr_en -> BIT(8)
        opt |= 1 << 8
    t.write32(REG_WMAC_OPTION_FUNCTION + 4, opt)
    t.read32(REG_RCR)                                            # HW_VAR_RCR cache sync


def rtl8822b_rcr_config(t, receive_config: int, rcr: int) -> None:
    """HW_VAR_RCR set [SRC] rtl8822b_mac.c:23-57. ``receive_config`` is the HAL ReceiveConfig cache: every
    caller passes the RCR its HW_VAR_RCR get (hw_var_rcr_get, hal_com.c:3527-3535) just read."""
    if (receive_config ^ rcr) & BIT_APP_PHYSTS:
        if rcr & BIT_APP_PHYSTS:
            config_rx_info(t, "PHY_STATUS")
        else:
            config_rx_info(t, "NONE")
    t.write32(REG_RCR, rcr)


def rtw_hal_rcr_add(t, add: int) -> None:
    """[SRC] hal_com.c:3553-3566."""
    receive_config = t.read32(REG_RCR)
    rcr = receive_config | add
    if rcr != receive_config:
        rtl8822b_rcr_config(t, receive_config, rcr)


def rtw_hal_rcr_clear(t, clear: int) -> None:
    """[SRC] hal_com.c:3569-3582."""
    receive_config = t.read32(REG_RCR)
    rcr = receive_config & ~clear
    if rcr != receive_config:
        rtl8822b_rcr_config(t, receive_config, rcr)


def enable_monitor(t) -> None:
    """[SRC] hw_var_set_opmode(_HW_STATE_MONITOR_) (rtl8822b_ops.c:1299) → Set_MSR(NOLINK) +
    set_opmode_monitor — the airmon monitor RX-enable. In the capture this is the op the first RX
    frame lands right after; the vendor's monitor RCR is **0x90000001** (AAP|APP_PHYSTS|APP_FCS), not
    an ad-hoc value. Set MSR to no-link, set that RCR, put the DRVINFO in sniffer mode
    (config_rx_info(PHY_SNIFFER)), flag the DRVINFO-present bit (REG_RX_DRVINFO_SZ|=0x80), then open the
    three RX filter maps after backing up their values. RXFLTMAP1 leaves BIT_CTRLFLT13EN (ACK) clear:
    wifit3 keeps ACKs out of RX until _enable_rx_acks; the C writes 0xFFFF (rtl8822b_ops.c:1000)."""
    t.write8(REG_MSR, t.read8(REG_MSR) & ~0x3)                  # Set_MSR(NOLINK), port 0 [1:0]=0
    rcr = t.read32(REG_RCR)                                     # get_hwreg(HW_VAR_RCR) — backup
    rtl8822b_rcr_config(t, rcr, BIT_AAP | BIT_APP_PHYSTS | BIT_APP_FCS)
    config_rx_info(t, "PHY_SNIFFER")
    t.write8(REG_RX_DRVINFO_SZ, t.read8(REG_RX_DRVINFO_SZ) | 0x80)
    t.read16(REG_RXFLTMAP0)                                     # backup the three RX filter maps
    t.read16(REG_RXFLTMAP1)
    t.read16(REG_RXFLTMAP2)
    t.write16(REG_RXFLTMAP0, 0xFFFF)
    t.write16(REG_RXFLTMAP1, 0xFFFF & ~BIT_CTRLFLT13EN)
    t.write16(REG_RXFLTMAP2, 0xFFFF)


def set_mac_addr(t, mac: str) -> None:
    """HW_VAR_MAC_ADDR on port 0 -> cfg_mac_addr_88xx (halmac_cfg_wmac_88xx.c:44-83): REG_MACID low 4, high 2."""
    b = bytes(int(x, 16) for x in mac.split(":"))
    if len(b) != 6:
        raise ValueError(f"RTL8822BU: malformed MAC address {mac!r}")
    t.write32(REG_MACID, int.from_bytes(b[:4], "little"))
    t.write16(REG_MACID + 4, int.from_bytes(b[4:], "little"))


def rtw_restore_hw_port_cfg(t) -> None:
    """rtw_restore_hw_port_cfg (hal_com.c:1110-1125) -> HW_VAR_PORT_CFG(TRUE) on port 0: hw_var_hw_port_cfg
    (rtl8822b_ops.c:1334-1340) -> hw_bcn_ctrl_add (:140-154) on REG_BCN_CTRL_8822B."""
    val8 = t.read8(REG_BCN_CTRL) | (BIT_P0_EN_RXBCN_RPT | BIT_DIS_TSF_UDT | BIT_EN_BCN_FUNCTION)
    t.write8(REG_BCN_CTRL, val8)


def StopTxBeacon(t) -> None:
    """[SRC] hal_com.c:16104-16119, the REG_FWHW_TXQ_CTRL arm (no CONFIG_STOP_RESUME_BCN_BY_TXPAUSE for 8822B)."""
    t.write8(REG_FWHW_TXQ_CTRL + 2, t.read8(REG_FWHW_TXQ_CTRL + 2) & ~(1 << 6))
    t.write8(REG_TBTT_PROHIBIT + 1, TBTT_PROHIBIT_HOLD_TIME_STOP_BCN & 0xFF)
    t.write8(REG_TBTT_PROHIBIT + 2,
             (t.read8(REG_TBTT_PROHIBIT + 2) & 0xF0) | (TBTT_PROHIBIT_HOLD_TIME_STOP_BCN >> 8))


def set_opmode_port0(t) -> None:
    """set_opmode_port0(_HW_STATE_STATION_) [SRC] rtl8822b_ops.c:1029-1045, from rtw_hal_init_opmode
    (hal_intf.c:622): the writes the monitor path keeps. rtw_iface_disable_tsf_update and Set_MSR (:1021-1023)
    are not ported: the BCN_CTRL write below and the monitor entry's Set_MSR(NOLINK) overwrite them."""
    StopTxBeacon(t)
    val8 = BIT_DIS_TSF_UDT | BIT_EN_BCN_FUNCTION
    t.write8(REG_BCN_CTRL, val8)
    val8 = t.read8(REG_DIS_ATIM)
    val8 |= BIT_DIS_ATIM_ROOT
    t.write8(REG_DIS_ATIM, val8)


def pre_init_system_cfg(t) -> None:
    """pre_init_system_cfg_8822b [SRC] halmac_init_8822b.c:945."""
    t.write8(REG_RSV_CTRL, 0)

    # USB: the 0xFE5B |= BIT(4) tweak is USB3-only (REG_SYS_CFG2+3 == 0x20). The cold
    # captures read 0x80 here, so it is skipped — its USB3 side stays source-ported-but-
    # uncaptured until a USB2 capture exists. (Counter-intuitively, 0x20 == USB3.)
    if t.read8(REG_SYS_CFG2 + 3) == _SYS_CFG2_USB3:
        t.write8(REG_PRE_INIT_FE5B, t.read8(REG_PRE_INIT_FE5B) | (1 << 4))

    # PIN-mux: PAD_CTRL1 set BIT28/29, LED_CFG clear BIT25/26, GPIO_MUXCFG set BIT2.
    v = t.read32(REG_PAD_CTRL1)
    t.write32(REG_PAD_CTRL1, (v & ~((1 << 28) | (1 << 29))) | (1 << 28) | (1 << 29))
    v = t.read32(REG_LED_CFG)
    t.write32(REG_LED_CFG, v & ~((1 << 25) | (1 << 26)))
    v = t.read32(REG_GPIO_MUXCFG)
    t.write32(REG_GPIO_MUXCFG, (v & ~(1 << 2)) | (1 << 2))

    _enable_bb_rf(t, enable=False)

    t.read8(REG_SYS_CFG1 + 2)            # test-mode check: BIT(4) set => WLAN-mode fail (not enforced)


def _mac_pwr_switch(t, chip_ver: int, power_on: bool) -> bool:
    """mac_pwr_switch_usb_8822b [SRC] halmac_usb_8822b.c:32. Returns True iff the chip was
    already in the requested ON state (HALMAC_RET_PWR_UNCHANGE), so the caller can reset."""
    rpwm = t.read8(REG_RPWM)
    if t.read16(REG_MCUFW_CTRL) == MCUFW_CTRL_FW_EXIST:
        t.write8(REG_RPWM, (rpwm ^ (1 << 7)) & 0x80)        # leave 32K

    if t.read8(REG_CR) == REG_CR_DISABLED:                   # 0xEA => disabled/off
        mac_on = False
    else:
        mac_on = not (t.read8(REG_SYS_STATUS1 + 1) & (1 << 0))

    if power_on and mac_on:
        return True                                          # PWR_UNCHANGE

    if not power_on:
        pwrseq.run_pwr_seq(t, pwrseq.CARD_DIS_FLOW, chip_ver)
        t.h2c_info.seq_num = 0                               # init_adapter_dynamic_param_88xx
        t.h2c_info.buf_fs = 0                                # (halmac_init_88xx.c:178-183)
    else:
        pwrseq.run_pwr_seq(t, pwrseq.CARD_EN_FLOW, chip_ver)
        v = t.read8(REG_SYS_STATUS1 + 1)                     # W8_CLR BIT(0)
        t.write8(REG_SYS_STATUS1 + 1, v & ~(1 << 0))
        t.read8(REG_SW_MDIO + 3)                             # post-power-on read-twice probe
    return False


def init_system_cfg(t) -> None:
    """init_system_cfg_8822b [SRC] halmac_init_8822b.c:715."""
    v = t.read32(REG_CPU_DMEM_CON) | BIT_WL_PLATFORM_RST
    t.write32(REG_CPU_DMEM_CON, v)

    v = t.read8(REG_SYS_FUNC_EN + 1) | SYS_FUNC_EN
    t.write8(REG_SYS_FUNC_EN + 1, v)

    # disable boot-from-flash so the driver can download its own FW
    tmp = t.read32(REG_MCUFW_CTRL)
    if tmp & BIT_BOOT_FSPI_EN:
        t.write32(REG_MCUFW_CTRL, tmp & ~BIT_BOOT_FSPI_EN)
        t.write32(REG_GPIO_MUXCFG, t.read32(REG_GPIO_MUXCFG) & ~BIT_FSPI_EN)


def power_on(t, chip_ver: int) -> None:
    """rtw_halmac_poweron [SRC] hal/hal_halmac.c:2701-2790 — the full USB power-on, including the
    warm-reboot off->on workaround (which only fires on an already-powered chip). Raises where it returns an error."""
    pre_init_system_cfg(t)
    if _mac_pwr_switch(t, chip_ver, power_on=True):
        # warm chip: force off then on again; the power-off status is not checked [SRC] hal_halmac.c:2771-2775
        try:
            _mac_pwr_switch(t, chip_ver, power_on=False)
        except RuntimeError:
            pass
        unchanged = _mac_pwr_switch(t, chip_ver, power_on=True)
        logger.warning("rtw_halmac_poweron: Power state abnormal, try to recover...%s",
                       "FAIL!" if unchanged else "OK")
        if unchanged:                                        # err = -2 [SRC] hal_halmac.c:2776-2779
            raise RuntimeError("RTL8822BU: rtw_halmac_poweron: power state unchange after the off/on recovery")
    init_system_cfg(t)


def power_off(t, chip_ver: int) -> None:
    """rtw_halmac_poweroff [SRC] hal/hal_halmac.c:2799 -> mac_pwr_switch(POWER_OFF): probe the
    power state then run card_dis_flow, leaving the chip cold (REG_CR reads 0xEA afterward).
    Used by the read-chip-info cleanup before the real hal_init powers the chip back on."""
    _mac_pwr_switch(t, chip_ver, power_on=False)


# --- MAC init for RX: init_trx_cfg (queue mapping + FIFO/page alloc + TRX enable) ----------
@dataclass
class TxffAlloc:
    """The TX-FIFO page layout set_trx_fifo_info computes for NORMAL mode (2048-page FIFO)."""
    rsvd_boundary: int      # 1996 (0x7CC) — first reserved page = ACQ page count
    rsvd_h2cq_addr: int     # 2036 — H2CQ page base
    rsvd_fw_txbuf_addr: int  # 2044 — FW-TXBUF page base (general-info FW_TX_BOUNDARY)
    acq_pg_num: int         # 1996


def set_trx_fifo_info() -> TxffAlloc:
    return _set_trx_fifo_info()


def _PageNum(_Len: int, _Size: int) -> int:
    """PageNum [SRC] hal_com.h:225."""
    return (_Len // _Size) + (1 if _Len & (_Size - 1) else 0)


def rtw_hal_get_rsvd_page_num() -> int:
    """rtw_hal_get_rsvd_page_num [SRC] hal_com.c:12472 -> _rtw_hal_set_fw_rsvd_page(page_num) count
    (hal_com.c:12017-12397): not WOW, nr_assoc_if == 0; MCC/BT-coex/LPS_PG/WOWLAN compiled out."""
    PageSize = TX_PAGE_SIZE_88XX                    # HAL_DEF_TX_PAGE_SIZE -> HALMAC_HW_PAGE_SIZE
    TxDescLen = TXDESC_SIZE
    TotalPageNum = 0
    BeaconLength = MAX_BEACON_LEN - TxDescLen
    TotalPageNum += _PageNum(TxDescLen + BeaconLength, PageSize)
    PSPollLength = 16                               # rtw_hal_construct_PSPoll (hal_com.c:7996)
    TotalPageNum += _PageNum(TxDescLen + PSPollLength, PageSize)
    NullDataLength = 24                             # sizeof(struct rtw_ieee80211_hdr_3addr)
    TotalPageNum += _PageNum(TxDescLen + NullDataLength, PageSize)
    QosNullLength = 26                              # sizeof(struct rtw_ieee80211_hdr_3addr_qos)
    TotalPageNum += _PageNum(TxDescLen + QosNullLength, PageSize)
    return TotalPageNum


def _cfg_drv_rsvd_pg_num() -> int:
    """_cfg_drv_rsvd_pg_num [SRC] hal_halmac.c:3126-3160 with _rsvd_page_num_drv2halmac
    (hal_halmac.c:2861-2880) and cfg_drv_rsvd_pg_num_88xx (halmac_common_88xx.c:2928-2961) merged."""
    num = rtw_hal_get_rsvd_page_num()
    if num <= 8:
        return 8
    if num <= 16:
        return 16
    if num <= 24:
        return 24
    if num <= 32:
        return 32
    if num <= 64:
        return 64
    if num <= 128:
        return 128
    if num > 256:
        logger.warning("RTL8822BU: Fail to allocate RSVD page(%d)!! The MAX RSVD page number is 256...", num)
    return 256


def _set_trx_fifo_info() -> TxffAlloc:
    """set_trx_fifo_info_8822b [SRC] halmac_init_8822b.c:643 — pure page arithmetic (no IO). NORMAL mode,
    no RX-expand/LA."""
    rsvd_drv_pg_num = _cfg_drv_rsvd_pg_num()        # init_mac_flow, before init_mac_cfg (hal_halmac.c:3490)
    tx_fifo_pg_num = TX_FIFO_SIZE_8822B >> TX_PAGE_SIZE_SHIFT
    rsvd_pg_num = (rsvd_drv_pg_num + RSVD_PG_H2C_EXTRAINFO_NUM
                   + RSVD_PG_H2C_STATICINFO_NUM + RSVD_PG_H2CQ_NUM
                   + RSVD_PG_CPU_INSTRUCTION_NUM + RSVD_PG_FW_TXBUF_NUM
                   + RSVD_PG_CSIBUF_NUM)
    if rsvd_pg_num > tx_fifo_pg_num:
        raise RuntimeError("RTL8822BU: set trx fifo (HALMAC_RET_CFG_TXFIFO_PAGE_FAIL)")
    acq_pg_num = tx_fifo_pg_num - rsvd_pg_num
    rsvd_boundary = tx_fifo_pg_num - rsvd_pg_num
    cur_pg_addr = tx_fifo_pg_num
    cur_pg_addr -= RSVD_PG_CSIBUF_NUM
    cur_pg_addr -= RSVD_PG_FW_TXBUF_NUM
    rsvd_fw_txbuf_addr = cur_pg_addr
    cur_pg_addr -= RSVD_PG_CPU_INSTRUCTION_NUM
    cur_pg_addr -= RSVD_PG_H2CQ_NUM
    rsvd_h2cq_addr = cur_pg_addr
    cur_pg_addr -= RSVD_PG_H2C_STATICINFO_NUM
    cur_pg_addr -= RSVD_PG_H2C_EXTRAINFO_NUM
    cur_pg_addr -= rsvd_drv_pg_num
    rsvd_drv_addr = cur_pg_addr
    if rsvd_boundary != rsvd_drv_addr:
        raise RuntimeError("RTL8822BU: set trx fifo (HALMAC_RET_CFG_TXFIFO_PAGE_FAIL)")
    return TxffAlloc(rsvd_boundary=rsvd_boundary, rsvd_h2cq_addr=rsvd_h2cq_addr,
                     rsvd_fw_txbuf_addr=rsvd_fw_txbuf_addr, acq_pg_num=acq_pg_num)


def _txdma_queue_mapping(t, bulkout_num: int) -> None:
    """txdma_queue_mapping_8822b [SRC] halmac_init_8822b.c:477-516; rqpn_parser_88xx (halmac_init_88xx.c:867-894)
    sets adapter->pq_map from the NORMAL row."""
    if bulkout_num == 2:
        cur_rqpn_sel = HALMAC_RQPN_2BULKOUT_8822B
    elif bulkout_num == 3:
        cur_rqpn_sel = HALMAC_RQPN_3BULKOUT_8822B
    elif bulkout_num == 4:
        cur_rqpn_sel = HALMAC_RQPN_4BULKOUT_8822B
    else:
        raise RuntimeError("RTL8822BU: invalid intf (HALMAC_RET_NOT_SUPPORT)")
    t.pq_map = list(cur_rqpn_sel)
    value16 = 0
    value16 |= t.pq_map[HALMAC_PQ_MAP_HI] << BIT_SHIFT_TXDMA_HIQ_MAP
    value16 |= t.pq_map[HALMAC_PQ_MAP_MG] << BIT_SHIFT_TXDMA_MGQ_MAP
    value16 |= t.pq_map[HALMAC_PQ_MAP_BK] << BIT_SHIFT_TXDMA_BKQ_MAP
    value16 |= t.pq_map[HALMAC_PQ_MAP_BE] << BIT_SHIFT_TXDMA_BEQ_MAP
    value16 |= t.pq_map[HALMAC_PQ_MAP_VI] << BIT_SHIFT_TXDMA_VIQ_MAP
    value16 |= t.pq_map[HALMAC_PQ_MAP_VO] << BIT_SHIFT_TXDMA_VOQ_MAP
    t.write16(REG_TXDMA_PQ_MAP, value16)


def _priority_queue_cfg(t, alloc: TxffAlloc, bulkout_num: int) -> None:
    """priority_queue_cfg_8822b [SRC] halmac_init_8822b.c:521 — write the per-queue page counts
    and boundaries, kick the auto-LLT init, and set NORMAL transfer mode."""
    if bulkout_num == 2:
        cur_pg_num = HALMAC_PG_NUM_2BULKOUT_8822B
    elif bulkout_num == 3:
        cur_pg_num = HALMAC_PG_NUM_3BULKOUT_8822B
    elif bulkout_num == 4:
        cur_pg_num = HALMAC_PG_NUM_4BULKOUT_8822B
    else:
        raise RuntimeError("RTL8822BU: interface not support (HALMAC_RET_NOT_SUPPORT)")
    # pg_num_parser_88xx [SRC] halmac_init_88xx.c:812-864
    hpq_num, npq_num, lpq_num, expq_num, gapq_num = cur_pg_num
    pubq_num = alloc.acq_pg_num - hpq_num - lpq_num - npq_num - expq_num - gapq_num
    if alloc.acq_pg_num < hpq_num + lpq_num + npq_num + expq_num + gapq_num:
        raise RuntimeError(f"RTL8822BU: acqnum = {alloc.acq_pg_num} (HALMAC_RET_CFG_TXFIFO_PAGE_FAIL)")
    t.write16(REG_FIFOPAGE_INFO_1, hpq_num)
    t.write16(REG_FIFOPAGE_INFO_2, lpq_num)
    t.write16(REG_FIFOPAGE_INFO_3, npq_num)
    t.write16(REG_FIFOPAGE_INFO_4, expq_num)
    t.write16(REG_FIFOPAGE_INFO_5, pubq_num)
    t.write32(REG_RQPN_CTRL_2, t.read32(REG_RQPN_CTRL_2) | (1 << 31))
    t.write16(REG_FIFOPAGE_CTRL_2, alloc.rsvd_boundary)
    t.write8(REG_FWHW_TXQ_CTRL + 2, t.read8(REG_FWHW_TXQ_CTRL + 2) | (1 << 4))
    t.write16(REG_BCNQ_BDNY_V1, alloc.rsvd_boundary)               # USB: 16-bit write
    t.write16(REG_FIFOPAGE_CTRL_2 + 2, alloc.rsvd_boundary)
    t.write16(REG_BCNQ1_BDNY_V1, alloc.rsvd_boundary)
    t.write32(REG_RXFF_BNDY, RX_FIFO_SIZE_8822B - C2H_PKT_BUF - 1)

    # USB block-descriptor number + TX-DMA offset check, then auto-init LLT.
    v = t.read8(REG_AUTO_LLT_V1)
    v &= ~(BIT_MASK_BLK_DESC_NUM << BIT_SHIFT_BLK_DESC_NUM)
    v |= BLK_DESC_NUM << BIT_SHIFT_BLK_DESC_NUM
    t.write8(REG_AUTO_LLT_V1, v)
    t.write8(REG_AUTO_LLT_V1 + 3, BLK_DESC_NUM)
    t.write8(REG_TXDMA_OFFSET_CHK + 1, t.read8(REG_TXDMA_OFFSET_CHK + 1) | (1 << 1))

    t.write8(REG_AUTO_LLT_V1, t.read8(REG_AUTO_LLT_V1) | BIT_AUTO_INIT_LLT_V1)
    cnt = 1000
    while t.read8(REG_AUTO_LLT_V1) & BIT_AUTO_INIT_LLT_V1:
        cnt -= 1
        if cnt == 0:
            raise RuntimeError("RTL8822BU: auto-init LLT (HALMAC_RET_INIT_LLT_FAIL)")
    t.write8(REG_CR + 3, HALMAC_TRNSFER_NORMAL)


def _init_h2c(t, alloc: TxffAlloc) -> None:
    """init_h2c_8822b [SRC] halmac_init_8822b.c:792 — point the H2C ring at its reserved pages
    and arm it, then check the ring's free space is the whole ring."""
    h2cq_addr = alloc.rsvd_h2cq_addr << TX_PAGE_SIZE_SHIFT
    h2cq_size = RSVD_PG_H2CQ_NUM << TX_PAGE_SIZE_SHIFT
    t.write32(REG_H2C_HEAD, (t.read32(REG_H2C_HEAD) & 0xFFFC0000) | h2cq_addr)
    t.write32(REG_H2C_READ_ADDR, (t.read32(REG_H2C_READ_ADDR) & 0xFFFC0000) | h2cq_addr)
    t.write32(REG_H2C_TAIL, (t.read32(REG_H2C_TAIL) & 0xFFFC0000) | (h2cq_addr + h2cq_size))
    t.write8(REG_H2C_INFO, (t.read8(REG_H2C_INFO) & 0xFC) | 0x01)
    t.write8(REG_H2C_INFO, (t.read8(REG_H2C_INFO) & 0xFB) | 0x04)
    t.write8(REG_TXDMA_OFFSET_CHK + 1, (t.read8(REG_TXDMA_OFFSET_CHK + 1) & 0x7F) | 0x80)
    t.h2c_info.buf_size = h2cq_size
    get_h2c_buf_free_space(t)
    if t.h2c_info.buf_size != t.h2c_info.buf_fs:
        raise RuntimeError("RTL8822BU: get h2c free space error! (HALMAC_RET_GET_H2C_SPACE_ERR)")


def _fwff_is_empty(t) -> bool:
    """fwff_is_empty_88xx [SRC] halmac_init_88xx.c:897-913; the 50 us retry delay is sub-ms."""
    cnt = 5000
    while t.read16(REG_FWFF_CTRL) != t.read16(REG_FWFF_PKT_INFO):
        if cnt == 0:
            logger.error("RTL8822BU: polling fwff empty fail")
            return False
        cnt -= 1
    return True


def init_trx_cfg(t, bulkout_num: int) -> None:
    """init_trx_cfg_8822b [SRC] halmac_init_8822b.c:417-472 — queue mapping, CR TRX enable, the FWFF
    drain, page/priority config, and the H2C ring."""
    _txdma_queue_mapping(t, bulkout_num)
    en_fwff = t.read8(REG_WMAC_FWPKT_CR) & BIT_FWEN
    if en_fwff:
        t.write8(REG_WMAC_FWPKT_CR, t.read8(REG_WMAC_FWPKT_CR) & ~BIT_FWEN)
        if not _fwff_is_empty(t):
            logger.error("RTL8822BU: fwff is not empty")
    t.write8(REG_CR, 0)
    t.write16(REG_FWFF_CTRL, t.read16(REG_FWFF_PKT_INFO))
    t.write8(REG_CR, MAC_TRX_ENABLE)
    if en_fwff:
        t.write8(REG_WMAC_FWPKT_CR, t.read8(REG_WMAC_FWPKT_CR) | BIT_FWEN)
    t.write32(REG_H2CQ_CSR, 1 << 31)
    alloc = _set_trx_fifo_info()
    _priority_queue_cfg(t, alloc, bulkout_num)
    _init_h2c(t, alloc)
    t.write8(REG_TXDMA_PQ_MAP, t.read8(REG_TXDMA_PQ_MAP) | (1 << 0))   # USB


def init_protocol_cfg(t) -> None:
    """init_protocol_cfg_8822b [SRC] halmac_init_8822b.c:750 — RTS/AMPDU/BAR + fast-EDCA TH."""
    t.write8(REG_SW_AMPDU_BURST_MODE_CTRL, t.read8(REG_SW_AMPDU_BURST_MODE_CTRL) & ~(1 << 6))
    t.write8(REG_AMPDU_MAX_TIME_V1, WLAN_AMPDU_MAX_TIME)
    t.write8(REG_TX_HANG_CTRL, t.read8(REG_TX_HANG_CTRL) | BIT_EN_EOF_V1)
    t.write32(REG_PROT_MODE_CTRL, WLAN_PROT_MODE_CTRL)
    t.write16(REG_BAR_MODE_CTRL + 2, WLAN_BAR_MODE_CTRL_HI)
    t.write8(REG_FAST_EDCA_VOVI_SETTING, WLAN_FAST_EDCA_TH)
    t.write8(REG_FAST_EDCA_VOVI_SETTING + 2, WLAN_FAST_EDCA_TH)
    t.write8(REG_FAST_EDCA_BEBK_SETTING, WLAN_FAST_EDCA_TH)
    t.write8(REG_FAST_EDCA_BEBK_SETTING + 2, WLAN_FAST_EDCA_TH)
    t.write8(REG_INIRTS_RATE_SEL, t.read8(REG_INIRTS_RATE_SEL) | (1 << 5))


def init_edca_cfg(t) -> None:
    """init_edca_cfg_8822b [SRC] halmac_init_8822b.c:851 — slot/PIFS/SIFS/TXOP/NAV + beacon timing."""
    t.write8(REG_TIMER0_SRC_SEL, t.read8(REG_TIMER0_SRC_SEL) & ~((1 << 4) | (1 << 5) | (1 << 6)))
    t.write16(REG_TXPAUSE, 0x0000)
    t.write8(REG_SLOT, WLAN_SLOT_TIME)
    t.write8(REG_PIFS, WLAN_PIFS_TIME)
    t.write32(REG_SIFS, WLAN_SIFS_CFG)
    t.write16(REG_EDCA_VO_PARAM + 2, WLAN_VO_TXOP_LIMIT)
    t.write16(REG_EDCA_VI_PARAM + 2, WLAN_VI_TXOP_LIMIT)
    t.write32(REG_RD_NAV_NXT, WLAN_NAV_CFG)
    t.write16(REG_RXTSF_OFFSET_CCK, WLAN_RX_TSF_CFG)
    t.write8(REG_BCN_CTRL, t.read8(REG_BCN_CTRL) | BIT_EN_BCN_FUNCTION)
    t.write32(REG_TBTT_PROHIBIT, WLAN_TBTT_TIME)
    t.write8(REG_DRVERLYINT, WLAN_DRV_EARLY_INT)
    t.write8(REG_BCNDMATIM, WLAN_BCN_DMA_TIME)
    t.write8(REG_TX_PTCL_CTRL + 1, t.read8(REG_TX_PTCL_CTRL + 1) & ~(1 << 4))


def init_wmac_cfg(t) -> None:
    """init_wmac_cfg_8822b [SRC] halmac_init_8822b.c:896 — the WMAC RX path: RXFLTMAP, RCR,
    TCR, and the receive option functions. init_low_pwr_8822b is empty (no IO)."""
    t.write32(REG_RXFLTMAP0, WLAN_RX_FILTER0)
    t.write16(REG_RXFLTMAP2, WLAN_RX_FILTER2)
    t.write32(REG_RCR, WLAN_RCR_CFG)
    t.write8(REG_RX_PKT_LIMIT, WLAN_RXPKT_MAX_SZ_512)
    t.write8(REG_TCR + 2, WLAN_TX_FUNC_CFG2)
    t.write8(REG_TCR + 1, WLAN_TX_FUNC_CFG1)
    t.write8(REG_WMAC_TRXPTCL_CTL + 4, t.read8(REG_WMAC_TRXPTCL_CTL + 4) | (1 << 1))
    t.write8(REG_SND_PTCL_CTRL, t.read8(REG_SND_PTCL_CTRL) | BIT_R_DISABLE_CHECK_VHTSIGB_CRC)
    t.write32(REG_WMAC_OPTION_FUNCTION + 8, WLAN_MAC_OPT_FUNC2)
    t.write8(REG_WMAC_OPTION_FUNCTION + 4, WLAN_MAC_OPT_NORM_FUNC1)   # NORMAL transfer mode


def init_mac_cfg(t, bulkout_num: int) -> None:
    """init_mac_cfg_88xx [SRC] halmac_init_88xx.c:504 — the four MAC sub-configs in order. ``bulkout_num`` is
    halmac_set_bulkout_num's adapter->bulkout_num."""
    init_trx_cfg(t, bulkout_num)
    init_protocol_cfg(t)
    init_edca_cfg(t)
    init_wmac_cfg(t)


def init_mac_register(t) -> None:
    """rtl8822b_phy_init_mac_register [SRC] rtl8822b_phy.c:65 -> odm_config_mac_8822b — apply the
    PHYDM MAC-register table (125 plain 1-byte writes, no cut/rfe conditionals)."""
    for addr, val in MAC_REG_TBL:
        t.write8(addr, val)


def rtw_halmac_rx_agg_switch(t) -> None:
    """rtw_halmac_rx_agg_switch(enable=_TRUE) (hal_halmac.c:4648-4718) merged with cfg_usb_rx_agg_88xx
    (halmac_usb_88xx.c:88) — USB RX aggregation (rxagg_mode RX_AGG_USB). Enables agg in REG_TXDMA_PQ_MAP,
    selects USB (not DMA) agg, and sets the size/timeout threshold: t.rxagg_usb_size/timeout when either is
    set (drv_define), else from the link-speed check."""
    dma_usb_agg = t.read8(REG_RXDMA_AGG_PG_TH + 3)
    agg_enable = t.read8(REG_TXDMA_PQ_MAP)
    agg_enable |= BIT_RXDMA_AGG_EN          # RX_AGG_MODE_USB
    dma_usb_agg &= ~(1 << 7)
    if t.rxagg_usb_size or t.rxagg_usb_timeout:
        size, timeout = t.rxagg_usb_size, t.rxagg_usb_timeout
    elif t.read8(REG_SYS_CFG2 + 3) == _SYS_CFG2_USB3:
        size, timeout = RXAGG_USB_SIZE, RXAGG_USB_TIMEOUT_USB3
    else:
        size, timeout = RXAGG_USB_SIZE, RXAGG_USB_TIMEOUT_OTHER
    # size_limit_en is always set (avoid an RX over the driver's buffer size).
    t.write32(REG_RXDMA_AGG_PG_TH, t.read32(REG_RXDMA_AGG_PG_TH) | BIT_EN_PRE_CALC)
    t.write8(REG_TXDMA_PQ_MAP, agg_enable)
    t.write8(REG_RXDMA_AGG_PG_TH + 3, dma_usb_agg)
    t.write16(REG_RXDMA_AGG_PG_TH, size | (timeout << BIT_SHIFT_DMA_AGG_TO))


def init_mac_flow_tail(t) -> None:
    """The driver-side tail of init_mac_flow after init_mac_cfg [SRC] hal_halmac.c:3452:
    sync the RCR cache, enable RTS full-BW (the morrownr build defines CONFIG_RTS_FULL_BW),
    and turn on USB RX aggregation. _init_trx_cfg_drv (PCI-only) and cfg_operation_mode (empty)
    add no IO here."""
    t.read32(REG_RCR)                       # HW_VAR_RCR sync read [SRC] rtl8822b_ops.c:2076
    t.write8(REG_INIRTS_RATE_SEL, t.read8(REG_INIRTS_RATE_SEL) | (1 << 5))   # rts_full_bw(on)
    rtw_halmac_rx_agg_switch(t)


def dm_DynamicUsbTxAgg(t) -> None:
    """dm_DynamicUsbTxAgg (hal_com.c:15035-15052) -> HW_VAR_RXDMA_AGG_PG_TH (rtl8822bu_ops.c:46-69). Monitor never
    counts traffic (RX skips count_rx_stats, rtw_recv.c:4263-4269; injected frames are MGNT_FRAMETAG, rtw_xmit.c:3595),
    so cur_tx_tp and cur_rx_tp stay 0 and the low-traffic arm runs."""
    t.rxagg_usb_timeout = 0x01
    t.rxagg_usb_size = 0x01
    rtw_halmac_rx_agg_switch(t)


def check_ips_status(t) -> bool:
    """rtl8822b_ops.c:712-726; the RTW_INFO's own reads of 0x100 / 0x86 run only at that log level."""
    val8 = t.read8(REG_CR)
    return val8 == REG_CR_DISABLED


def xmit_status_check(t) -> None:
    """rtl8822b_ops.c:844-893. rtw_hal_sreset_reset is empty without DBG_CONFIG_ERROR_RESET (rtw_sreset.c:275-319),
    so only the read remains."""
    t.read32(REG_TXDMA_STATUS)


def linked_status_check(t) -> None:
    """rtl8822b_ops.c:927-962 with check_rx_count (:894-925); only the reads remain, as in xmit_status_check."""
    t.read32(REG_RXDMA_STATUS)
    t.read16(REG_RXFF_PTR_V1)


def init_misc(t) -> None:
    """[SRC] rtl8822b_init_misc (rtl8822b_halinit.c:215) — the last step of rtl8822b_init.

    TODO rtl8822b_halinit.c:227-246 A/B-cut registry branch (5G only, channel 149, no RX STBC) is
    unported. Wire ops, in order:
    invalidate_cam_all (CAMCMD POLLING|CLR), rcr_clear(AICV|ACRC32) on RCR, clear the RX ctrl-frame
    filter (RXFLTMAP1=0), enable the MAC security engine (REG_CR|=MAC_SEC_EN), ack xmit-mgmt
    (TXQ_CTRL EN_QUEUE_RPT, CONFIG_XMIT_ACK), rcr_add(TCPOFLD_EN, CONFIG_TCP_CSUM_OFFLOAD_RX), and the
    AMPDU agg-retry tweak (TXQ_CTRL clear EN_RTY_BK / set EN_RTY_BK_COD, written only when changed)."""
    t.write32(0x0670, 0xC0000000)                       # invalidate_cam_all: CAMCMD POLLING|CLR
    rtw_hal_rcr_clear(t, BIT_ACRC32 | BIT_AICV)
    t.write16(0x06A2, 0x0000)                           # REG_RXFLTMAP1 = 0 (clear rx ctrl frame)
    t.write16(0x0100, t.read16(0x0100) | (1 << 9))      # REG_CR |= BIT_MAC_SEC_EN
    t.write32(0x0420, t.read32(0x0420) | 0x1000)        # XMIT_ACK: TXQ_CTRL EN_QUEUE_RPT(BIT4)
    rtw_hal_rcr_add(t, BIT_TCPOFLD_EN)                  # CONFIG_TCP_CSUM_OFFLOAD_RX
    v = t.read32(0x0420)                                # AMPDU: clear EN_RTY_BK (BIT7), set EN_RTY_BK_COD
    nv = (v & ~(1 << 7)) | (1 << 26)                    # EN_RTY_BK_COD = BIT(2) << 24
    if nv != v:
        t.write32(0x0420, nv)
