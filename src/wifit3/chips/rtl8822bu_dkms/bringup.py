"""RTL8822BU cold bring-up — the deterministic init the byte-for-byte gate verifies.

`cold_bringup(t)` runs the exact vendor op sequence that
`scripts/chips/rtl8822bu_dkms/verify_pcap.py` reproduces against capture-1/2/3: chip-ID/USB-PHY,
EFUSE probe, the `hal_read_mac_hidden_rpt` cycle (power-on + FW + MAC + FW-info + C2H read +
power-off), then the real `rtl8822b_hal_init` cycle (cold power-on + FW + MAC + init_mac_register
+ config_rx_info + enable_bb_rf + BB phy-reg/AGC + crystal cap + RF-A/RF-B). Both the driver
(`driver.connect`) and the gate call this, so the hardware path and the verified path are the
same code. Returns the chip info + EFUSE data the channel tune needs (rfe_type, chip_ver).
See RTL8822BU_DKMS.md for the per-step citations.
"""
from __future__ import annotations

import logging

from . import bb, cal, chipid, coex, efuse, firmware, led, mac, phy_cond, rf, txbf, usbphy
from . import constants as const

logger = logging.getLogger(__name__)


def rtl8822b_power_on(t, chip_ver: int, bMacPwrCtrlOn: bool) -> bool:
    """rtl8822b_power_on (rtl8822b_halinit.c:82-109); returns bMacPwrCtrlOn, which equals its _SUCCESS."""
    if bMacPwrCtrlOn:
        return True
    try:
        mac.power_on(t, chip_ver)
    except RuntimeError:
        return False
    return True


def rtl8822b_power_off(t, chip_ver: int, bMacPwrCtrlOn: bool) -> bool:
    """rtl8822b_power_off (rtl8822b_halinit.c:112-131); returns bMacPwrCtrlOn, FALSE once it runs."""
    if not bMacPwrCtrlOn:
        return False
    try:
        mac.power_off(t, chip_ver)
    except RuntimeError:
        logger.error("rtl8822b_power_off: Power OFF Fail!!")
    return False


def cold_bringup(t):
    """Run the full two-cycle cold init; return (chip_info, efuse_data)."""
    info = chipid.get_chip_info(t)         # HALMAC chip-id / cut (R 0xFC, R 0xF1)
    usbphy.phy_cfg_usb(t, info.chip_ver)   # USB3 intf-phy params
    t.version_id = chipid.read_chip_version(t)   # rtw chip-version (R 0xF0/0xF4/0x68)
    e = efuse.read_efuse(t)                # HALMAC physical EFUSE dump + PG parse

    # --- cycle 1: hal_read_mac_hidden_rpt (hal_com.c:1529-1594); rtl8822b_read_efuse ignores its result ---
    alloc = mac.set_trx_fifo_info()
    rsvd_boundary = const.RSVD_PG_BOUNDARY_FWDL     # txff_alloc.rsvd_boundary until init_trx_cfg
    bMacPwrCtrlOn = rtl8822b_power_on(t, info.chip_ver, False)
    t.write8(const.REG_C2HEVT_MSG_NORMAL, const.C2H_DEFEATURE_RSVD)
    t.not_xmitframe_fw_dl = 1
    # rtl8822b_fw_dl -> rtw_halmac_dlfw (rtl8822b_mac.c:106-158, hal_halmac.c:3964-4002)
    ret_fwdl = False
    bMacPwrCtrlOn = rtl8822b_power_on(t, info.chip_ver, bMacPwrCtrlOn)
    if bMacPwrCtrlOn:
        try:
            firmware.download(t, firmware.load_firmware_blob())
            rsvd_boundary = alloc.rsvd_boundary
            mac.init_mac_cfg(t, len(t.RtOutPipe))   # halmac_set_bulkout_num(d->RtNumOutPipes) hal_halmac.c:3495
            mac.init_mac_flow_tail(t)
            firmware.send_general_info(t, e.rfe_type, info.chip_ver,
                                       alloc.rsvd_fw_txbuf_addr - alloc.rsvd_boundary, alloc.rsvd_h2cq_addr)
            ret_fwdl = True
        except RuntimeError:
            pass
    t.not_xmitframe_fw_dl = 0
    mac_hidden_rpt = bytes(const.MAC_HIDDEN_RPT_LEN + const.MAC_HIDDEN_RPT_2_LEN)
    if ret_fwdl:
        mac_hidden_rpt = firmware.read_mac_hidden_rpt(t)
    chipid.c2h_mac_hidden_rpt_hdl(t, mac_hidden_rpt[:const.MAC_HIDDEN_RPT_LEN])
    # c2h_mac_hidden_rpt_2_hdl decodes only for 8188F/8188GTV (hal_com.c:1510-1521)
    bMacPwrCtrlOn = rtl8822b_power_off(t, info.chip_ver, bMacPwrCtrlOn)
    efuse.rtw_phydm_read_efuse(t, e.phy_map)
    # rtw_init_drv_sw (os_intfs.c:2937-2949)
    chipid.rtw_hal_rfpath_init(t)
    chipid.rtw_hal_runtime_trx_path_decision(t)
    # rtw_init_pwrctrl_priv (rtw_pwrctrl.c:2242,2259): HW_VAR_SET_RPWM (rtl8822bu_ops.c:82-94)
    rpwm = 0
    t.write8(const.REG_USB_HRPWM_8822B, rpwm & 0xC1)
    # rtw_hal_dm_init (os_intfs.c:3041): rtl8822b_phy_init_dm_priv -> Init_ODM_ComInfo (hal_dm.c:446)
    t.rf_table.eeprom_thermal = e.thermal_meter

    # --- cycle 2: rtl8822b_hal_init (the real init) ---
    mac.power_on(t, info.chip_ver)         # cold power-on (reuse)
    firmware.download(t, firmware.load_firmware_blob(), rsvd_boundary=rsvd_boundary)
    mac.init_mac_cfg(t, len(t.RtOutPipe))       # halmac_set_bulkout_num(d->RtNumOutPipes) hal_halmac.c:3495
    mac.init_mac_flow_tail(t)
    # _drv_enable_trx (hal_halmac.c:3543-3562,3620): bup is FALSE; rtw_start_drv_threads does no IO.
    if t.intf_start is not None:           # rtw_intf_start (os_intfs.c:3228-3233)
        t.intf_start()
    firmware.send_general_info(t, e.rfe_type, info.chip_ver,
                               alloc.rsvd_fw_txbuf_addr - alloc.rsvd_boundary, alloc.rsvd_h2cq_addr)
    mac.init_mac_register(t)               # PHYDM MAC-reg table
    mac.config_rx_info(t)                  # DRVINFO size + RCR app-physts
    mac.enable_bb_rf(t, e.log_map[0xCA])   # turn on BB/RF clocks
    bb.phy_parameter_init(t, post=False)   # PHYDM PRE_SETTING (OFDM/CCK off)
    bb.phy_bb_config(t)                    # BB phy-reg table
    cfg = phy_cond.PhyCondConfig(cut=info.chip_ver, rfe=e.rfe_type, package=t.PackageType)
    bb.phy_agc_config(t, cfg)              # BB AGC table (cut/rfe walker)
    bb.set_crystal_cap(t, e.crystal_cap)   # xtal-cap into 0x24/0x28
    rf.phy_rf_config(t, cfg)               # RF-A then RF-B radio tables
    bb.phy_parameter_init(t, post=True)    # PHYDM POST_SETTING (OFDM/CCK on)
    usbphy.init_usb_cfg(t)                 # init_interface_cfg: RX-DMA burst mode + drop-data
    t.read32(const.REG_RCR)                # hal_init tail: HW_VAR_RCR sync read-back
    cal.config_trx_mode(t, tx_path=t.txpath, rx_path=t.rxpath, sel_1ss=t.txpath_nss[0],  # rtw_phydm_config_trx_path
                        rfe_type=e.rfe_type, cut=info.chip_ver)
    cal.aac_check(t)                       # one-off AAC check (RF_A 0xC9) before the DM init
    cal.rfe_init(t)                        # phydm_rfe_8822b_init: RFE pin mux (DM init start)
    st = cal.DmState()                     # PHYDM software state seeded here, used by dc_cancellation
    cal.common_info_self_init(t, e.rfe_type)   # cck_setting + rf_path_rx_enable + SoML RxHP seed
    cal.dig_init(t)                        # phydm_dig_init: DIG/IGI seed (RX detection)
    cal.cck_pd_init(t)                     # phydm_cck_pd_init: CCK packet-detection threshold
    cal.env_monitor_init(t)                # phydm_env_monitor_init: NHM + CLM + FAHM env-monitor
    cal.adaptivity_init(t)                 # phydm_adaptivity_init: EDCCA seed
    cal.ra_info_init(t)                    # phydm_ra_info_init: rate-adaptation + ARFR tables
    # phydm_rssi_monitor_init is a software no-op.
    cal.cfo_tracking_init(t)               # phydm_cfo_tracking_init: crystal-cap-by-WiFi (0x10[6])
    cal.rf_init(t)                         # phydm_rf_init: tx-power-track init (get_swing_index 0xc1c)
    cal.dc_cancellation(t, st)             # phydm_dc_cancellation: RX DC-offset measure + cancel
    cal.tx_current_calibration(t, e.pa_bias[0], e.pa_bias[1])  # phydm_txcurrentcalibration (TxA bias)
    cal.get_pa_bias_offset(t, e.phy_map)   # phydm_get_pa_bias_offset: PG PA-bias (0x3D5/6) -> RF 0x3f
    cal.psd_init(t)                        # phydm_psd_init: PSD-tool HW params (0x910) — odm_dm_init tail
    # --- rtl8822b_init tail (after rtw_phydm_init): post-phydm one-time HW seeding ---
    txbf.phy_bf_init(t)                    # rtl8822b_phy_bf_init: MU-MIMO/sounding default seed
    coex.wifi_only_hw_config(t)            # rtw_btcoex_wifionly_hw_config: wifi-only antenna/RFE seed
    mac.init_misc(t)                       # rtl8822b_init_misc: CAM/RCR/sec-en/TXQ/AMPDU MAC misc
    led.hal_init_misc(t)                   # rtl8822bu_init (rtl8822bu_halinit.c:203-205)
    return info, e
