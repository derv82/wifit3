"""Core setup of the rtw89 driver (core.c)."""
import logging

import usb.core

from .chan import rtw89_chan_get, rtw89_entity_recalc, rtw89_get_entity_state, rtw89_set_entity_state
from .constants import (
    BTC_MODE_NORMAL, BTC_RFCTRL_WL_OFF, BTC_RFCTRL_WL_ON, B_AX_CHIP_VER_MASK, CHIP_CAV, CHIP_CBV, DEFAULT_AX_RX_FLTR,
    MLO_DBCC_NOT_SUPPORT, RFREG_MASK, RF_PATH_NUM_8852A, RR_CFGCH, RR_CFGCH_BAND0, RR_CFGCH_CH, RR_SYNFB, RR_VCO,
    RR_VCO_SEL, RR_VCO_STS, RTL8852A, RTW89_CHANCTX_0, RTW89_FLAG_RUNNING, RTW89_PHY_0, RTW89_PHY_NUM, RTW89_QTA_SCC,
    RTW89_QUIRK_THERMAL_PROT_110C, RTW89_QUIRK_THERMAL_PROT_120C, RTW89_R32_DEAD, R_AX_GPIO0_7_FUNC_SEL, R_AX_SYS_CFG1,
)
from .coex import (
    rtw89_btc_init, rtw89_btc_ntfy_init, rtw89_btc_ntfy_poweroff, rtw89_btc_ntfy_poweron, rtw89_btc_ntfy_radio_state,
    rtw89_btc_ntfy_switch_band,
)
from .efuse import rtw89_parse_efuse_map_ax, rtw89_parse_phycap_map_ax
from .firmware import rtw89_early_fw_feature_recognize, rtw89_fw_h2c_fw_log
from .led import rtw89_led_init
from .mac import (
    rtw8852a_set_channel_mac, rtw89_chip_reset_bb_rf, rtw89_mac_cfg_ppdu_status_ax, rtw89_mac_flush_txq, rtw89_mac_init,
    rtw89_mac_partial_init, rtw89_mac_pwr_off, rtw89_mac_pwr_on, rtw89_mac_resume_sch_tx, rtw89_mac_setup_phycap,
    rtw89_mac_stop_sch_tx, rtw89_mac_update_rts_threshold,
)
from .phy import (
    rtw8852a_adc_en, rtw8852a_bb_reset_all, rtw8852a_bb_reset_en, rtw8852a_bb_sethw, rtw8852a_dfs_en,
    rtw8852a_power_trim, rtw8852a_set_channel_bb, rtw8852a_set_txpwr, rtw8852a_set_txpwr_ctrl,
    rtw8852a_tssi_cont_en_phyidx, rtw89_phy_cfo_init, rtw89_phy_cfo_track, rtw89_phy_dig, rtw89_phy_dig_init,
    rtw89_phy_edcca_init, rtw89_phy_edcca_track, rtw89_phy_env_monitor_init, rtw89_phy_env_monitor_track,
    rtw89_phy_init_bb_afe, rtw89_phy_init_bb_reg, rtw89_phy_init_rf_nctl, rtw89_phy_init_rf_reg,
    rtw89_phy_nhm_setting_init, rtw89_phy_stat_init, rtw89_phy_stat_thermal_update, rtw89_physts_parsing_init,
    rtw89_read_rf,
)
from .regd import rtw89_regd_init_hint
from .rfk import _wait_rx_mode, rtw8852a_dpk_track, rtw8852a_rfk_channel, rtw8852a_rfk_init, rtw8852a_tssi_scan
from .state import rtw89_chan, rtw89_channel_help_params, rtw89_dev
from .tables import rtw8852a_chip_info, rtw8852a_usb_info
from .txpwr import rtw89_fw_load_txpwr_byrate, rtw89_load_rfe_data_from_fw

logger = logging.getLogger(__name__)


def rtw89_alloc_ieee80211_hw(udev: usb.core.Device) -> rtw89_dev:
    """With rtw89_usb_probe's rtwusb / hci setup (usb.c:1267-1278)."""
    firmware, fw_format = rtw89_early_fw_feature_recognize(rtw8852a_chip_info)
    rtwdev = rtw89_dev(udev, rtw8852a_chip_info, rtw8852a_usb_info)
    rtwdev.fw.req.firmware = firmware
    rtwdev.fw.fw_format = fw_format
    rtwdev.hci.tx_rpt_enabled = True
    return rtwdev


def rtw89_core_ppdu_sts_init(rtwdev: rtw89_dev) -> None:
    for i in range(RTW89_PHY_NUM):
        rtwdev.ppdu_sts.curr_rx_ppdu_cnt[i] = 0xFF      # U8_MAX


def rtw89_core_init(rtwdev: rtw89_dev) -> None:
    rtwdev.quirks |= rtwdev.chip.default_quirks
    rtwdev.total_sta_assoc = 0
    rtw89_core_ppdu_sts_init(rtwdev)
    rtwdev.hal.rx_fltr = DEFAULT_AX_RX_FLTR
    rtwdev.dbcc_en = False
    rtwdev.mlo_dbcc_mode = MLO_DBCC_NOT_SUPPORT
    rtwdev.mac.qta_mode = RTW89_QTA_SCC


def rtw89_read_chip_ver(rtwdev: rtw89_dev) -> None:
    cv = rtwdev.read32_mask(R_AX_SYS_CFG1, B_AX_CHIP_VER_MASK)
    if rtwdev.chip.chip_id == RTL8852A and cv <= CHIP_CBV:
        if rtwdev.read32(R_AX_GPIO0_7_FUNC_SEL) == RTW89_R32_DEAD:
            cv = CHIP_CAV
        else:
            cv = CHIP_CBV
    rtwdev.hal.cv = cv


def rtw89_core_setup_phycap(rtwdev: rtw89_dev) -> None:
    rtwdev.hal.support_cckpd = rtwdev.hal.cv > CHIP_CBV
    rtwdev.hal.support_igi = rtwdev.hal.cv <= CHIP_CBV
    if rtwdev.quirks & 1 << RTW89_QUIRK_THERMAL_PROT_120C:
        rtwdev.hal.thermal_prot_th = rtwdev.chip.thermal_th[1]
    elif rtwdev.quirks & 1 << RTW89_QUIRK_THERMAL_PROT_110C:
        rtwdev.hal.thermal_prot_th = rtwdev.chip.thermal_th[0]
    else:
        rtwdev.hal.thermal_prot_th = 0


def rtw89_core_setup_rfe_parms(rtwdev: rtw89_dev) -> None:
    """The 8852A has no rfe_parms_conf (rtw8852a.c:2399), and its dflt_parms are the compiled tables that the
    firmware's replace: see rtw89_fw_recognize_elements."""
    rtwdev.rfe_parms = rtw89_load_rfe_data_from_fw(rtwdev)
    rtw89_fw_load_txpwr_byrate(rtwdev)      # rtw89_load_txpwr_table(rfe_parms->byr_tbl)


def rtw89_chip_efuse_info_setup(rtwdev: rtw89_dev) -> int:
    """No rtw89_hci_mac_pre_deinit at the end: it does nothing on USB (usb.c:824)."""
    ret = rtw89_mac_partial_init(rtwdev)
    if ret:
        return ret
    ret = rtw89_parse_efuse_map_ax(rtwdev)
    if ret:
        return ret
    ret = rtw89_parse_phycap_map_ax(rtwdev)
    if ret:
        return ret
    ret = rtw89_mac_setup_phycap(rtwdev)
    if ret:
        return ret
    rtw89_core_setup_phycap(rtwdev)
    return 0


def rtw8852a_fem_setup(rtwdev: rtw89_dev) -> None:
    rfe_type = rtwdev.efuse.rfe_type
    if rfe_type in (11, 12, 17, 18, 51, 53):
        rtwdev.fem.epa_2g = True
        rtwdev.fem.elna_2g = True
    if rfe_type in (11, 12, 17, 18, 51, 53, 9, 10, 15, 16):
        rtwdev.fem.epa_5g = True
        rtwdev.fem.elna_5g = True


def rtw89_chip_board_info_setup(rtwdev: rtw89_dev) -> None:
    rtw8852a_fem_setup(rtwdev)


def rtw89_core_rfkill_init(rtwdev: rtw89_dev) -> None:
    regs = rtwdev.chip.rfkill_init
    rtwdev.write16_mask(regs.pinmux.addr, regs.pinmux.mask, regs.pinmux.data)
    rtwdev.write16_mask(regs.mode.addr, regs.mode.mask, regs.mode.data)


def rtw89_core_register(rtwdev: rtw89_dev) -> None:
    """With rtw89_core_register_hw; its supported bands are RTL8852AUDriver.SUPPORTED_CHANNELS. No rfkill polling.
    No rtw89_phy_dm_init_data: its noise history is only read by the cfg80211 survey (mac80211.c:2014)."""
    rtw89_regd_init_hint(rtwdev)
    rtw89_core_rfkill_init(rtwdev)
    rtw89_btc_init(rtwdev)
    rtw89_led_init(rtwdev)


def rtw89_phy_dm_init(rtwdev: rtw89_dev) -> None:
    """phy.c:8327. No rtw89_phy_diag_init: only debugfs shows its counters. The other steps left out do nothing on the
    8852A: bb_wrap, ch_info, ul_tb, antdiv (one RF path only, mac.c:3264), rfe_gpio, rfk_hw_init, cfg_txrx_path."""
    rtw89_phy_stat_init(rtwdev)
    rtw8852a_bb_sethw(rtwdev)
    rtw89_phy_env_monitor_init(rtwdev)
    rtw89_phy_nhm_setting_init(rtwdev)
    rtw89_physts_parsing_init(rtwdev)
    rtw89_phy_dig_init(rtwdev)
    rtw89_phy_cfo_init(rtwdev)
    rtw89_phy_edcca_init(rtwdev)
    rtw89_phy_init_rf_nctl(rtwdev)
    rtw8852a_rfk_init(rtwdev)
    rtw8852a_set_txpwr_ctrl(rtwdev)
    rtw8852a_power_trim(rtwdev)


def rtw89_core_start(rtwdev: rtw89_dev) -> int:
    """rtw89_mac_preinit is rtw89_mac_pwr_on: AX chips have no mac_func_en (mac.c:7501). The 8852A has no bb_preinit,
    bb_postinit or rfk_init_late, and AX chips have no set_edcca_mode or cfg_phy_rpt. rtw89_hci_start does nothing on
    USB, and init_ba_cam is only for RTW89_BACAM_V0_EXT chips. RTL8852AUDriver.connect() starts track_work."""
    ret = rtw89_mac_pwr_on(rtwdev)
    if ret:
        logger.error("mac preinit fail, ret: %d", ret)
        return ret

    rtw89_phy_init_bb_afe(rtwdev)

    ret = rtw89_mac_init(rtwdev)
    if ret:
        logger.error("mac init fail, ret:%d", ret)
        return ret

    rtw89_btc_ntfy_poweron(rtwdev)

    rtw89_chip_reset_bb_rf(rtwdev)
    rtw89_phy_init_bb_reg(rtwdev)
    rtw89_phy_init_rf_reg(rtwdev)

    rtw89_btc_ntfy_init(rtwdev, BTC_MODE_NORMAL)

    rtw89_phy_dm_init(rtwdev)

    rtw89_mac_cfg_ppdu_status_ax(rtwdev, True)
    rtw89_mac_update_rts_threshold(rtwdev)

    rtwdev.flags.add(RTW89_FLAG_RUNNING)

    rtw89_btc_ntfy_radio_state(rtwdev, BTC_RFCTRL_WL_ON)
    rtw89_fw_h2c_fw_log(rtwdev)
    return 0


def rtw89_core_stop(rtwdev: rtw89_dev) -> None:
    """Leaves the card as the probe does: MAC off, registers reachable. No works to cancel: RTL8852AUDriver.close() ends
    track_work, and c2h_work does nothing without RTW89_FLAG_RUNNING. rtw89_hci_flush_queues, _stop, _deinit and _reset
    have nothing to do: no TX URB outlives rtw89_ops_tx."""
    if RTW89_FLAG_RUNNING not in rtwdev.flags:
        return
    rtw89_btc_ntfy_radio_state(rtwdev, BTC_RFCTRL_WL_OFF)
    rtwdev.flags.discard(RTW89_FLAG_RUNNING)
    rtw89_btc_ntfy_poweroff(rtwdev)
    rtw89_mac_flush_txq(rtwdev)
    rtw89_mac_pwr_off(rtwdev)


def rtw89_track_work(rtwdev: rtw89_dev, scan: bool, skip_rfk: bool) -> None:
    """scan, skip_rfk: those of the last tune. The C has neither: it runs every step on every channel.
    - While scan-hopping, only the temperature: a measurement would span several channels, and rtw89_phy_dig never takes
      back what a noisy one raised. It skips its first run after the hops for the same reason (bypass_dig). The next
      calibration needs the temperature (_dpk_get_thermal).
    - No rtw8852a_dpk_track after a tune that skipped the calibrations: its base values are another channel's.
    Left out, because without a station they change nothing:
    - rtw89_traffic_stats_track, and the counting in RX and TX: feeds rtw89_btc_ntfy_wl_sta,
      rtw89_phy_cfo_track and rtw89_phy_edcca_diag, which do nothing with it, power save, and debugfs.
    - rtw89_btc_ntfy_wl_sta: goes through the stations. Its own part only clears a scoreboard bit that is never set.
    - rtw89_phy_stat_track but for the temperature: thermal protection is off (default_quirks), the rest is per station
      or debugfs.
    - bf_monitor, bcn, ra, tx_path_div, antdiv, ul_tb, sar, chanctx and mlo: stations, two channels, or other chips.
    - _tssi_track: see rtw8852a_tssi. rtw89_core_rfkill_poll: wifit3 never reads the radio switch."""
    rtw89_phy_stat_thermal_update(rtwdev)
    if scan:
        return
    rtw89_phy_env_monitor_track(rtwdev)
    rtw89_phy_dig(rtwdev)
    if not skip_rfk:
        rtw8852a_dpk_track(rtwdev)
    rtw89_phy_cfo_track(rtwdev)
    rtw89_phy_edcca_track(rtwdev)


def rtw8852a_set_channel(rtwdev: rtw89_dev, chan: rtw89_chan) -> None:
    rtw8852a_set_channel_mac(rtwdev, chan)
    rtw8852a_set_channel_bb(rtwdev, chan)


def rtw8852a_set_channel_help(rtwdev: rtw89_dev, enter: bool, p: rtw89_channel_help_params) -> None:
    if enter:
        _, p.tx_en = rtw89_mac_stop_sch_tx(rtwdev)
        rtw89_mac_cfg_ppdu_status_ax(rtwdev, False)
        rtw8852a_dfs_en(rtwdev, False)
        rtw8852a_tssi_cont_en_phyidx(rtwdev, False)
        rtw8852a_adc_en(rtwdev, False)
        rtw8852a_bb_reset_en(rtwdev, False)
    else:
        rtw89_mac_cfg_ppdu_status_ax(rtwdev, True)
        rtw8852a_adc_en(rtwdev, True)
        rtw8852a_dfs_en(rtwdev, True)
        rtw8852a_tssi_cont_en_phyidx(rtwdev, True)
        rtw8852a_bb_reset_en(rtwdev, True)
        rtw89_mac_resume_sch_tx(rtwdev, p.tx_en)


def rtw89_core_rfk_record(rtwdev: rtw89_dev) -> None:
    """The start only, and nothing is kept: the end moves on to the next record, and only debugfs shows them."""
    for path in range(RF_PATH_NUM_8852A):
        ch = rtw89_read_rf(rtwdev, path, RR_CFGCH, RR_CFGCH_BAND0 | RR_CFGCH_CH)
        cv = rtw89_read_rf(rtwdev, path, RR_VCO, RR_VCO_SEL | RR_VCO_STS)
        c5 = rtw89_read_rf(rtwdev, path, RR_SYNFB, RFREG_MASK)
        logger.debug("RFK S%d: ch 0x%x, cv 0x%x, c5 0x%x", path, ch, cv, c5)


def rtw89_chip_rfk_channel(rtwdev: rtw89_dev) -> None:
    """No prehdl_link: not on AX chips."""
    rtw89_core_rfk_record(rtwdev)
    rtw8852a_rfk_channel(rtwdev)


def rtw89_chip_rfk_channel_for_pure_mon_vif(rtwdev: rtw89_dev) -> None:
    if rtwdev.pure_monitor_mode_vif is None:
        return
    rtw89_chip_rfk_channel(rtwdev)


def __rtw89_set_channel(rtwdev: rtw89_dev, scan: bool) -> None:
    """scan: a tune while scan-hopping, which leaves out the calibrations the C runs on every tune (core.c:605)."""
    entity_active = rtw89_get_entity_state(rtwdev, RTW89_PHY_0)
    chan_rcd = rtwdev.hal.chanctx[RTW89_CHANCTX_0].rcd
    chan = rtw89_chan_get(rtwdev, RTW89_CHANCTX_0)
    bak = rtw89_channel_help_params()

    rtw8852a_set_channel_help(rtwdev, True, bak)
    rtw8852a_set_channel(rtwdev, chan)
    rtw8852a_set_txpwr(rtwdev, chan)
    rtw8852a_set_channel_help(rtwdev, False, bak)

    if not entity_active or chan_rcd.band_changed:
        rtw89_btc_ntfy_switch_band(rtwdev)
        rtw8852a_tssi_scan(rtwdev)

    rtw89_set_entity_state(rtwdev, RTW89_PHY_0, True)

    if scan:
        # Not in the C: without the calibrations or this reset, RX is often deaf on 5 GHz.
        _, tx_en = rtw89_mac_stop_sch_tx(rtwdev)
        _wait_rx_mode(rtwdev)
        rtw8852a_bb_reset_all(rtwdev)
        rtw89_mac_resume_sch_tx(rtwdev, tx_en)
    else:
        rtw89_chip_rfk_channel_for_pure_mon_vif(rtwdev)


def rtw89_set_channel(rtwdev: rtw89_dev, scan: bool) -> None:
    """AX chips tune RTW89_PHY_0 only. Can't fail: rtw89_entity_recalc's mode is always valid."""
    rtw89_entity_recalc(rtwdev)
    __rtw89_set_channel(rtwdev, scan)


def rtw89_core_acquire_bit_map(addr: set[int], size: int) -> int:
    """Returns the first free bit, now taken, or size."""
    bit = next((bit for bit in range(size) if bit not in addr), size)
    if bit < size:
        addr.add(bit)
    return bit


def rtw89_acquire_mac_id(rtwdev: rtw89_dev) -> int:
    """RTW89_MAX_MAC_ID_NUM, which is the 8852A's support_macid_num, if none is free."""
    return rtw89_core_acquire_bit_map(rtwdev.mac_id_map, rtwdev.chip.support_macid_num)
