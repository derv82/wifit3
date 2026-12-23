"""Device state of the rtw89 driver (core.h)."""
import asyncio
import logging
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, NamedTuple, Optional

import usb.core

from .constants import (
    BTC_ALL_BT, BTC_ALL_BT_EZL, BTC_NCNT_NUM, BTC_RF_NUM, CFO_TRACK_MAX_USER, CXTD_OFF, LNA_GAIN_NUM,
    NUM_OF_RTW89_CHANCTX, RF_PATH_MAX, RF_PATH_NUM_8852A, RTW89_BAND_2G, RTW89_BAND_NUM,
    RTW89_BE_BTC_WL_MAX_ROLE_NUMBER, RTW89_BYR_BW_NUM, RTW89_CHANNEL_WIDTH_20, RTW89_DACK_IDX_NR, RTW89_DACK_MSBK_NR,
    RTW89_DACK_PATH_NR, RTW89_DMA_CH_NUM, RTW89_DPK_BKUP_NUM, RTW89_FW_TXPWR_TRK_TYPE_NR, RTW89_HCI_DLE_TYPE_USB2,
    RTW89_IFS_CLM_NUM, RTW89_IQK_PATH_NR, RTW89_MAC_0, RTW89_MAC_NUM, RTW89_NET_TYPE_NO_LINK, RTW89_NSS_HEDCM_NUM,
    RTW89_NSS_NUM, RTW89_OFDMA_NUM, RTW89_PHY_0, RTW89_PHY_1, RTW89_PHY_NUM, RTW89_QTA_SCC, RTW89_RATE_CCK_NUM,
    RTW89_RATE_HEDCM_NUM, RTW89_RATE_OFDM_NUM, RTW89_SELF_ROLE_CLIENT, RTW89_WIFI_ROLE_NONE, TIA_GAIN_NUM,
    TSSI_CCK_CH_GROUP_NUM, TSSI_MCS_CH_GROUP_NUM, TSSI_TRIM_CH_GROUP_NUM,
)
# Renamed: a class body mangles names that start with two underscores.
from .constants import __RTW89_RATE_MCS_NUM as RTW89_RATE_MCS_NUM, __RTW89_RATE_OFFSET_NUM as RTW89_RATE_OFFSET_NUM
from .tables import (
    ieee80211_channel, rtw89_btc_fbtc_slot, rtw89_btc_fbtc_tdma, rtw89_btc_ver, rtw89_channels_2ghz, rtw89_chip_info,
    rtw89_hfc_ch_cfg, rtw89_hfc_prec_cfg, rtw89_hfc_pub_cfg, rtw89_regd, rtw89_usb_info, rtw89_ww_regd, t_def,
)
from .transport import RTL8852AUTransport

logger = logging.getLogger(__name__)


@dataclass
class cfg80211_chan_def:
    """No width: always 20 MHz."""
    chan: ieee80211_channel


@dataclass
class rtw89_chan:
    """All zeros until the first tune, then from rtw89_chan_create."""
    channel: int = 0
    primary_channel: int = 0
    band_type: int = RTW89_BAND_2G
    band_width: int = RTW89_CHANNEL_WIDTH_20
    freq: int = 0               # MHz
    subband_type: int = 0       # enum rtw89_subband
    tx_comp_band: int = 0       # enum rtw89_tx_comp_band
    pri_ch_idx: int = 0         # enum rtw89_sc_offset
    pri_sb_idx: int = 0
    rfsi_band: int = 0          # enum rtw89_rfsi_ctrl_band


@dataclass
class rtw89_chan_rcd:
    prev_primary_channel: int = 0
    prev_band_type: int = RTW89_BAND_2G
    band_changed: bool = False


@dataclass
class rtw89_chanctx:
    """chandef: until the first tune, what rtw89_config_default_chandef (chan.c:298) sets."""
    chandef: cfg80211_chan_def = field(default_factory=lambda: cfg80211_chan_def(rtw89_channels_2ghz[0]))
    chan: rtw89_chan = field(default_factory=rtw89_chan)
    rcd: rtw89_chan_rcd = field(default_factory=rtw89_chan_rcd)


@dataclass
class rtw89_channel_help_params:
    tx_en: int = 0


@dataclass
class rtw89_hal:
    cv: int = 0
    aid: int = 0                # only read from the chip on BE chips (core.c:7225)
    rx_fltr: int = 0
    antenna_tx: int = 0         # bitmap of enum rtw89_rf_path_bit; 0 means every path
    antenna_rx: int = 0
    tx_nss: int = 0
    rx_nss: int = 0
    tx_path_diversity: bool = False
    support_cckpd: bool = False
    support_igi: bool = False
    thermal_prot_th: int = 0
    thermal_prot_lv: int = 0
    thermal_prot_vlv: int = 0
    entity_active: list[bool] = field(default_factory=lambda: [False] * RTW89_PHY_NUM)
    chanctx: list[rtw89_chanctx] = field(
        default_factory=lambda: [rtw89_chanctx() for _ in range(NUM_OF_RTW89_CHANCTX)])


@dataclass
class rtw89_hci_info:
    dle_type: int = RTW89_HCI_DLE_TYPE_USB2
    tx_rpt_enabled: bool = False


@dataclass
class rtw89_dle_info:
    qta_mode: int = RTW89_QTA_SCC
    ple_pg_size: int = 0
    c0_rx_qta: int = 0
    c1_rx_qta: int = 0


@dataclass
class rtw89_hfc_ch_info:
    aval: int = 0
    used: int = 0


@dataclass
class rtw89_hfc_pub_info:
    g0_used: int = 0
    g1_used: int = 0
    g0_aval: int = 0
    g1_aval: int = 0
    pub_aval: int = 0
    wp_aval: int = 0


@dataclass
class rtw89_hfc_param:
    """The cfg members are None until hfc_reset_param."""
    en: bool = False
    h2c_en: bool = False
    mode: int = 0
    ch_cfg: Optional[tuple[rtw89_hfc_ch_cfg, ...]] = None
    ch_info: list[rtw89_hfc_ch_info] = field(
        default_factory=lambda: [rtw89_hfc_ch_info() for _ in range(RTW89_DMA_CH_NUM)])
    pub_cfg: Optional[rtw89_hfc_pub_cfg] = None
    pub_info: rtw89_hfc_pub_info = field(default_factory=rtw89_hfc_pub_info)
    prec_cfg: Optional[rtw89_hfc_prec_cfg] = None


@dataclass
class rtw89_mac_info:
    dle_info: rtw89_dle_info = field(default_factory=rtw89_dle_info)
    hfc_param: rtw89_hfc_param = field(default_factory=rtw89_hfc_param)
    qta_mode: int = RTW89_QTA_SCC


@dataclass
class rtw89_fw_req_info:
    firmware: Optional[bytes] = None


@dataclass
class rtw89_fw_suit:
    type: int = 0
    data: bytes = b""
    major_ver: int = 0
    minor_ver: int = 0
    sub_ver: int = 0
    sub_idex: int = 0
    cmd_ver: int = 0
    hdr_ver: int = 0
    commitid: int = 0


def RTW89_FW_SUIT_VER_CODE(s: rtw89_fw_suit) -> int:
    return s.major_ver << 24 | s.minor_ver << 16 | s.sub_ver << 8 | s.sub_idex


@dataclass
class rtw89_fw_secure:
    secure_boot: bool = False
    can_mss_v1: bool = False
    can_mss_v0: bool = False
    mss_dev_type: int = 0
    mss_cust_idx: int = 0
    mss_key_num: int = 0
    mss_idx: int = 0        # v0


@dataclass
class rtw89_phy_table:
    """regs: (addr, data) of each rtw89_reg2_def. No config: rtw89_phy_config_rf_reg for every 8852A radio table."""
    regs: list[tuple[int, int]]
    rf_path: int = 0


@dataclass
class rtw89_fw_txpwr_track_cfg:
    """delta[type][subband]: DELTA_SWINGIDX_SIZE s8 values. type: enum rtw89_fw_txpwr_trk_type."""
    delta: list[list[tuple[int, ...]]] = field(default_factory=lambda: [[] for _ in range(RTW89_FW_TXPWR_TRK_TYPE_NR)])


@dataclass
class rtw89_fw_elm_info:
    bb_tbl: Optional[rtw89_phy_table] = None
    rf_radio: list[Optional[rtw89_phy_table]] = field(default_factory=lambda: [None] * RF_PATH_MAX)
    rf_nctl: Optional[rtw89_phy_table] = None
    txpwr_trk: Optional[rtw89_fw_txpwr_track_cfg] = None
    afe: Optional[bytes] = None     # the element's array of struct rtw89_phy_afe_info


@dataclass
class rtw89_fw_info:
    req: rtw89_fw_req_info = field(default_factory=rtw89_fw_req_info)
    fw_format: int = -1
    h2c_seq: int = 0
    h2c_counter: int = 0
    c2h_counter: int = 0
    normal: rtw89_fw_suit = field(default_factory=rtw89_fw_suit)
    sec: rtw89_fw_secure = field(default_factory=rtw89_fw_secure)
    feature_map: set[int] = field(default_factory=set)      # enum rtw89_fw_feature
    elm_info: rtw89_fw_elm_info = field(default_factory=rtw89_fw_elm_info)


@dataclass
class rtw89_efuse:
    xtal_cap: int = 0
    addr: bytes = bytes(6)
    rfe_type: int = 0
    country_code: bytes = bytes(2)


@dataclass
class rtw89_fem_info:
    elna_2g: bool = False
    elna_5g: bool = False
    epa_2g: bool = False
    epa_5g: bool = False


@dataclass
class rtw89_txpwr_byrate:
    """s8 values. mcs and hedcm: [ofdma][nss][idx]."""
    cck: list[int] = field(default_factory=lambda: [0] * RTW89_RATE_CCK_NUM)
    ofdm: list[int] = field(default_factory=lambda: [0] * RTW89_RATE_OFDM_NUM)
    mcs: list[list[list[int]]] = field(default_factory=lambda: [
        [[0] * RTW89_RATE_MCS_NUM for _ in range(RTW89_NSS_NUM)] for _ in range(RTW89_OFDMA_NUM)])
    hedcm: list[list[list[int]]] = field(default_factory=lambda: [
        [[0] * RTW89_RATE_HEDCM_NUM for _ in range(RTW89_NSS_HEDCM_NUM)] for _ in range(RTW89_OFDMA_NUM)])
    offset: list[int] = field(default_factory=lambda: [0] * RTW89_RATE_OFFSET_NUM)
    trap: list[int] = field(default_factory=lambda: [0])


class rtw89_txpwr_conf(NamedTuple):
    rfe_type: int
    ent_sz: int
    data: bytes     # num_ents entries


@dataclass
class rtw89_txpwr_rule_2ghz:
    """s8 values. lmt: [bw][ntx][rs][bf][regd][ch_idx]. lmt_ru: [ru][ntx][regd][ch_idx]."""
    lmt: list[list[list[list[list[list[int]]]]]] = field(default_factory=list)
    lmt_ru: list[list[list[list[int]]]] = field(default_factory=list)


@dataclass
class rtw89_txpwr_rule_5ghz:
    """Indexed as rtw89_txpwr_rule_2ghz."""
    lmt: list[list[list[list[list[list[int]]]]]] = field(default_factory=list)
    lmt_ru: list[list[list[list[int]]]] = field(default_factory=list)


@dataclass
class rtw89_rfe_parms:
    """No 6 GHz rules: the 8852A has no such band. No rule_da / has_da: read only when chip->support_ant_gain is
    set (phy.c:2420), which it isn't. No tx_shape: only other chips read it."""
    rule_2ghz: rtw89_txpwr_rule_2ghz = field(default_factory=rtw89_txpwr_rule_2ghz)
    rule_5ghz: rtw89_txpwr_rule_5ghz = field(default_factory=rtw89_txpwr_rule_5ghz)


@dataclass
class rtw89_tssi_info:
    """tssi_trim, tssi_cck and tssi_mcs are s8. No default_txagc_offset: only a mac80211 scan puts it back
    (rtw8852a_rfk.c:3865). No extra_ofst, tssi_tracking_check or base_thermal: tracking never starts, see rtw8852a_tssi."""
    thermal: list[int] = field(default_factory=lambda: [0] * RF_PATH_MAX)
    tssi_trim: list[list[int]] = field(
        default_factory=lambda: [[0] * TSSI_TRIM_CH_GROUP_NUM for _ in range(RF_PATH_MAX)])
    tssi_cck: list[list[int]] = field(
        default_factory=lambda: [[0] * TSSI_CCK_CH_GROUP_NUM for _ in range(RF_PATH_MAX)])
    tssi_mcs: list[list[int]] = field(
        default_factory=lambda: [[0] * TSSI_MCS_CH_GROUP_NUM for _ in range(RF_PATH_MAX)])


@dataclass
class rtw89_power_trim_info:
    pg_thermal_trim: bool = False
    pg_pa_bias_trim: bool = False
    thermal_trim: list[int] = field(default_factory=lambda: [0] * RF_PATH_MAX)
    pa_bias_trim: list[int] = field(default_factory=lambda: [0] * RF_PATH_MAX)


@dataclass
class rtw89_regulatory_info:
    """regd: until rtw89_regd_init_hint, what cfg80211's world domain sets when the wiphy registers."""
    regd: rtw89_regd = rtw89_ww_regd


@dataclass
class rtw89_btc_bt_txpwr_desc:
    br_dbm: int = 0
    le_dbm: int = 0


@dataclass
class rtw89_btc_bt_link_info:
    bt_txpwr_desc: rtw89_btc_bt_txpwr_desc = field(default_factory=rtw89_btc_bt_txpwr_desc)


@dataclass
class rtw89_btc_bool_sta_chg:
    now: bool = False


@dataclass
class rtw89_btc_bt_info:
    link_info: rtw89_btc_bt_link_info = field(default_factory=rtw89_btc_bt_link_info)
    link_info_56g: rtw89_btc_bt_link_info = field(default_factory=rtw89_btc_bt_link_info)
    enable: rtw89_btc_bool_sta_chg = field(default_factory=rtw89_btc_bool_sta_chg)
    ant_iso_to_wl: int = 0
    run_patch_code: bool = False


@dataclass
class rtw89_btc_extsoc_info:
    max_tx_pwr: int = 0
    ant_iso_to_wl: int = 0
    func_type: int = 0      # 0: none, 1: zigbee, 2: LTE


@dataclass
class rtw89_btc_wl_state_map:
    """No lps: always BTC_LPS_OFF, wifit3 has no power save."""
    rf_off: bool = False
    rf_off_pre: bool = False
    init_ok: bool = False


@dataclass
class rtw89_btc_wl_rfk_info:
    """No type, path_map or phy_map: the 8852A's coex only prints them."""
    state: int = 0          # enum btc_wl_rfk_state
    band: int = 0           # enum rtw89_band


@dataclass
class rtw89_btc_wl_rlink:
    """No connected: a monitor role never links. The members left out are 0 without a link."""
    pid: int = 0
    phy: int = 0
    rf_band: int = 0        # enum rtw89_band
    bw: int = 0             # enum rtw89_bandwidth
    role: int = 0           # enum rtw89_wifi_role
    ch: int = 0


@dataclass
class rtw89_btc_wl_role_info:
    """rlink: [role][mac_idx]. The members left out are 0 without a link."""
    rlink: list[list[rtw89_btc_wl_rlink]] = field(default_factory=lambda: [
        [rtw89_btc_wl_rlink() for _ in range(RTW89_MAC_NUM)] for _ in range(RTW89_BE_BTC_WL_MAX_ROLE_NUMBER)])
    link_mode: list[int] = field(default_factory=lambda: [0] * RTW89_MAC_NUM)       # enum btc_wl_link_mode_v1


@dataclass
class rtw89_btc_wl_info:
    """scbd, scbd_chg: indexed by enum rtw89_fbtc_bt_index."""
    status: rtw89_btc_wl_state_map = field(default_factory=rtw89_btc_wl_state_map)
    rfk_info: rtw89_btc_wl_rfk_info = field(default_factory=rtw89_btc_wl_rfk_info)
    role_info: rtw89_btc_wl_role_info = field(default_factory=rtw89_btc_wl_role_info)
    coex_mode: int = 0      # enum btc_mode
    scbd_chg: list[bool] = field(default_factory=lambda: [False] * BTC_ALL_BT)
    scbd: list[int] = field(default_factory=lambda: [0] * BTC_ALL_BT)


@dataclass
class rtw89_btc_cx:
    wl: rtw89_btc_wl_info = field(default_factory=rtw89_btc_wl_info)
    bt0: rtw89_btc_bt_info = field(default_factory=rtw89_btc_bt_info)
    bt1: rtw89_btc_bt_info = field(default_factory=rtw89_btc_bt_info)
    bt_ext: rtw89_btc_extsoc_info = field(default_factory=rtw89_btc_extsoc_info)


@dataclass
class rtw89_btc_wl_tx_limit_para:
    tx_time: int = 0
    tx_retry: int = 0


@dataclass
class rtw89_btc_ant_info:
    type: int = 0           # enum btc_ant
    num: int = 0
    isolation: int = 0
    single_pos: int = 0
    stream_cnt: int = 0
    btg_pos: int = 0
    diversity: int = 0


@dataclass
class rtw89_btc_module:
    rfe_type: int = 0
    wa_type: int = 0        # enum btc_wa_type
    kt_ver: int = 0
    kt_ver_adie: int = 0
    bt0_pos: int = 0        # enum btc_bt_btg
    bt0_sw_type: int = 0    # enum btc_switch
    bt_solo: int = 0
    ant: rtw89_btc_ant_info = field(default_factory=rtw89_btc_ant_info)


@dataclass
class rtw89_btc_init_info:
    """The fields rtw89_fw_h2c_cxdrv_init sends."""
    wl_init_ok: bool = False
    dbcc_en: bool = False
    cx_other: int = 0
    bt_only: bool = False
    wl_only: bool = False
    wl_guard_ch: int = 0
    module: rtw89_btc_module = field(default_factory=rtw89_btc_module)


@dataclass
class rtw89_btc_bind_info:
    """No rf_band or bt_sel: always 0, see _set_coex_binding."""
    wl_hwb_sel: int = 0     # bitmap of enum rtw89_mac_idx
    wl_link_mode: int = 0   # enum btc_wl_link_mode_v1


@dataclass
class rtw89_btc_dm:
    """slot, slot_now: indexed by btc_slot_type; the C's v1 and v7 layouts of one table. ant_xmap: [btc_rf_path]
    [rtw89_fbtc_bt_index]."""
    slot: list[rtw89_btc_fbtc_slot] = field(default_factory=list)
    slot_now: list[rtw89_btc_fbtc_slot] = field(default_factory=list)
    tdma: rtw89_btc_fbtc_tdma = t_def[CXTD_OFF]
    tdma_now: rtw89_btc_fbtc_tdma = t_def[CXTD_OFF]
    init_info: rtw89_btc_init_info = field(default_factory=rtw89_btc_init_info)
    wl_tx_limit: rtw89_btc_wl_tx_limit_para = field(default_factory=rtw89_btc_wl_tx_limit_para)
    sir_thres: int = 0
    wl_btg_rx_rb: int = 0
    wl_pre_agc_rb: int = 0
    run_reason: int = 0
    run_action: int = 0
    set_ant_path: int = 0
    tdd_bind: rtw89_btc_bind_info = field(default_factory=rtw89_btc_bind_info)
    fdd_bind: rtw89_btc_bind_info = field(default_factory=rtw89_btc_bind_info)
    cnt_notify: list[int] = field(default_factory=lambda: [0] * BTC_NCNT_NUM)
    ant_xmap: list[list[int]] = field(default_factory=lambda: [[0] * BTC_ALL_BT_EZL for _ in range(BTC_RF_NUM)])
    wl_only: bool = False
    bt_only: bool = False


@dataclass
class rtw89_btc_ctrl:
    manual: bool = False
    igno_bt: bool = False
    always_freerun: bool = False
    trace_step: int = 0


@dataclass
class rtw89_btc_btf_fwinfo:
    rpt_en_map: int = 0     # the firmware's, from its last BTC_RPT_TYPE_CTRL report


@dataclass
class rtw89_btc:
    ver: Optional[rtw89_btc_ver] = None
    cx: rtw89_btc_cx = field(default_factory=rtw89_btc_cx)
    dm: rtw89_btc_dm = field(default_factory=rtw89_btc_dm)
    ctrl: rtw89_btc_ctrl = field(default_factory=rtw89_btc_ctrl)
    mdinfo: rtw89_btc_module = field(default_factory=rtw89_btc_module)
    fwinfo: rtw89_btc_btf_fwinfo = field(default_factory=rtw89_btc_btf_fwinfo)
    ant_type: int = 0
    btg_pos: int = 0


@dataclass
class ewma_thermal:
    internal: int = 0


def ewma_thermal_add(e: ewma_thermal, val: int) -> None:
    """DECLARE_EWMA(thermal, 4, 4), linux/average.h: 4 fraction bits, a new value weighs 1/4."""
    e.internal = (e.internal * 3 + (val << 4)) >> 2 if e.internal else val << 4


def ewma_thermal_read(e: ewma_thermal) -> int:
    return e.internal >> 4


@dataclass
class rtw89_phy_stat:
    """No tx_rate_cnt or bcn_stat: per-station rates and the associated AP's beacons."""
    avg_thermal: list[ewma_thermal] = field(default_factory=lambda: [ewma_thermal() for _ in range(RF_PATH_MAX)])
    last_thermal_max: int = 0


@dataclass
class rtw89_env_monitor_info:
    """No nhm_*: only the firmware's scan offload measures noise (mac.c:5360, 5391)."""
    ccx_ongoing: bool = False
    ccx_rac_lv: int = 0         # enum rtw89_env_racing_lv
    ccx_manual_ctrl: bool = False
    ccx_period: int = 0
    ccx_unit_idx: int = 0       # enum rtw89_ccx_unit
    ifs_clm_mntr_time: int = 0
    ifs_clm_app: int = 0        # enum rtw89_ifs_clm_application
    ifs_clm_th_l: list[int] = field(default_factory=lambda: [0] * RTW89_IFS_CLM_NUM)
    ifs_clm_th_h: list[int] = field(default_factory=lambda: [0] * RTW89_IFS_CLM_NUM)


@dataclass
class rtw89_agc_gaincode_set:
    lna_idx: int = 0
    tia_idx: int = 0
    rxb_idx: int = 0


@dataclass
class rtw89_dig_info:
    """The gains are s8. lna_gain, tia_gain: the current band's lists. No dyn_pd_max_cnt: only debugfs shows it."""
    cur_gaincode: rtw89_agc_gaincode_set = field(default_factory=rtw89_agc_gaincode_set)
    force_gaincode_idx_en: bool = False
    force_gaincode: rtw89_agc_gaincode_set = field(default_factory=rtw89_agc_gaincode_set)
    igi_rssi_th: tuple[int, ...] = ()
    fa_th: tuple[int, ...] = ()
    igi_rssi: int = 0
    dyn_igi_max: int = 0
    dyn_igi_min: int = 0
    dyn_pd_th_en: bool = False
    dyn_pd_th_max: int = 0
    pd_low_th_ofst: int = 0
    ib_pbk: int = 0
    ib_pkpwr: int = 0           # s8
    lna_gain_a: list[int] = field(default_factory=lambda: [0] * LNA_GAIN_NUM)
    lna_gain_g: list[int] = field(default_factory=lambda: [0] * LNA_GAIN_NUM)
    lna_gain: list[int] = field(default_factory=list)
    tia_gain_a: list[int] = field(default_factory=lambda: [0] * TIA_GAIN_NUM)
    tia_gain_g: list[int] = field(default_factory=lambda: [0] * TIA_GAIN_NUM)
    tia_gain: list[int] = field(default_factory=list)
    is_linked_pre: bool = False
    bypass_dig: bool = False


@dataclass
class rtw89_edcca_bak:
    """No a, p or ppdu: only a mac80211 scan saves and restores them (phy.c:8733)."""
    th_old: int = 0


@dataclass
class rtw89_bb_ctx:
    """No diag: only debugfs shows it. No bcn_rssi, packet statistics or path_diff: the associated AP's beacons, debugfs
    and other chips."""
    phy_idx: int
    env_monitor: rtw89_env_monitor_info = field(default_factory=rtw89_env_monitor_info)
    dig: rtw89_dig_info = field(default_factory=rtw89_dig_info)
    edcca_bak: rtw89_edcca_bak = field(default_factory=rtw89_edcca_bak)


@dataclass
class rtw89_addr_cam_entry:
    """No offset, addr_mask or mask_sel: always 0. No wapi, sec_cam_map, sec_ent_keyid or sec_ent: no hardware keys."""
    addr_cam_idx: int = 0
    len: int = 0
    valid: bool = False
    bssid_cam_idx: int = 0
    sec_ent_mode: int = 0       # enum rtw89_add_cam_sec_mode


@dataclass
class rtw89_bssid_cam_entry:
    """No offset: always 0. No num: the C never reads it."""
    bssid: bytes = bytes(6)
    phy_idx: int = 0
    bssid_cam_idx: int = 0
    len: int = 0
    valid: bool = False


@dataclass
class rtw89_cam_info:
    """The CAM indices in use."""
    addr_cam_map: set[int] = field(default_factory=set)
    bssid_cam_map: set[int] = field(default_factory=set)


@dataclass
class rtw89_vif_link:
    """With its struct rtw89_vif, which has this one link: no MLO. A monitor interface keeps net_type and self_role."""
    mac_id: int
    port: int
    mac_idx: int = RTW89_MAC_0
    phy_idx: int = RTW89_PHY_0
    mac_addr: bytes = bytes(6)
    bssid: bytes = bytes(6)
    net_type: int = RTW89_NET_TYPE_NO_LINK      # enum rtw89_net_type
    wifi_role: int = RTW89_WIFI_ROLE_NONE       # enum rtw89_wifi_role
    self_role: int = RTW89_SELF_ROLE_CLIENT     # enum rtw89_self_role
    addr_cam: rtw89_addr_cam_entry = field(default_factory=rtw89_addr_cam_entry)
    bssid_cam: rtw89_bssid_cam_entry = field(default_factory=rtw89_bssid_cam_entry)


@dataclass
class rtw89_traffic_stats:
    """Unicast data frames since rtw89_traffic_stats_track last cleared the counters."""
    tx_unicast: int = 0     # bytes
    rx_unicast: int = 0     # bytes
    tx_cnt: int = 0
    rx_cnt: int = 0


@dataclass
class rtw89_tx_rpt:
    """No skbs: they wait for the firmware's TX reports, which wifit3 doesn't use."""
    sn: int = 0


@dataclass
class ieee80211_rx_status:
    """struct ieee80211_rx_status (mac80211.h). No boottime_ns: only cfg80211's scan results use it."""
    mactime: int = 0
    ampdu_reference: int = 0
    flag: int = 0           # bitmap of RX_FLAG_*
    freq: int = 0
    enc_flags: int = 0      # bitmap of RX_ENC_FLAG_*
    encoding: int = 0       # RX_ENC_*
    bw: int = 0             # RATE_INFO_BW_*
    he_gi: int = 0          # enum nl80211_he_gi
    rate_idx: int = 0
    nss: int = 0
    band: int = 0           # enum nl80211_band
    signal: int = 0         # dBm
    chains: int = 0         # bitmap of enum rtw89_rf_path
    chain_signal: list[int] = field(default_factory=lambda: [0] * RF_PATH_MAX)


@dataclass
class rtw89_rx_phy_ppdu_ofdm:
    has: bool = False
    avg_snr: int = 0
    evm_max: int = 0
    evm_min: int = 0


@dataclass
class rtw89_rx_phy_ppdu:
    """buf: the PHY status, once the MAC info in front of it is parsed. No phy_idx: always RTW89_PHY_0. No rpl_path,
    rpl_fd or bw_idx: only BE chips report them."""
    buf: bytes = b""
    rssi_avg: int = 0
    rssi: list[int] = field(default_factory=lambda: [0] * RF_PATH_MAX)
    mac_id: int = 0
    chan_idx: int = 0
    ie: int = 0
    rate: int = 0
    rpl_avg: int = 0
    rx_path_en: int = 0
    ofdm: rtw89_rx_phy_ppdu_ofdm = field(default_factory=rtw89_rx_phy_ppdu_ofdm)
    has_data: bool = False
    has_bcn: bool = False
    su: bool = False
    ldpc: bool = False
    stbc: bool = False
    bf: bool = False
    to_self: bool = False
    valid: bool = False
    hdr_2_en: bool = False
    ie09: bytes = b""       # SIG-A
    ie10: bytes = b""       # SIG-B


@dataclass
class rtw89_ppdu_sts_info:
    """rx_queue: the frames of the current PPDU that wait for its status."""
    rx_queue: list[deque[tuple[bytes, ieee80211_rx_status]]] = field(
        default_factory=lambda: [deque() for _ in range(RTW89_PHY_NUM)])
    curr_rx_ppdu_cnt: list[int] = field(default_factory=lambda: [0] * RTW89_PHY_NUM)


@dataclass
class rtw89_cfo_tracking_info:
    """cfo_tail, cfo_cnt: per mac_id. No x_cap_ofst, apply_compensation or residual_cfo_acc: the C never reads them."""
    cfo_timer_ms: int = 0
    cfo_trig_by_timer_en: bool = False
    phy_cfo_status: int = 0             # enum rtw89_phy_cfo_status
    cfo_ul_ofdma_acc_mode: int = 0      # enum rtw89_phy_cfo_ul_ofdma_acc_mode
    phy_cfo_trk_cnt: int = 0
    is_adjust: bool = False
    rtw89_multi_cfo_mode: int = 0       # enum rtw89_multi_cfo_mode
    crystal_cap: int = 0
    crystal_cap_default: int = 0
    def_x_cap: int = 0
    cfo_tail: list[int] = field(default_factory=lambda: [0] * CFO_TRACK_MAX_USER)
    cfo_cnt: list[int] = field(default_factory=lambda: [0] * CFO_TRACK_MAX_USER)
    packet_count: int = 0
    divergence_lock_en: bool = False
    x_cap_lb: int = 0
    x_cap_ub: int = 0
    lock_cnt: int = 0


@dataclass
class rtw89_dack_info:
    """The _d lists: [path][index], index 0 for I and 1 for Q (addck_d: 0 for Q, 1 for I). No dack_done or dack_cnt:
    the C never reads them."""
    msbk_d: list[list[list[int]]] = field(default_factory=lambda: [
        [[0] * RTW89_DACK_MSBK_NR for _ in range(RTW89_DACK_IDX_NR)] for _ in range(RTW89_DACK_PATH_NR)])
    dadck_d: list[list[int]] = field(
        default_factory=lambda: [[0] * RTW89_DACK_IDX_NR for _ in range(RTW89_DACK_PATH_NR)])
    addck_d: list[list[int]] = field(
        default_factory=lambda: [[0] * RTW89_DACK_IDX_NR for _ in range(RTW89_DACK_PATH_NR)])
    biask_d: list[list[int]] = field(
        default_factory=lambda: [[0] * RTW89_DACK_IDX_NR for _ in range(RTW89_DACK_PATH_NR)])
    addck_timeout: list[bool] = field(default_factory=lambda: [False] * RTW89_DACK_PATH_NR)
    dadck_timeout: list[bool] = field(default_factory=lambda: [False] * RTW89_DACK_PATH_NR)
    msbk_timeout: list[bool] = field(default_factory=lambda: [False] * RTW89_DACK_PATH_NR)


@dataclass
class rtw89_iqk_info:
    """The lists: [path]. Left out: what never changes (the fail flags, is_nbiqk, the debug dump flags, iqk_table_idx,
    iqk_bw), what is only printed or used where it is set, and is_iqk_init, which guards zeroing fields that are still
    zero."""
    iqk_fail_cnt: int = 0
    iqk_band: list[int] = field(default_factory=lambda: [RTW89_BAND_2G] * RTW89_IQK_PATH_NR)
    iqk_times: int = 0          # u8
    nb_txcfir: list[int] = field(default_factory=lambda: [0] * RTW89_IQK_PATH_NR)
    nb_rxcfir: list[int] = field(default_factory=lambda: [0] * RTW89_IQK_PATH_NR)
    syn1to2: int = 0


@dataclass
class rtw89_dpk_bkup_para:
    """No bw (20 MHz only), mdpd_en, txagc_dpk or gs: nothing reads them."""
    band: int = RTW89_BAND_2G
    ch: int = 0             # 0: no calibration yet
    path_ok: bool = False
    ther_dpk: int = 0       # the average thermal value at the calibration
    pwsf: int = 0


@dataclass
class rtw89_dpk_info:
    """bp: [path][cur_idx[path]]. cur_idx stays 0: the 8852A turns the reload of an earlier result off
    (rtw8852a_rfk.c:3693). Left out: is_dpk_enable and is_dpk_reload_en (constant), and what is only printed."""
    cur_idx: list[int] = field(default_factory=lambda: [0] * RF_PATH_NUM_8852A)
    bp: list[list[rtw89_dpk_bkup_para]] = field(default_factory=lambda: [
        [rtw89_dpk_bkup_para() for _ in range(RTW89_DPK_BKUP_NUM)] for _ in range(RF_PATH_NUM_8852A)])


@dataclass
class ieee80211_conf:
    """hw->conf. flags: mac80211 sets IEEE80211_CONF_MONITOR after rtw89_ops_start (iface.c, ieee80211_do_open).
    chandef: mac80211 starts on the first channel (main.c:1262)."""
    flags: int = 0
    chandef: cfg80211_chan_def = field(default_factory=lambda: cfg80211_chan_def(rtw89_channels_2ghz[0]))


class rtw89_fw_c2h_attr(NamedTuple):
    """No is_scan_event or scan_seq: wifit3 has no scan offload."""
    category: int
    class_: int
    func: int
    len: int        # as the firmware wrote it: check the packet's own length


class rtw89_dev(RTL8852AUTransport):
    """struct rtw89_dev: the state and register I/O every ported function takes as rtwdev."""

    def __init__(self, udev: usb.core.Device, chip: rtw89_chip_info, info: rtw89_usb_info) -> None:
        super().__init__(udev, info)
        self.chip = chip
        self.quirks = 0         # bitmap of enum rtw89_quirks
        self.flags: set[int] = set()    # enum rtw89_flags; RTW89_FLAG_UNPLUGGED is self.unplugged
        self.conf = ieee80211_conf()
        self.filter_flags = 0   # mac80211's local->filter_flags: the FIF_* flags rtw89_ops_configure_filter kept
        self.hal = rtw89_hal()
        self.hci = rtw89_hci_info()
        self.mac = rtw89_mac_info()
        self.fw = rtw89_fw_info()
        self.efuse = rtw89_efuse()
        self.fem = rtw89_fem_info()
        self.rfe_data: dict[int, rtw89_txpwr_conf] = {}     # struct rtw89_rfe_data, by element id
        self.rfe_parms = rtw89_rfe_parms()
        self.byr = [[rtw89_txpwr_byrate() for _ in range(RTW89_BYR_BW_NUM)] for _ in range(RTW89_BAND_NUM)]
        self.tssi = rtw89_tssi_info()
        self.pwr_trim = rtw89_power_trim_info()
        self.regulatory = rtw89_regulatory_info()
        self.btc = rtw89_btc()
        self.dbcc_en = False
        self.mlo_dbcc_mode = 0
        self.bbs = (rtw89_bb_ctx(RTW89_PHY_0), rtw89_bb_ctx(RTW89_PHY_1))
        self.ppdu_sts = rtw89_ppdu_sts_info()
        self.stats = rtw89_traffic_stats()
        self.tx_rpt = rtw89_tx_rpt()
        self.phystat = rtw89_phy_stat()
        self.is_tssi_mode = [False] * RF_PATH_MAX
        self.dack = rtw89_dack_info()
        self.iqk = rtw89_iqk_info()
        self.dpk = rtw89_dpk_info()
        self.cfo_tracking = rtw89_cfo_tracking_info()
        # hw->wiphy's mutex. RTL8852AUDriver holds it around each executor step that the C runs under it.
        self.wiphy_lock = asyncio.Lock()
        self.c2h_queue: deque[tuple[bytes, rtw89_fw_c2h_attr]] = deque()
        self.c2h_work: Optional[asyncio.Task[None]] = None      # runs rtw89_fw_c2h_work
        self.info_once: set[str] = set()    # the messages rtw89_info_once has logged
        self.ieee80211_rx_napi: Callable[[bytes, ieee80211_rx_status], None]    # set by RTL8852AUDriver._start_rx
        self.total_sta_assoc = 0
        self.mac_id_map: set[int] = set()       # the mac_ids in use
        self.hw_port: set[int] = set()          # the ports in use
        self.rtwvifs_list: list[rtw89_vif_link] = []
        self.pure_monitor_mode_vif: Optional[rtw89_vif_link] = None
        self.cam_info = rtw89_cam_info()

    # phy.h:709-802. rtw89_phy_write32 resolves to rtw89_raw_phy_write32 (fw.c:13329).

    def phy_write32(self, addr: int, data: int) -> None:
        self.write32(addr + self.chip.phy_def.cr_base, data)

    def phy_write32_set(self, addr: int, bits: int) -> None:
        self.write32_set(addr + self.chip.phy_def.cr_base, bits)

    def phy_write32_clr(self, addr: int, bits: int) -> None:
        self.write32_clr(addr + self.chip.phy_def.cr_base, bits)

    def phy_write32_mask(self, addr: int, mask: int, data: int) -> None:
        self.write32_mask(addr + self.chip.phy_def.cr_base, mask, data)

    def phy_read32(self, addr: int) -> int:
        return self.read32(addr + self.chip.phy_def.cr_base)

    def phy_read32_mask(self, addr: int, mask: int) -> int:
        return self.read32_mask(addr + self.chip.phy_def.cr_base, mask)


def rtw89_info_once(rtwdev: rtw89_dev, fmt: str, *args: object) -> None:
    if fmt not in rtwdev.info_once:
        rtwdev.info_once.add(fmt)
        logger.info(fmt, *args)
