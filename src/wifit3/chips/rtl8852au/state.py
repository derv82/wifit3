"""Device state of the rtw89 driver (core.h)."""
from dataclasses import dataclass, field
from typing import Optional

import usb.core

from .constants import (
    RF_PATH_MAX, RTW89_DMA_CH_NUM, RTW89_HCI_DLE_TYPE_USB2, RTW89_PHY_0, RTW89_PHY_1, RTW89_PHY_NUM, RTW89_QTA_SCC,
    TSSI_CCK_CH_GROUP_NUM, TSSI_MCS_CH_GROUP_NUM, TSSI_TRIM_CH_GROUP_NUM,
)
from .tables import (
    rtw89_btc_ver, rtw89_chip_info, rtw89_hfc_ch_cfg, rtw89_hfc_prec_cfg, rtw89_hfc_pub_cfg, rtw89_usb_info,
)
from .transport import RTL8852AUTransport


@dataclass
class rtw89_hal:
    cv: int = 0
    rx_fltr: int = 0
    antenna_tx: int = 0         # bitmap of enum rtw89_rf_path_bit; 0 means every path
    antenna_rx: int = 0
    tx_nss: int = 0
    rx_nss: int = 0
    tx_path_diversity: bool = False
    support_cckpd: bool = False
    support_igi: bool = False
    thermal_prot_th: int = 0
    entity_active: list[bool] = field(default_factory=lambda: [False] * RTW89_PHY_NUM)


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
class rtw89_fw_info:
    req: rtw89_fw_req_info = field(default_factory=rtw89_fw_req_info)
    fw_format: int = -1
    h2c_seq: int = 0
    h2c_counter: int = 0
    c2h_counter: int = 0
    normal: rtw89_fw_suit = field(default_factory=rtw89_fw_suit)
    sec: rtw89_fw_secure = field(default_factory=rtw89_fw_secure)
    feature_map: set[int] = field(default_factory=set)      # enum rtw89_fw_feature


@dataclass
class rtw89_efuse:
    xtal_cap: int = 0
    addr: bytes = bytes(6)
    rfe_type: int = 0
    country_code: bytes = bytes(2)


@dataclass
class rtw89_tssi_info:
    """tssi_trim, tssi_cck and tssi_mcs are s8."""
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
class rtw89_btc:
    ver: Optional[rtw89_btc_ver] = None


@dataclass
class rtw89_bb_ctx:
    phy_idx: int


@dataclass
class rtw89_ppdu_sts_info:
    curr_rx_ppdu_cnt: list[int] = field(default_factory=lambda: [0] * RTW89_PHY_NUM)


class rtw89_dev(RTL8852AUTransport):
    """struct rtw89_dev: the state and register I/O every ported function takes as rtwdev."""

    def __init__(self, udev: usb.core.Device, chip: rtw89_chip_info, info: rtw89_usb_info) -> None:
        super().__init__(udev, info)
        self.chip = chip
        self.quirks = 0         # bitmap of enum rtw89_quirks
        self.flags: set[int] = set()    # enum rtw89_flags; RTW89_FLAG_UNPLUGGED is self.unplugged
        self.hal = rtw89_hal()
        self.hci = rtw89_hci_info()
        self.mac = rtw89_mac_info()
        self.fw = rtw89_fw_info()
        self.efuse = rtw89_efuse()
        self.tssi = rtw89_tssi_info()
        self.pwr_trim = rtw89_power_trim_info()
        self.btc = rtw89_btc()
        self.dbcc_en = False
        self.mlo_dbcc_mode = 0
        self.bbs = (rtw89_bb_ctx(RTW89_PHY_0), rtw89_bb_ctx(RTW89_PHY_1))
        self.ppdu_sts = rtw89_ppdu_sts_info()
        self.total_sta_assoc = 0
