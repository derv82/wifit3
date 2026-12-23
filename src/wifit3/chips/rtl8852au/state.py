"""Device state of the rtw89 driver (core.h)."""
from dataclasses import dataclass, field
from typing import Optional

import usb.core

from .constants import (
    RTW89_HCI_DLE_TYPE_USB2, RTW89_PHY_0, RTW89_PHY_1, RTW89_PHY_NUM, RTW89_QTA_SCC,
)
from .tables import rtw89_chip_info, rtw89_usb_info
from .transport import RTL8852AUTransport


@dataclass
class rtw89_hal:
    cv: int = 0
    rx_fltr: int = 0
    entity_active: list[bool] = field(default_factory=lambda: [False] * RTW89_PHY_NUM)


@dataclass
class rtw89_hci_info:
    dle_type: int = RTW89_HCI_DLE_TYPE_USB2
    tx_rpt_enabled: bool = False


@dataclass
class rtw89_mac_info:
    qta_mode: int = RTW89_QTA_SCC


@dataclass
class rtw89_fw_req_info:
    firmware: Optional[bytes] = None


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
    sec: rtw89_fw_secure = field(default_factory=rtw89_fw_secure)


@dataclass
class rtw89_bb_ctx:
    phy_idx: int


@dataclass
class rtw89_ppdu_sts_info:
    curr_rx_ppdu_cnt: list[int] = field(default_factory=lambda: [0] * RTW89_PHY_NUM)


class rtw89_dev(RTL8852AUTransport):
    """struct rtw89_dev: the state and register I/O every ported function takes as rtwdev."""

    def __init__(self, udev: usb.core.Device, chip: rtw89_chip_info, info: rtw89_usb_info) -> None:
        super().__init__(udev)
        self.chip = chip
        self.info = info
        self.quirks = 0         # bitmap of enum rtw89_quirks
        self.flags: set[int] = set()    # enum rtw89_flags; RTW89_FLAG_UNPLUGGED is self.unplugged
        self.hal = rtw89_hal()
        self.hci = rtw89_hci_info()
        self.mac = rtw89_mac_info()
        self.fw = rtw89_fw_info()
        self.dbcc_en = False
        self.mlo_dbcc_mode = 0
        self.bbs = (rtw89_bb_ctx(RTW89_PHY_0), rtw89_bb_ctx(RTW89_PHY_1))
        self.ppdu_sts = rtw89_ppdu_sts_info()
        self.total_sta_assoc = 0
