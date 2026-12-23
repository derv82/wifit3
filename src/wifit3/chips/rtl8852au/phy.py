"""PHY of the rtw89 driver (phy.c)."""
import logging
from typing import Callable

from .constants import (
    CFO_TRACK_MAX_USER, RTW89_PHY_C2H_CLASS_DM, RTW89_PHY_C2H_CLASS_RA, RTW89_PHY_C2H_DM_FUNC_ENV_MNTR,
    RTW89_PHY_C2H_DM_FUNC_FW_SCAN, RTW89_PHY_C2H_DM_FUNC_LOWRT_RTY, RTW89_PHY_C2H_DM_FUNC_LPS,
    RTW89_PHY_C2H_FUNC_ACCELERATE_EN, RTW89_PHY_C2H_FUNC_STS_RPT, RTW89_PHY_C2H_FUNC_TX_HISTORY, RTW89_PHY_C2H_RFK_LOG,
    RTW89_PHY_C2H_RFK_LOG_FUNC_CIM3K, RTW89_PHY_C2H_RFK_LOG_FUNC_DACK, RTW89_PHY_C2H_RFK_LOG_FUNC_DPK,
    RTW89_PHY_C2H_RFK_LOG_FUNC_IQK, RTW89_PHY_C2H_RFK_LOG_FUNC_RXDCK, RTW89_PHY_C2H_RFK_LOG_FUNC_TAS_PWR,
    RTW89_PHY_C2H_RFK_LOG_FUNC_TSSI, RTW89_PHY_C2H_RFK_LOG_FUNC_TXGAPK, RTW89_PHY_C2H_RFK_LOG_FUNC_TXIQK,
    RTW89_PHY_C2H_RFK_REPORT, RTW89_PHY_C2H_RFK_REPORT_FUNC_STATE, RTW89_PHY_C2H_RFK_REPORT_FUNC_TAS_PWR,
)
from .firmware import rtw89_fw_c2h_dummy_handler
from .state import rtw89_dev, rtw89_fw_c2h_attr, rtw89_info_once, rtw89_rx_phy_ppdu

logger = logging.getLogger(__name__)


def rtw89_phy_cfo_parse(rtwdev: rtw89_dev, cfo_val: int, phy_ppdu: rtw89_rx_phy_ppdu) -> None:
    macid = phy_ppdu.mac_id
    if macid >= CFO_TRACK_MAX_USER:
        logger.warning("mac_id %d is out of range", macid)
        return
    rtwdev.cfo_tracking.cfo_tail[macid] += cfo_val
    rtwdev.cfo_tracking.cfo_cnt[macid] += 1
    rtwdev.cfo_tracking.packet_count += 1


# class -> func -> handler. Every one is a dummy. RA: per-station rates and a debugfs counter. RFK_LOG, RFK_REPORT:
# calibrations run by the firmware, which the 8852A runs in the driver (rtw8852a_rfk.c). DM: power save, and prints.
rtw89_phy_c2h_handlers: dict[int, dict[int, Callable[[rtw89_dev, bytes, rtw89_fw_c2h_attr], None]]] = {
    RTW89_PHY_C2H_CLASS_RA: dict.fromkeys((
        RTW89_PHY_C2H_FUNC_STS_RPT, RTW89_PHY_C2H_FUNC_TX_HISTORY, RTW89_PHY_C2H_FUNC_ACCELERATE_EN,
    ), rtw89_fw_c2h_dummy_handler),
    RTW89_PHY_C2H_RFK_LOG: dict.fromkeys((
        RTW89_PHY_C2H_RFK_LOG_FUNC_IQK, RTW89_PHY_C2H_RFK_LOG_FUNC_DPK, RTW89_PHY_C2H_RFK_LOG_FUNC_DACK,
        RTW89_PHY_C2H_RFK_LOG_FUNC_RXDCK, RTW89_PHY_C2H_RFK_LOG_FUNC_TSSI, RTW89_PHY_C2H_RFK_LOG_FUNC_TXGAPK,
        RTW89_PHY_C2H_RFK_LOG_FUNC_TAS_PWR, RTW89_PHY_C2H_RFK_LOG_FUNC_TXIQK, RTW89_PHY_C2H_RFK_LOG_FUNC_CIM3K,
    ), rtw89_fw_c2h_dummy_handler),
    RTW89_PHY_C2H_RFK_REPORT: dict.fromkeys((
        RTW89_PHY_C2H_RFK_REPORT_FUNC_STATE, RTW89_PHY_C2H_RFK_REPORT_FUNC_TAS_PWR,
    ), rtw89_fw_c2h_dummy_handler),
    RTW89_PHY_C2H_CLASS_DM: dict.fromkeys((
        RTW89_PHY_C2H_DM_FUNC_LOWRT_RTY, RTW89_PHY_C2H_DM_FUNC_LPS, RTW89_PHY_C2H_DM_FUNC_ENV_MNTR,
        RTW89_PHY_C2H_DM_FUNC_FW_SCAN,
    ), rtw89_fw_c2h_dummy_handler),
}


def rtw89_phy_c2h_chk_atomic(class_: int, func: int) -> bool:
    if class_ == RTW89_PHY_C2H_RFK_LOG:
        return func in (RTW89_PHY_C2H_RFK_LOG_FUNC_IQK, RTW89_PHY_C2H_RFK_LOG_FUNC_DPK,
                        RTW89_PHY_C2H_RFK_LOG_FUNC_DACK, RTW89_PHY_C2H_RFK_LOG_FUNC_RXDCK,
                        RTW89_PHY_C2H_RFK_LOG_FUNC_TSSI, RTW89_PHY_C2H_RFK_LOG_FUNC_TXGAPK,
                        RTW89_PHY_C2H_RFK_LOG_FUNC_TXIQK)
    return class_ == RTW89_PHY_C2H_RFK_REPORT and func == RTW89_PHY_C2H_RFK_REPORT_FUNC_STATE


def rtw89_phy_c2h_handle(rtwdev: rtw89_dev, skb: bytes, attr: rtw89_fw_c2h_attr) -> None:
    handler = rtw89_phy_c2h_handlers.get(attr.class_, {}).get(attr.func)
    if handler is None:
        rtw89_info_once(rtwdev, "PHY c2h class %d func %d not support", attr.class_, attr.func)
        return
    handler(rtwdev, skb, attr)
