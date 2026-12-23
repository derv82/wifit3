"""RX path of the rtw89 driver (core.c), with the de-aggregation of the bulk-IN buffers (usb.c)."""
import logging
import struct
from dataclasses import dataclass

from .bitfield import u32_get_bits
from .constants import (
    AX_RXD_A1_MATCH, AX_RXD_ADDR_CAM_MASK, AX_RXD_ADDR_CAM_VLD, AX_RXD_AMPDU, AX_RXD_BW_MASK, AX_RXD_CRC32_ERR,
    AX_RXD_DRV_INFO_SIZE_MASK, AX_RXD_FREERUN_CNT_MASK, AX_RXD_HW_DEC, AX_RXD_ICV_ERR, AX_RXD_LONG_RXD,
    AX_RXD_MAC_ID_MASK, AX_RXD_MAC_INFO_VLD, AX_RXD_PPDU_CNT_MASK, AX_RXD_PPDU_TYPE_MASK, AX_RXD_RPKT_LEN_MASK,
    AX_RXD_RPKT_TYPE_MASK, AX_RXD_RX_DATARATE_MASK, AX_RXD_RX_GI_LTF_MASK, AX_RXD_RX_PL_ID_MASK,
    AX_RXD_SEC_CAM_IDX_MASK, AX_RXD_SEC_TYPE_MASK, AX_RXD_SR_EN, AX_RXD_SW_DEC, AX_RXD_TYPE_MASK, AX_RXD_USER_ID_MASK,
    RTW89_CORE_RX_TYPE_C2H, RTW89_CORE_RX_TYPE_PPDU_STAT, RTW89_CORE_RX_TYPE_WIFI, sizeof_rtw89_rxdesc_long,
    sizeof_rtw89_rxdesc_short,
)
from .state import rtw89_dev

logger = logging.getLogger(__name__)

_RXDESC_SHORT = struct.Struct("<4I")        # struct rtw89_rxdesc_short: dword0-3
_RXDESC_LONG_TAIL = struct.Struct("<4I")    # struct rtw89_rxdesc_long: dword4-7


@dataclass
class rtw89_rx_desc_info:
    """No shift or bb_sel: the C reads neither from an AX descriptor, so both stay 0."""
    pkt_size: int = 0
    pkt_type: int = 0
    drv_info_size: int = 0
    long_rxdesc: bool = False
    mac_info_valid: bool = False
    bw: int = 0
    data_rate: int = 0
    gi_ltf: int = 0
    user_id: int = 0
    sr_en: bool = False
    ppdu_cnt: int = 0
    ppdu_type: int = 0
    free_run_cnt: int = 0
    icv_err: bool = False
    crc32_err: bool = False
    hw_dec: bool = False
    sw_dec: bool = False
    addr1_match: bool = False
    ampdu: bool = False
    offset: int = 0
    rxd_len: int = 0
    # long descriptor only
    frame_type: int = 0
    addr_cam_valid: bool = False
    addr_cam_id: int = 0
    sec_cam_id: int = 0
    mac_id: int = 0
    rx_pl_id: int = 0
    sec_type: int = 0


def rtw89_core_query_rxdesc(desc_info: rtw89_rx_desc_info, data: bytes, data_offset: int) -> bool:
    """False if data ends inside the descriptor, which the C leaves to the caller's length check: it reads on into
    the rest of its 20480-byte buffer."""
    if len(data) - data_offset < sizeof_rtw89_rxdesc_short:
        return False
    dword0, dword1, dword2, dword3 = _RXDESC_SHORT.unpack_from(data, data_offset)
    desc_info.pkt_size = u32_get_bits(dword0, AX_RXD_RPKT_LEN_MASK)
    desc_info.drv_info_size = u32_get_bits(dword0, AX_RXD_DRV_INFO_SIZE_MASK)
    desc_info.long_rxdesc = bool(dword0 & AX_RXD_LONG_RXD)
    desc_info.pkt_type = u32_get_bits(dword0, AX_RXD_RPKT_TYPE_MASK)
    desc_info.mac_info_valid = bool(dword0 & AX_RXD_MAC_INFO_VLD)
    desc_info.bw = u32_get_bits(dword1, AX_RXD_BW_MASK)
    desc_info.data_rate = u32_get_bits(dword1, AX_RXD_RX_DATARATE_MASK)
    desc_info.gi_ltf = u32_get_bits(dword1, AX_RXD_RX_GI_LTF_MASK)
    desc_info.user_id = u32_get_bits(dword1, AX_RXD_USER_ID_MASK)
    desc_info.sr_en = bool(dword1 & AX_RXD_SR_EN)
    desc_info.ppdu_cnt = u32_get_bits(dword1, AX_RXD_PPDU_CNT_MASK)
    desc_info.ppdu_type = u32_get_bits(dword1, AX_RXD_PPDU_TYPE_MASK)
    desc_info.free_run_cnt = u32_get_bits(dword2, AX_RXD_FREERUN_CNT_MASK)
    desc_info.icv_err = bool(dword3 & AX_RXD_ICV_ERR)
    desc_info.crc32_err = bool(dword3 & AX_RXD_CRC32_ERR)
    desc_info.hw_dec = bool(dword3 & AX_RXD_HW_DEC)
    desc_info.sw_dec = bool(dword3 & AX_RXD_SW_DEC)
    desc_info.addr1_match = bool(dword3 & AX_RXD_A1_MATCH)
    desc_info.ampdu = bool(dword3 & AX_RXD_AMPDU)

    desc_info.offset = data_offset + (desc_info.drv_info_size << 3)     # 8-byte unit
    if not desc_info.long_rxdesc:
        desc_info.rxd_len = sizeof_rtw89_rxdesc_short
        return True

    desc_info.rxd_len = sizeof_rtw89_rxdesc_long
    if len(data) - data_offset < sizeof_rtw89_rxdesc_long:
        return False
    dword4, dword5, _dword6, dword7 = _RXDESC_LONG_TAIL.unpack_from(data, data_offset + sizeof_rtw89_rxdesc_short)
    desc_info.frame_type = u32_get_bits(dword4, AX_RXD_TYPE_MASK)
    desc_info.addr_cam_valid = bool(dword5 & AX_RXD_ADDR_CAM_VLD)
    desc_info.addr_cam_id = u32_get_bits(dword5, AX_RXD_ADDR_CAM_MASK)
    desc_info.sec_cam_id = u32_get_bits(dword5, AX_RXD_SEC_CAM_IDX_MASK)
    desc_info.mac_id = u32_get_bits(dword5, AX_RXD_MAC_ID_MASK)
    desc_info.rx_pl_id = u32_get_bits(dword5, AX_RXD_RX_PL_ID_MASK)
    desc_info.sec_type = u32_get_bits(dword7, AX_RXD_SEC_TYPE_MASK)
    return True


def rtw89_core_rx_process_report(rtwdev: rtw89_dev, desc_info: rtw89_rx_desc_info, skb: bytes) -> None:
    """TODO: core.c:4131-4136, the C2H and PPDU status packets, are unported."""
    if desc_info.pkt_type not in (RTW89_CORE_RX_TYPE_C2H, RTW89_CORE_RX_TYPE_PPDU_STAT):
        logger.debug("unhandled pkt_type=%d", desc_info.pkt_type)


def rtw89_core_rx(rtwdev: rtw89_dev, desc_info: rtw89_rx_desc_info, skb: bytes) -> None:
    """TODO: core.c:4579-4596, the 802.11 frames, are unported."""
    if desc_info.pkt_type != RTW89_CORE_RX_TYPE_WIFI:
        rtw89_core_rx_process_report(rtwdev, desc_info, skb)


def rtw89_usb_rx_handler(rtwdev: rtw89_dev, data: bytes) -> None:
    """The C's loop over one buffer. A packet that runs past the end of the buffer drops the rest of it."""
    rx_agg_alignment = rtwdev.info.rx_agg_alignment
    pkt_ptr = 0
    while pkt_ptr < len(data):
        desc_info = rtw89_rx_desc_info()
        if not rtw89_core_query_rxdesc(desc_info, data, pkt_ptr):
            logger.debug("Failed to get RX descriptor, %d bytes left", len(data) - pkt_ptr)
            return
        start = desc_info.offset + desc_info.rxd_len
        end = start + desc_info.pkt_size
        if end > len(data):
            logger.debug("Failed to get remaining RX pkt %d > %d", end - pkt_ptr, len(data) - pkt_ptr)
            return
        rtw89_core_rx(rtwdev, desc_info, data[start:end])
        pkt_ptr += (end - pkt_ptr + rx_agg_alignment - 1) & ~(rx_agg_alignment - 1)
