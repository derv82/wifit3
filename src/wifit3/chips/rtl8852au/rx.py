"""RX path of the rtw89 driver (core.c), with the de-aggregation of the bulk-IN buffers (usb.c)."""
import logging
import struct
from dataclasses import dataclass
from typing import Optional

from .bitfield import u32_encode_bits, u32_get_bits
from .chan import rtw89_chandef_get
from .constants import (
    AX_RXD_A1_MATCH, AX_RXD_ADDR_CAM_MASK, AX_RXD_ADDR_CAM_VLD, AX_RXD_AMPDU, AX_RXD_BW_MASK, AX_RXD_CRC32_ERR,
    AX_RXD_DRV_INFO_SIZE_MASK, AX_RXD_FREERUN_CNT_MASK, AX_RXD_HW_DEC, AX_RXD_ICV_ERR, AX_RXD_LONG_RXD,
    AX_RXD_MAC_ID_MASK, AX_RXD_MAC_INFO_VLD, AX_RXD_PPDU_CNT_MASK, AX_RXD_PPDU_TYPE_MASK, AX_RXD_RPKT_LEN_MASK,
    AX_RXD_RPKT_TYPE_MASK, AX_RXD_RX_DATARATE_MASK, AX_RXD_RX_GI_LTF_MASK, AX_RXD_RX_PL_ID_MASK,
    AX_RXD_SEC_CAM_IDX_MASK, AX_RXD_SEC_TYPE_MASK, AX_RXD_SR_EN, AX_RXD_SW_DEC, AX_RXD_TYPE_MASK, AX_RXD_USER_ID_MASK,
    DATA_RATE_HT_IDX_MASK, DATA_RATE_MODE_CTRL_MASK, DATA_RATE_MODE_HT, DATA_RATE_MODE_NON_HT, DATA_RATE_MODE_VHT,
    DATA_RATE_NOT_HT_IDX_MASK, DATA_RATE_VHT_HE_IDX_MASK, DATA_RATE_VHT_HE_NSS_MASK, NL80211_BAND_2GHZ,
    NL80211_RATE_INFO_HE_GI_0_8, NL80211_RATE_INFO_HE_GI_1_6, NL80211_RATE_INFO_HE_GI_3_2, PPDU_FILTER_BITMAP,
    RATE_INFO_BW_160, RATE_INFO_BW_20, RATE_INFO_BW_40, RATE_INFO_BW_80, RTW89_CHANCTX_0, RTW89_CHANNEL_WIDTH_160,
    RTW89_CHANNEL_WIDTH_40, RTW89_CHANNEL_WIDTH_80, RTW89_CORE_RX_TYPE_C2H, RTW89_CORE_RX_TYPE_PPDU_STAT,
    RTW89_CORE_RX_TYPE_WIFI, RTW89_GILTF_1XHE08, RTW89_GILTF_1XHE16, RTW89_GILTF_2XHE08, RTW89_GILTF_2XHE16,
    RTW89_GILTF_LGI_4XHE32, RTW89_GILTF_SGI_4XHE08, RTW89_HW_RATE_OFDM6, RTW89_PHY_0, RX_ENC_FLAG_BF,
    RX_ENC_FLAG_LDPC, RX_ENC_FLAG_SHORT_GI, RX_ENC_FLAG_STBC_MASK, RX_ENC_HE, RX_ENC_HT, RX_ENC_LEGACY, RX_ENC_VHT,
    RX_FLAG_AMPDU_DETAILS, RX_FLAG_DECRYPTED, RX_FLAG_FAILED_FCS_CRC, RX_FLAG_MACTIME_START, RX_FLAG_NO_SIGNAL_VAL,
    sizeof_rtw89_rxdesc_long, sizeof_rtw89_rxdesc_short,
)
from .state import ieee80211_rx_status, rtw89_dev, rtw89_rx_phy_ppdu

logger = logging.getLogger(__name__)

_RXDESC_SHORT = struct.Struct("<4I")        # struct rtw89_rxdesc_short: dword0-3
_RXDESC_LONG_TAIL = struct.Struct("<4I")    # struct rtw89_rxdesc_long: dword4-7


@dataclass
class rtw89_rx_desc_info:
    """No shift or bb_sel: the C reads neither from an AX descriptor, so both stay 0 (bb_sel 0: RTW89_PHY_0)."""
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


def rtw89_get_data_rate_mode(hw_rate: int) -> int:
    """Two bits on AX chips: DATA_RATE_MODE_EHT (4) can't come out."""
    return u32_get_bits(hw_rate, DATA_RATE_MODE_CTRL_MASK)


def rtw89_get_data_not_ht_idx(hw_rate: int) -> int:
    return u32_get_bits(hw_rate, DATA_RATE_NOT_HT_IDX_MASK)


def rtw89_get_data_ht_mcs(hw_rate: int) -> int:
    return u32_get_bits(hw_rate, DATA_RATE_HT_IDX_MASK)


def rtw89_get_data_mcs(hw_rate: int) -> int:
    return u32_get_bits(hw_rate, DATA_RATE_VHT_HE_IDX_MASK)


def rtw89_get_data_nss(hw_rate: int) -> int:
    return u32_get_bits(hw_rate, DATA_RATE_VHT_HE_NSS_MASK)


def rtw89_hw_to_rate_info_bw(hw_bw: int) -> int:
    if hw_bw == RTW89_CHANNEL_WIDTH_160:
        return RATE_INFO_BW_160
    elif hw_bw == RTW89_CHANNEL_WIDTH_80:
        return RATE_INFO_BW_80
    elif hw_bw == RTW89_CHANNEL_WIDTH_40:
        return RATE_INFO_BW_40
    else:
        return RATE_INFO_BW_20


def rtw89_rxdesc_to_nl_he_gi(desc_info_gi: int, rx_status: bool) -> int:
    if desc_info_gi in (RTW89_GILTF_SGI_4XHE08, RTW89_GILTF_2XHE08, RTW89_GILTF_1XHE08):
        return NL80211_RATE_INFO_HE_GI_0_8
    if desc_info_gi in (RTW89_GILTF_2XHE16, RTW89_GILTF_1XHE16):
        return NL80211_RATE_INFO_HE_GI_1_6
    if desc_info_gi == RTW89_GILTF_LGI_4XHE32:
        return NL80211_RATE_INFO_HE_GI_3_2
    logger.warning("invalid gi_ltf=%d", desc_info_gi)
    if rx_status:
        return NL80211_RATE_INFO_HE_GI_3_2
    return 0xFF     # U8_MAX


def rtw89_core_hw_to_sband_rate(rx_status: ieee80211_rx_status) -> None:
    if rx_status.band == NL80211_BAND_2GHZ or rx_status.encoding != RX_ENC_LEGACY:
        return
    # The firmware's notify timing can put a 2.4 GHz control frame on a 5 GHz channel.
    if rx_status.rate_idx < RTW89_HW_RATE_OFDM6:
        rx_status.rate_idx = 0
        return
    rx_status.rate_idx -= 4     # no CCK rates on 5 GHz


def rtw89_core_rx_stats(rtwdev: rtw89_dev, skb: bytes) -> None:
    """rtw89_traffic_stats_accu for the device. No rtw89_vif_rx_stats_iter: a monitor interface has no BSSID."""
    if len(skb) < 10 or skb[0] & 0x0C != 0x08 or skb[4] & 0x01:     # not data, or addr1 is a group address
        return
    rtwdev.stats.rx_cnt += 1
    rtwdev.stats.rx_unicast += len(skb)


def rtw89_core_update_rx_status_by_ppdu(rx_status: ieee80211_rx_status, phy_ppdu: Optional[rtw89_rx_phy_ppdu]) -> None:
    if phy_ppdu is None:
        return
    if phy_ppdu.bf:
        rx_status.enc_flags |= RX_ENC_FLAG_BF
    if phy_ppdu.ldpc:
        rx_status.enc_flags |= RX_ENC_FLAG_LDPC
    if phy_ppdu.stbc:
        rx_status.enc_flags |= u32_encode_bits(1, RX_ENC_FLAG_STBC_MASK)


def rtw89_core_validate_rx_signal(rx_status: ieee80211_rx_status) -> None:
    if not rx_status.signal:
        rx_status.flag |= RX_FLAG_NO_SIGNAL_VAL


def rtw89_core_rx_to_mac80211(rtwdev: rtw89_dev, phy_ppdu: Optional[rtw89_rx_phy_ppdu], skb: bytes,
                              rx_status: ieee80211_rx_status) -> None:
    """No radiotap: a Packet has no fields for it. No rtw89_core_update_rx_freq_from_ie or rtw89_core_correct_mcc_chan:
    they run only during a cfg80211 scan and with two channel contexts."""
    rtw89_core_hw_to_sband_rate(rx_status)
    rtw89_core_rx_stats(rtwdev, skb)
    rtw89_core_update_rx_status_by_ppdu(rx_status, phy_ppdu)
    rtw89_core_validate_rx_signal(rx_status)
    rtwdev.ieee80211_rx_napi(skb, rx_status)


def rtw89_core_update_rx_status(rtwdev: rtw89_dev, desc_info: rtw89_rx_desc_info,
                                rx_status: ieee80211_rx_status) -> None:
    """No scan channel: wifit3 never starts a cfg80211 scan. No signal: the 8852A has no phy_rpt_to_rssi, its signal
    comes from the PPDU status."""
    chandef = rtw89_chandef_get(rtwdev, RTW89_CHANCTX_0)
    rx_status.freq = chandef.chan.center_freq
    rx_status.band = chandef.chan.band

    if desc_info.icv_err or desc_info.crc32_err:
        rx_status.flag |= RX_FLAG_FAILED_FCS_CRC
    if desc_info.hw_dec and not (desc_info.sw_dec or desc_info.icv_err):
        rx_status.flag |= RX_FLAG_DECRYPTED
    if desc_info.ampdu:
        rx_status.flag |= RX_FLAG_AMPDU_DETAILS
        rx_status.ampdu_reference = desc_info.ppdu_cnt

    rx_status.bw = rtw89_hw_to_rate_info_bw(desc_info.bw)

    data_rate = desc_info.data_rate
    data_rate_mode = rtw89_get_data_rate_mode(data_rate)
    if data_rate_mode == DATA_RATE_MODE_NON_HT:
        rx_status.encoding = RX_ENC_LEGACY
        rx_status.rate_idx = rtw89_get_data_not_ht_idx(data_rate)
    elif data_rate_mode == DATA_RATE_MODE_HT:
        rx_status.encoding = RX_ENC_HT
        rx_status.rate_idx = rtw89_get_data_ht_mcs(data_rate)
        if desc_info.gi_ltf:
            rx_status.enc_flags |= RX_ENC_FLAG_SHORT_GI
    elif data_rate_mode == DATA_RATE_MODE_VHT:
        rx_status.encoding = RX_ENC_VHT
        rx_status.rate_idx = rtw89_get_data_mcs(data_rate)
        rx_status.nss = rtw89_get_data_nss(data_rate) + 1
        if desc_info.gi_ltf:
            rx_status.enc_flags |= RX_ENC_FLAG_SHORT_GI
    else:       # DATA_RATE_MODE_HE
        rx_status.encoding = RX_ENC_HE
        rx_status.rate_idx = rtw89_get_data_mcs(data_rate)
        rx_status.nss = rtw89_get_data_nss(data_rate) + 1

    # he_gi is used to match ppdu, so we always fill it.
    rx_status.he_gi = rtw89_rxdesc_to_nl_he_gi(desc_info.gi_ltf, True)
    rx_status.flag |= RX_FLAG_MACTIME_START
    rx_status.mactime = desc_info.free_run_cnt


def rtw89_core_flush_ppdu_rx_queue(rtwdev: rtw89_dev) -> None:
    rx_queue = rtwdev.ppdu_sts.rx_queue[RTW89_PHY_0]
    while rx_queue:
        skb, rx_status = rx_queue.popleft()
        rtw89_core_rx_to_mac80211(rtwdev, None, skb, rx_status)


def rtw89_core_rx(rtwdev: rtw89_dev, desc_info: rtw89_rx_desc_info, skb: bytes) -> None:
    """No rtw89_core_rx_pkt_hdl or rtw89_core_skb_pn_valid: both act on associated stations only."""
    ppdu_sts = rtwdev.ppdu_sts
    if desc_info.pkt_type != RTW89_CORE_RX_TYPE_WIFI:
        rtw89_core_rx_process_report(rtwdev, desc_info, skb)
        return

    if ppdu_sts.curr_rx_ppdu_cnt[RTW89_PHY_0] != desc_info.ppdu_cnt:
        rtw89_core_flush_ppdu_rx_queue(rtwdev)
        ppdu_sts.curr_rx_ppdu_cnt[RTW89_PHY_0] = desc_info.ppdu_cnt

    rx_status = ieee80211_rx_status()
    rtw89_core_update_rx_status(rtwdev, desc_info, rx_status)
    if desc_info.long_rxdesc and 1 << desc_info.frame_type & PPDU_FILTER_BITMAP:
        ppdu_sts.rx_queue[RTW89_PHY_0].append((skb, rx_status))
    else:
        rtw89_core_rx_to_mac80211(rtwdev, None, skb, rx_status)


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
