"""RX path of the rtw89 driver (core.c), with the de-aggregation of the bulk-IN buffers (usb.c) and the
C2H dispatch (fw.c)."""
import asyncio
import errno
import logging
import struct
from dataclasses import dataclass
from typing import Optional

from .bitfield import sign_extend32, u32_encode_bits, u32_get_bits
from .chan import ieee80211_channel_to_frequency, rtw89_chandef_get
from .constants import (
    AX_RXD_A1_MATCH, AX_RXD_ADDR_CAM_MASK, AX_RXD_ADDR_CAM_VLD, AX_RXD_AMPDU, AX_RXD_BW_MASK, AX_RXD_CRC32_ERR,
    AX_RXD_DRV_INFO_SIZE_MASK, AX_RXD_FREERUN_CNT_MASK, AX_RXD_HW_DEC, AX_RXD_ICV_ERR, AX_RXD_LONG_RXD,
    AX_RXD_MAC_ID_MASK, AX_RXD_MAC_INFO_VLD, AX_RXD_PPDU_CNT_MASK, AX_RXD_PPDU_TYPE_MASK, AX_RXD_RPKT_LEN_MASK,
    AX_RXD_RPKT_TYPE_MASK, AX_RXD_RX_DATARATE_MASK, AX_RXD_RX_GI_LTF_MASK, AX_RXD_RX_PL_ID_MASK,
    AX_RXD_SEC_CAM_IDX_MASK, AX_RXD_SEC_TYPE_MASK, AX_RXD_SR_EN, AX_RXD_SW_DEC, AX_RXD_TYPE_MASK, AX_RXD_USER_ID_MASK,
    DATA_RATE_HT_IDX_MASK, DATA_RATE_MODE_CTRL_MASK, DATA_RATE_MODE_HT,
    DATA_RATE_MODE_NON_HT, DATA_RATE_MODE_VHT, DATA_RATE_NOT_HT_IDX_MASK, DATA_RATE_VHT_HE_IDX_MASK,
    DATA_RATE_VHT_HE_NSS_MASK, MAX_RSSI, NL80211_BAND_2GHZ, NL80211_BAND_5GHZ, NL80211_RATE_INFO_HE_GI_0_8,
    NL80211_RATE_INFO_HE_GI_1_6, NL80211_RATE_INFO_HE_GI_3_2, PHY_STS_HDR_LEN, PPDU_FILTER_BITMAP, RATE_INFO_BW_160,
    RATE_INFO_BW_20, RATE_INFO_BW_40, RATE_INFO_BW_80, RF_PATH_A, RF_PATH_B, RF_PATH_C, RF_PATH_D, RSSI_FACTOR,
    RTW89_BAND_5G, RTW89_C2H_CAT_MAC, RTW89_C2H_CAT_OUTSRC, RTW89_C2H_HDR_W0_CATEGORY, RTW89_C2H_HDR_W0_CLASS,
    RTW89_C2H_HDR_W0_FUNC, RTW89_C2H_HDR_W1_LEN, RTW89_C2H_HEADER_LEN, RTW89_CHANCTX_0, RTW89_CHANNEL_WIDTH_160,
    RTW89_CHANNEL_WIDTH_40, RTW89_CHANNEL_WIDTH_80, RTW89_CORE_RX_TYPE_C2H, RTW89_CORE_RX_TYPE_PPDU_STAT,
    RTW89_CORE_RX_TYPE_WIFI, RTW89_FLAG_RUNNING, RTW89_GILTF_1XHE08, RTW89_GILTF_1XHE16, RTW89_GILTF_2XHE08,
    RTW89_GILTF_2XHE16, RTW89_GILTF_LGI_4XHE32, RTW89_GILTF_SGI_4XHE08, RTW89_HW_RATE_OFDM6, RTW89_MAX_PPDU_CNT,
    RTW89_PHYSTS_IE00_CMN_CCK, RTW89_PHYSTS_IE01_CMN_OFDM, RTW89_PHYSTS_IE09_FTR_0, RTW89_PHYSTS_IE10_FTR_PLCP_EXT,
    RTW89_PHY_0, RTW89_PHY_C2H_CLASS_BTC_MAX, RTW89_PHY_C2H_CLASS_BTC_MIN, RTW89_PHY_STS_HDR_V2_W0_PATH_EN,
    RTW89_PHY_STS_HDR_W0_HDR_2_EN, RTW89_PHY_STS_HDR_W0_IE_MAP, RTW89_PHY_STS_HDR_W0_LEN,
    RTW89_PHY_STS_HDR_W0_RSSI_AVG, RTW89_PHY_STS_HDR_W0_VALID, RTW89_PHY_STS_HDR_W1_RSSI_A,
    RTW89_PHY_STS_HDR_W1_RSSI_B, RTW89_PHY_STS_HDR_W1_RSSI_C, RTW89_PHY_STS_HDR_W1_RSSI_D, RTW89_PHY_STS_IE00_W0_RPL,
    RTW89_PHY_STS_IE00_W3_RX_PATH_EN, RTW89_PHY_STS_IE01_W0_CH_IDX, RTW89_PHY_STS_IE01_W0_RSSI_AVG_FD,
    RTW89_PHY_STS_IE01_W0_RX_PATH_EN, RTW89_PHY_STS_IE01_W1_PREMB_CFO, RTW89_PHY_STS_IE01_W2_AVG_SNR,
    RTW89_PHY_STS_IE01_W2_EVM_MAX, RTW89_PHY_STS_IE01_W2_EVM_MIN, RTW89_PHY_STS_IE01_W2_LDPC,
    RTW89_PHY_STS_IE01_W2_STBC, RTW89_PHY_STS_IE01_W2_SU, RTW89_PHY_STS_IE01_W3_BF, RTW89_PHY_STS_IEHDR_LEN,
    RTW89_PHY_STS_IEHDR_TYPE, RTW89_PPDU_MAC_INFO_SIZE, RTW89_PPDU_MAC_INFO_USR_SIZE, RTW89_PPDU_MAC_RX_CNT_SIZE,
    RTW89_RXINFO_USER_BCN, RTW89_RXINFO_USER_DATA, RTW89_RXINFO_USER_MAC_ID_VALID, RTW89_RXINFO_W0_RX_CNT_VLD,
    RTW89_RXINFO_W0_USR_NUM, RTW89_RXINFO_W1_PLCP_LEN, RX_ENC_FLAG_BF, RX_ENC_FLAG_LDPC, RX_ENC_FLAG_SHORT_GI,
    RX_ENC_FLAG_STBC_MASK, RX_ENC_HE, RX_ENC_HT, RX_ENC_LEGACY, RX_ENC_VHT, RX_FLAG_AMPDU_DETAILS, RX_FLAG_DECRYPTED,
    RX_FLAG_FAILED_FCS_CRC, RX_FLAG_MACTIME_START, RX_FLAG_NO_SIGNAL_VAL, VAR_LEN, VAR_LEN_UNIT,
    sizeof_rtw89_rxdesc_long, sizeof_rtw89_rxdesc_short,
)
from .coex import rtw89_btc_c2h_handle
from .mac import rtw89_mac_c2h_chk_atomic, rtw89_mac_c2h_handle
from .phy import rtw89_phy_c2h_chk_atomic, rtw89_phy_c2h_handle, rtw89_phy_cfo_parse
from .state import ieee80211_rx_status, rtw89_dev, rtw89_fw_c2h_attr, rtw89_rx_phy_ppdu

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


def rtw89_core_rx_process_mac_ppdu(rtwdev: rtw89_dev, skb_ppdu: bytes, phy_ppdu: rtw89_rx_phy_ppdu) -> int:
    if len(skb_ppdu) < RTW89_PPDU_MAC_INFO_SIZE:
        return -errno.EINVAL
    w0, w1 = struct.unpack_from("<2I", skb_ppdu)
    rx_cnt_valid = bool(w0 & RTW89_RXINFO_W0_RX_CNT_VLD)
    plcp_size = u32_get_bits(w1, RTW89_RXINFO_W1_PLCP_LEN) << 3 & 0xFF      # a u8 in the C
    usr_num = u32_get_bits(w0, RTW89_RXINFO_W0_USR_NUM)
    if usr_num > rtwdev.chip.ppdu_max_usr:
        logger.warning("Invalid user number (%d) in mac info", usr_num)
        return -errno.EINVAL

    phy_sts = RTW89_PPDU_MAC_INFO_SIZE + usr_num * RTW89_PPDU_MAC_INFO_USR_SIZE
    if phy_sts > len(skb_ppdu):
        return -errno.EINVAL
    for (user,) in struct.iter_unpack("<I", skb_ppdu[RTW89_PPDU_MAC_INFO_SIZE:phy_sts]):
        if user & RTW89_RXINFO_USER_MAC_ID_VALID:
            phy_ppdu.has_data = bool(user & RTW89_RXINFO_USER_DATA)
            phy_ppdu.has_bcn = bool(user & RTW89_RXINFO_USER_BCN)
            break

    if usr_num & 1:     # 8-byte alignment
        phy_sts += RTW89_PPDU_MAC_INFO_USR_SIZE
    if rx_cnt_valid:
        phy_sts += RTW89_PPDU_MAC_RX_CNT_SIZE
    phy_sts += plcp_size
    if phy_sts > len(skb_ppdu):
        return -errno.EINVAL

    phy_ppdu.buf = skb_ppdu[phy_sts:]
    return 0


def rtw89_core_get_phy_status_ie_len(rtwdev: rtw89_dev, w0: int) -> int:
    ie_len = rtwdev.chip.phy_def.physt_ie_len[u32_get_bits(w0, RTW89_PHY_STS_IEHDR_TYPE)]
    if ie_len != VAR_LEN:
        return ie_len
    return u32_get_bits(w0, RTW89_PHY_STS_IEHDR_LEN) * VAR_LEN_UNIT


def rtw89_core_parse_phy_status_ie00(iehdr: bytes, phy_ppdu: rtw89_rx_phy_ppdu) -> None:
    w0, _w1, _w2, w3 = struct.unpack_from("<4I", iehdr)
    phy_ppdu.rpl_avg = u32_get_bits(w0, RTW89_PHY_STS_IE00_W0_RPL) >> 1
    if not phy_ppdu.hdr_2_en:
        phy_ppdu.rx_path_en = u32_get_bits(w3, RTW89_PHY_STS_IE00_W3_RX_PATH_EN)


def rtw89_core_parse_phy_status_ie01(rtwdev: rtw89_dev, iehdr: bytes, phy_ppdu: rtw89_rx_phy_ppdu) -> None:
    """The CFO is the preamble's: chip->cfo_src_fd is false on the 8852A."""
    w0, w1, w2, w3 = struct.unpack_from("<4I", iehdr)
    phy_ppdu.chan_idx = u32_get_bits(w0, RTW89_PHY_STS_IE01_W0_CH_IDX)
    phy_ppdu.ldpc = bool(w2 & RTW89_PHY_STS_IE01_W2_LDPC)
    phy_ppdu.stbc = bool(w2 & RTW89_PHY_STS_IE01_W2_STBC)
    phy_ppdu.bf = bool(w3 & RTW89_PHY_STS_IE01_W3_BF)
    if not phy_ppdu.hdr_2_en:
        phy_ppdu.rx_path_en = u32_get_bits(w0, RTW89_PHY_STS_IE01_W0_RX_PATH_EN)

    if phy_ppdu.rate < RTW89_HW_RATE_OFDM6:
        return
    if not phy_ppdu.to_self:
        return

    phy_ppdu.rpl_avg = u32_get_bits(w0, RTW89_PHY_STS_IE01_W0_RSSI_AVG_FD)
    phy_ppdu.su = bool(w2 & RTW89_PHY_STS_IE01_W2_SU)
    phy_ppdu.ofdm.avg_snr = u32_get_bits(w2, RTW89_PHY_STS_IE01_W2_AVG_SNR)
    phy_ppdu.ofdm.evm_max = u32_get_bits(w2, RTW89_PHY_STS_IE01_W2_EVM_MAX)
    phy_ppdu.ofdm.evm_min = u32_get_bits(w2, RTW89_PHY_STS_IE01_W2_EVM_MIN)
    phy_ppdu.ofdm.has = True

    cfo = sign_extend32(u32_get_bits(w1, RTW89_PHY_STS_IE01_W1_PREMB_CFO), 11)      # S(12,2)
    rtw89_phy_cfo_parse(rtwdev, cfo, phy_ppdu)


def rtw89_core_process_phy_status_ie(rtwdev: rtw89_dev, iehdr: bytes, phy_ppdu: rtw89_rx_phy_ppdu) -> None:
    """Every IE is accepted: wifit3 is always in monitor mode."""
    ie = u32_get_bits(int.from_bytes(iehdr[:4], "little"), RTW89_PHY_STS_IEHDR_TYPE)
    if ie == RTW89_PHYSTS_IE00_CMN_CCK:
        rtw89_core_parse_phy_status_ie00(iehdr, phy_ppdu)
    elif ie == RTW89_PHYSTS_IE01_CMN_OFDM:
        rtw89_core_parse_phy_status_ie01(rtwdev, iehdr, phy_ppdu)
    elif ie == RTW89_PHYSTS_IE09_FTR_0:
        phy_ppdu.ie09 = iehdr
    elif ie == RTW89_PHYSTS_IE10_FTR_PLCP_EXT:
        phy_ppdu.ie10 = iehdr


def rtw89_core_update_phy_ppdu(phy_ppdu: rtw89_rx_phy_ppdu) -> None:
    """With rtw89_core_update_phy_ppdu_hdr_v2."""
    w0, w1 = struct.unpack_from("<2I", phy_ppdu.buf)
    phy_ppdu.ie = u32_get_bits(w0, RTW89_PHY_STS_HDR_W0_IE_MAP)
    phy_ppdu.rssi_avg = u32_get_bits(w0, RTW89_PHY_STS_HDR_W0_RSSI_AVG)
    phy_ppdu.rssi[RF_PATH_A] = u32_get_bits(w1, RTW89_PHY_STS_HDR_W1_RSSI_A)
    phy_ppdu.rssi[RF_PATH_B] = u32_get_bits(w1, RTW89_PHY_STS_HDR_W1_RSSI_B)
    phy_ppdu.rssi[RF_PATH_C] = u32_get_bits(w1, RTW89_PHY_STS_HDR_W1_RSSI_C)
    phy_ppdu.rssi[RF_PATH_D] = u32_get_bits(w1, RTW89_PHY_STS_HDR_W1_RSSI_D)
    phy_ppdu.hdr_2_en = bool(w0 & RTW89_PHY_STS_HDR_W0_HDR_2_EN)
    if phy_ppdu.hdr_2_en and len(phy_ppdu.buf) >= 2 * PHY_STS_HDR_LEN:
        [w0] = struct.unpack_from("<I", phy_ppdu.buf, PHY_STS_HDR_LEN)
        phy_ppdu.rx_path_en = u32_get_bits(w0, RTW89_PHY_STS_HDR_V2_W0_PATH_EN)


def rtw89_core_rx_process_phy_ppdu(phy_ppdu: rtw89_rx_phy_ppdu) -> int:
    if len(phy_ppdu.buf) < PHY_STS_HDR_LEN:
        return -errno.EINVAL
    [w0] = struct.unpack_from("<I", phy_ppdu.buf)
    if not w0 & RTW89_PHY_STS_HDR_W0_VALID:
        return -errno.EINVAL
    if u32_get_bits(w0, RTW89_PHY_STS_HDR_W0_LEN) << 3 != len(phy_ppdu.buf):
        logger.debug("phy ppdu len mismatch")
        return -errno.EINVAL
    rtw89_core_update_phy_ppdu(phy_ppdu)
    return 0


def rtw89_core_rx_parse_phy_sts(rtwdev: rtw89_dev, phy_ppdu: rtw89_rx_phy_ppdu) -> int:
    """rtw89_core_rx_process_phy_ppdu has checked that buf is a multiple of 8 bytes, as every IE length is.
    No rtw89_chip_convert_rpl_to_rssi (NULL on the 8852A) or rtw89_phy_antdiv_parse (no antenna diversity)."""
    buf = phy_ppdu.buf
    pos = PHY_STS_HDR_LEN
    if phy_ppdu.hdr_2_en:
        pos += PHY_STS_HDR_LEN
    while pos < len(buf):
        [w0] = struct.unpack_from("<I", buf, pos)
        if phy_ppdu.ie09 and len(buf) - pos == 8 and w0 == 0:
            break
        ie_len = rtw89_core_get_phy_status_ie_len(rtwdev, w0)
        if pos + ie_len > len(buf) or ie_len == 0:
            phy_ppdu.ie09 = b""
            phy_ppdu.ie10 = b""
            logger.debug("phy status parse failed")
            return -errno.EINVAL
        rtw89_core_process_phy_status_ie(rtwdev, buf[pos:pos + ie_len], phy_ppdu)
        pos += ie_len
    return 0


def rtw89_core_rx_process_phy_sts(rtwdev: rtw89_dev, phy_ppdu: rtw89_rx_phy_ppdu) -> None:
    """No rtw89_core_rx_process_phy_ppdu_iter: it keeps the averages of associated stations."""
    if rtw89_core_rx_parse_phy_sts(rtwdev, phy_ppdu):
        logger.debug("parse phy sts failed")
    else:
        phy_ppdu.valid = True


def rtw89_core_rx_ppdu_match(rtwdev: rtw89_dev, desc_ppdu: rtw89_rx_desc_info, status: ieee80211_rx_status) -> bool:
    data_rate = desc_ppdu.data_rate
    data_rate_mode = rtw89_get_data_rate_mode(data_rate)
    if data_rate_mode == DATA_RATE_MODE_NON_HT:
        rate_idx = rtw89_get_data_not_ht_idx(data_rate)     # still the hardware's value here
    elif data_rate_mode == DATA_RATE_MODE_HT:
        rate_idx = rtw89_get_data_ht_mcs(data_rate)
    else:       # DATA_RATE_MODE_VHT, DATA_RATE_MODE_HE
        rate_idx = rtw89_get_data_mcs(data_rate)

    bw = rtw89_hw_to_rate_info_bw(desc_ppdu.bw)
    gi_ltf = rtw89_rxdesc_to_nl_he_gi(desc_ppdu.gi_ltf, False)
    return (rtwdev.ppdu_sts.curr_rx_ppdu_cnt[RTW89_PHY_0] == desc_ppdu.ppdu_cnt and status.rate_idx == rate_idx
            and status.he_gi == gi_ltf and status.bw == bw)


def RTW89_RSSI_RAW_TO_DBM(rssi: int) -> int:
    return (rssi >> RSSI_FACTOR) - MAX_RSSI


def rtw8852a_fill_freq_with_ppdu(phy_ppdu: rtw89_rx_phy_ppdu, status: ieee80211_rx_status) -> None:
    chan = phy_ppdu.chan_idx
    if chan == 0:
        return
    status.band = NL80211_BAND_2GHZ if chan <= 14 else NL80211_BAND_5GHZ
    status.freq = ieee80211_channel_to_frequency(chan, status.band)


def rtw8852a_query_ppdu(rtwdev: rtw89_dev, phy_ppdu: rtw89_rx_phy_ppdu, status: ieee80211_rx_status) -> None:
    """No bcn_rssi: the average of the associated AP's beacons."""
    rx_power = phy_ppdu.rssi
    if not status.signal:
        status.signal = RTW89_RSSI_RAW_TO_DBM(max(rx_power[RF_PATH_A], rx_power[RF_PATH_B]))
    for path in range(rtwdev.chip.rf_path_num):
        status.chains |= 1 << path
        status.chain_signal[path] = RTW89_RSSI_RAW_TO_DBM(rx_power[path])
    if phy_ppdu.valid:
        rtw8852a_fill_freq_with_ppdu(phy_ppdu, status)


def rtw89_correct_cck_chan(rtwdev: rtw89_dev, status: ieee80211_rx_status) -> None:
    rcd = rtwdev.hal.chanctx[RTW89_CHANCTX_0].rcd
    if (status.band != NL80211_BAND_2GHZ and status.encoding == RX_ENC_LEGACY
            and status.rate_idx < RTW89_HW_RATE_OFDM6):
        status.band = NL80211_BAND_5GHZ if rcd.prev_band_type == RTW89_BAND_5G else NL80211_BAND_2GHZ
        status.freq = ieee80211_channel_to_frequency(rcd.prev_primary_channel, status.band)


def rtw89_core_rx_pending_skb(rtwdev: rtw89_dev, phy_ppdu: rtw89_rx_phy_ppdu, desc_ppdu: rtw89_rx_desc_info) -> None:
    if rtwdev.ppdu_sts.curr_rx_ppdu_cnt[RTW89_PHY_0] > RTW89_MAX_PPDU_CNT:
        return
    rx_queue = rtwdev.ppdu_sts.rx_queue[RTW89_PHY_0]
    while rx_queue:
        skb, rx_status = rx_queue.popleft()
        if rtw89_core_rx_ppdu_match(rtwdev, desc_ppdu, rx_status):
            rtw8852a_query_ppdu(rtwdev, phy_ppdu, rx_status)
        rtw89_correct_cck_chan(rtwdev, rx_status)
        rtw89_core_rx_to_mac80211(rtwdev, phy_ppdu, skb, rx_status)


def rtw89_core_rx_process_ppdu_sts(rtwdev: rtw89_dev, desc_ppdu: rtw89_rx_desc_info, skb_ppdu: bytes) -> None:
    phy_ppdu = rtw89_rx_phy_ppdu(buf=skb_ppdu, to_self=desc_ppdu.addr1_match, rate=desc_ppdu.data_rate,
                                 mac_id=desc_ppdu.mac_id)
    ret = 0
    if desc_ppdu.mac_info_valid:
        ret = rtw89_core_rx_process_mac_ppdu(rtwdev, skb_ppdu, phy_ppdu)
    if not ret:
        ret = rtw89_core_rx_process_phy_ppdu(phy_ppdu)
    if not ret:
        rtw89_core_rx_process_phy_sts(rtwdev, phy_ppdu)
    rtw89_core_rx_pending_skb(rtwdev, phy_ppdu, desc_ppdu)


def rtw89_fw_c2h_parse_attr(c2h: bytes) -> rtw89_fw_c2h_attr:
    w0, w1 = struct.unpack_from("<2I", c2h)
    return rtw89_fw_c2h_attr(
        category=u32_get_bits(w0, RTW89_C2H_HDR_W0_CATEGORY), class_=u32_get_bits(w0, RTW89_C2H_HDR_W0_CLASS),
        func=u32_get_bits(w0, RTW89_C2H_HDR_W0_FUNC), len=u32_get_bits(w1, RTW89_C2H_HDR_W1_LEN))


def rtw89_fw_c2h_chk_atomic(attr: rtw89_fw_c2h_attr) -> bool:
    if attr.category == RTW89_C2H_CAT_MAC:
        return rtw89_mac_c2h_chk_atomic(attr.class_, attr.func)
    if attr.category == RTW89_C2H_CAT_OUTSRC:
        return rtw89_phy_c2h_chk_atomic(attr.class_, attr.func)
    return False


def rtw89_fw_c2h_cmd_handle(rtwdev: rtw89_dev, skb: bytes, attr: rtw89_fw_c2h_attr) -> None:
    if RTW89_FLAG_RUNNING not in rtwdev.flags:
        return
    if attr.category == RTW89_C2H_CAT_MAC:
        rtw89_mac_c2h_handle(rtwdev, skb, attr)
    elif attr.category == RTW89_C2H_CAT_OUTSRC:
        if RTW89_PHY_C2H_CLASS_BTC_MIN <= attr.class_ <= RTW89_PHY_C2H_CLASS_BTC_MAX:
            rtw89_btc_c2h_handle(rtwdev, skb, attr)
        else:
            rtw89_phy_c2h_handle(rtwdev, skb, attr)


async def rtw89_fw_c2h_work(rtwdev: rtw89_dev) -> None:
    async with rtwdev.wiphy_lock:
        while rtwdev.c2h_queue:
            rtw89_fw_c2h_cmd_handle(rtwdev, *rtwdev.c2h_queue.popleft())


def rtw89_fw_c2h_irqsafe(rtwdev: rtw89_dev, c2h: bytes) -> None:
    """Runs on the event loop, as does rtw89_fw_c2h_work."""
    if len(c2h) < RTW89_C2H_HEADER_LEN:
        logger.debug("C2H of %d bytes", len(c2h))
        return
    attr = rtw89_fw_c2h_parse_attr(c2h)
    if rtw89_fw_c2h_chk_atomic(attr):
        rtw89_fw_c2h_cmd_handle(rtwdev, c2h, attr)
        return
    rtwdev.c2h_queue.append((c2h, attr))
    if rtwdev.c2h_work is None or rtwdev.c2h_work.done():
        rtwdev.c2h_work = asyncio.create_task(rtw89_fw_c2h_work(rtwdev))


def rtw89_core_rx_process_report(rtwdev: rtw89_dev, desc_info: rtw89_rx_desc_info, skb: bytes) -> None:
    if desc_info.pkt_type == RTW89_CORE_RX_TYPE_C2H:
        rtw89_fw_c2h_irqsafe(rtwdev, skb)
    elif desc_info.pkt_type == RTW89_CORE_RX_TYPE_PPDU_STAT:
        rtw89_core_rx_process_ppdu_sts(rtwdev, desc_info, skb)
    else:
        logger.debug("unhandled pkt_type=%d", desc_info.pkt_type)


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
