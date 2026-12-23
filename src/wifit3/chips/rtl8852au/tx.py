"""TX path of the rtw89 driver (core.c), with the USB descriptor step on top of the transport (usb.c)."""
import errno
import logging
import struct
from dataclasses import dataclass, field
from typing import Optional

from .bitfield import u32_encode_bits, u32_replace_bits
from .chan import rtw89_chan_get
from .constants import (
    IEEE80211_FCTL_FROMDS, IEEE80211_FCTL_FTYPE, IEEE80211_FCTL_ORDER, IEEE80211_FCTL_STYPE, IEEE80211_FCTL_TODS,
    IEEE80211_FTYPE_CTL, IEEE80211_FTYPE_DATA, IEEE80211_FTYPE_EXT, IEEE80211_FTYPE_MGMT, IEEE80211_QOS_CTL_LEN,
    IEEE80211_QOS_CTL_TAG1D_MASK, IEEE80211_SCTL_SEQ, IEEE80211_STYPE_NULLFUNC, IEEE80211_STYPE_QOS_DATA,
    IEEE80211_STYPE_QOS_NULLFUNC, RTW89_BAND_2G, RTW89_CHANCTX_0, RTW89_CORE_TX_TYPE_DATA, RTW89_CORE_TX_TYPE_FWCMD,
    RTW89_CORE_TX_TYPE_MGMT, RTW89_DMA_H2C, RTW89_FLAG_FW_RDY, RTW89_FLAG_POWERON, RTW89_HW_RATE_CCK1,
    RTW89_HW_RATE_OFDM6, RTW89_MAC_1, RTW89_MAX_TX_RPTS_MASK, RTW89_MGMT_HW_SEQ_MODE, RTW89_MGMT_HW_SSN_SEL,
    RTW89_TXCH_ACH0, RTW89_TXCH_ACH2, RTW89_TXCH_CH8, RTW89_TXCH_CH10, RTW89_TXCH_CH12, RTW89_TXWD_BODY0_CHANNEL_DMA,
    RTW89_TXWD_BODY0_FW_DL, RTW89_TXWD_BODY0_HDR_LLC_LEN, RTW89_TXWD_BODY0_HW_SSN_MODE, RTW89_TXWD_BODY0_HW_SSN_SEL,
    RTW89_TXWD_BODY0_STF_MODE, RTW89_TXWD_BODY0_WD_INFO_EN, RTW89_TXWD_BODY0_WD_PAGE, RTW89_TXWD_BODY0_WP_OFFSET,
    RTW89_TXWD_BODY2_MACID, RTW89_TXWD_BODY2_QSEL, RTW89_TXWD_BODY2_TID_INDICATE, RTW89_TXWD_BODY2_TXPKT_SIZE,
    RTW89_TXWD_BODY3_AGG_EN, RTW89_TXWD_BODY3_BK, RTW89_TXWD_BODY3_SW_SEQ, RTW89_TXWD_INFO0_DATA_RATE,
    RTW89_TXWD_INFO0_DISDATAFB, RTW89_TXWD_INFO0_MULTIPORT_ID, RTW89_TXWD_INFO0_USE_RATE,
    RTW89_TXWD_INFO1_DATA_RTY_LOWEST_RATE, RTW89_TXWD_INFO1_DATA_TXCNT_LMT, RTW89_TXWD_INFO1_DATA_TXCNT_LMT_SEL,
    RTW89_TXWD_INFO3_SPE_RPT, RTW89_TXWD_INFO4_HW_RTS_EN, RTW89_TXWD_INFO4_RTS_EN, RTW89_TXWD_INFO4_SW_DEFINE,
    RTW89_TX_QSEL_B0_MGMT, RTW89_TX_QSEL_B1_MGMT, RTW89_TX_QSEL_BE_0, RTW89_TX_QSEL_BK_0, RTW89_TX_QSEL_VI_0,
    RTW89_TX_QSEL_VO_0, RTW89_USB_MOD512_PADDING,
)
from .state import rtw89_dev, rtw89_vif_link

logger = logging.getLogger(__name__)

_TXWD_BODY = struct.Struct("<6I")       # struct rtw89_txwd_body
_TXWD_INFO = struct.Struct("<6I")       # struct rtw89_txwd_info


@dataclass
class rtw89_tx_desc_info:
    """Left out, always 0 here: hiq (only an AP's frames wait for a DTIM), the hardware key, A-MPDU, a_ctrl_bsr, STBC
    and LDPC (all need a station), data_bw and gi_ltf (20 MHz legacy rates)."""
    pkt_size: int = 0
    wp_offset: int = 0
    mac_id: int = 0
    qsel: int = 0
    ch_dma: int = 0
    hdr_llc_len: int = 0
    en_wd_info: bool = False
    wd_page: bool = False
    tid_indicate: bool = False
    agg_en: bool = False
    bk: bool = False
    fw_dl: bool = False
    seq: int = 0
    hw_ssn_sel: int = 0
    hw_seq_mode: int = 0
    is_bmc: bool = False
    port: int = 0
    use_rate: bool = False
    dis_data_fb: bool = False
    data_rate: int = 0              # enum rtw89_hw_rate
    data_retry_lowest_rate: int = 0
    report: bool = False
    sn: int = 0
    tx_cnt_lmt_en: bool = False
    tx_cnt_lmt: int = 0


@dataclass
class rtw89_core_tx_request:
    """priority: skb->priority. port_ctrl_proto: IEEE80211_TX_CTRL_PORT_CTRL_PROTO. No sta: mac80211 knows none on a
    monitor interface."""
    tx_type: int
    skb: bytes
    desc_info: rtw89_tx_desc_info = field(default_factory=rtw89_tx_desc_info)
    rtwvif_link: Optional[rtw89_vif_link] = None
    priority: int = 0
    port_ctrl_proto: bool = False


def ieee80211_hdrlen(fc: int) -> int:
    """cfg80211's (net/wireless/util.c)."""
    ftype = fc & IEEE80211_FCTL_FTYPE
    if ftype == IEEE80211_FTYPE_EXT:
        return 4
    if ftype == IEEE80211_FTYPE_CTL:
        return 10 if fc & 0xE0 == 0xC0 else 16      # ACK and CTS are 10 bytes
    hdrlen = 24
    has_order = bool(fc & IEEE80211_FCTL_ORDER)
    if ftype == IEEE80211_FTYPE_DATA:
        a4 = IEEE80211_FCTL_TODS | IEEE80211_FCTL_FROMDS
        if fc & a4 == a4:
            hdrlen = 30
        if not fc & IEEE80211_STYPE_QOS_DATA:
            return hdrlen
        hdrlen += IEEE80211_QOS_CTL_LEN
    return hdrlen + 4 if has_order else hdrlen      # IEEE80211_HT_CTL_LEN


def rtw89_traffic_stats_accu(rtwdev: rtw89_dev, skb: bytes) -> None:
    """The TX side, for the device. The interface's own counters only feed power save and station offloads."""
    fc = int.from_bytes(skb[:2], "little")
    if fc & IEEE80211_FCTL_FTYPE != IEEE80211_FTYPE_DATA or skb[4] & 0x01:
        return
    rtwdev.stats.tx_cnt += 1
    rtwdev.stats.tx_unicast += len(skb)


def rtw89_core_get_tx_type(skb: bytes) -> int:
    fc = int.from_bytes(skb[:2], "little")
    if fc & IEEE80211_FCTL_FTYPE == IEEE80211_FTYPE_MGMT:
        return RTW89_CORE_TX_TYPE_MGMT
    if fc & (IEEE80211_FCTL_FTYPE | IEEE80211_FCTL_STYPE) in (
            IEEE80211_FTYPE_DATA | IEEE80211_STYPE_NULLFUNC, IEEE80211_FTYPE_DATA | IEEE80211_STYPE_QOS_NULLFUNC):
        return RTW89_CORE_TX_TYPE_MGMT
    return RTW89_CORE_TX_TYPE_DATA


def rtw89_core_get_qsel(tid: int) -> int:
    if tid in (0, 3):
        return RTW89_TX_QSEL_BE_0
    if tid in (1, 2):
        return RTW89_TX_QSEL_BK_0
    if tid in (4, 5):
        return RTW89_TX_QSEL_VI_0
    return RTW89_TX_QSEL_VO_0


def rtw89_core_get_tid_indicate(tid: int) -> bool:
    return tid in (2, 3, 5, 7)


def rtw89_core_get_ch_dma_v2(qsel: int) -> int:
    if qsel in (RTW89_TX_QSEL_BE_0, RTW89_TX_QSEL_VO_0):
        return RTW89_TXCH_ACH0
    if qsel in (RTW89_TX_QSEL_BK_0, RTW89_TX_QSEL_VI_0):
        return RTW89_TXCH_ACH2
    if qsel == RTW89_TX_QSEL_B0_MGMT:
        return RTW89_TXCH_CH8
    return RTW89_TXCH_CH10      # RTW89_TX_QSEL_B1_MGMT


def rtw89_core_get_mgmt_rate(rtwdev: rtw89_dev) -> int:
    """Also rtw89_core_get_data_rate and the legacy arm of rtw89_core_tx_update_injection: without a station or a rate
    in the injected frame's radiotap header, each picks the band's lowest rate."""
    if rtw89_chan_get(rtwdev, RTW89_CHANCTX_0).band_type == RTW89_BAND_2G:
        return RTW89_HW_RATE_CCK1
    return RTW89_HW_RATE_OFDM6


def rtw89_core_tx_update_mgmt_info(rtwdev: rtw89_dev, tx_req: rtw89_core_tx_request) -> None:
    """The hardware numbers these frames: hw_ssn_sel and hw_seq_mode."""
    desc_info = tx_req.desc_info
    desc_info.qsel = RTW89_TX_QSEL_B1_MGMT if tx_req.rtwvif_link.mac_idx == RTW89_MAC_1 else RTW89_TX_QSEL_B0_MGMT
    desc_info.ch_dma = rtw89_core_get_ch_dma_v2(desc_info.qsel)
    desc_info.port = 0
    desc_info.mac_id = tx_req.rtwvif_link.mac_id
    desc_info.hw_ssn_sel = RTW89_MGMT_HW_SSN_SEL
    desc_info.hw_seq_mode = RTW89_MGMT_HW_SEQ_MODE
    desc_info.en_wd_info = True


def rtw89_core_tx_update_data_info(rtwdev: rtw89_dev, tx_req: rtw89_core_tx_request) -> None:
    """With rtw89_core_tx_update_llc_hdr, and rtw89_core_tx_update_ampdu_info's EAPOL arm. No
    rtw89_core_tx_btc_spec_pkt_notify: its coex run writes back what the registers hold."""
    desc_info = tx_req.desc_info
    tid = tx_req.priority & IEEE80211_QOS_CTL_TAG1D_MASK
    desc_info.qsel = rtw89_core_get_qsel(tid)
    desc_info.ch_dma = rtw89_core_get_ch_dma_v2(desc_info.qsel)
    desc_info.tid_indicate = rtw89_core_get_tid_indicate(tid)
    desc_info.mac_id = tx_req.rtwvif_link.mac_id
    desc_info.port = 0
    desc_info.en_wd_info = True
    desc_info.data_retry_lowest_rate = rtw89_core_get_mgmt_rate(rtwdev)
    desc_info.bk = tx_req.port_ctrl_proto
    desc_info.hdr_llc_len = ieee80211_hdrlen(int.from_bytes(tx_req.skb[:2], "little")) >> 1     # in 2 bytes


def rtw89_core_tx_update_injection(rtwdev: rtw89_dev, tx_req: rtw89_core_tx_request) -> None:
    desc_info = tx_req.desc_info
    desc_info.use_rate = True
    desc_info.dis_data_fb = True
    desc_info.data_rate = rtw89_core_get_mgmt_rate(rtwdev)


def rtw89_tx_rpt_init(rtwdev: rtw89_dev, tx_req: rtw89_core_tx_request) -> None:
    """tx_cnt_lmt: the hardware sends a frame at most 8 times."""
    if not rtwdev.hci.tx_rpt_enabled:
        return
    desc_info = tx_req.desc_info
    desc_info.report = True
    rtwdev.tx_rpt.sn += 1
    desc_info.sn = rtwdev.tx_rpt.sn & RTW89_MAX_TX_RPTS_MASK
    desc_info.tx_cnt_lmt_en = True
    desc_info.tx_cnt_lmt = 8


def rtw89_core_tx_update_desc_info(rtwdev: rtw89_dev, tx_req: rtw89_core_tx_request) -> None:
    """For an injected frame, whose mac80211 flags are always REQ_TX_STATUS and INJECTED. rtw89_h2c_tx has the FWCMD
    branch. seq: 0 for a control frame without the field, where the C reads past the frame."""
    desc_info = tx_req.desc_info
    desc_info.pkt_size = len(tx_req.skb)
    tx_req.tx_type = rtw89_core_get_tx_type(tx_req.skb)
    rtw89_tx_rpt_init(rtwdev, tx_req)
    desc_info.seq = (int.from_bytes(tx_req.skb[22:24], "little") & IEEE80211_SCTL_SEQ) >> 4
    desc_info.is_bmc = bool(tx_req.skb[4] & 0x01)
    desc_info.wd_page = True
    if tx_req.tx_type == RTW89_CORE_TX_TYPE_MGMT:
        rtw89_core_tx_update_mgmt_info(rtwdev, tx_req)
    else:
        rtw89_core_tx_update_data_info(rtwdev, tx_req)
    rtw89_core_tx_update_injection(rtwdev, tx_req)


def rtw89_build_txwd_body0(desc_info: rtw89_tx_desc_info) -> int:
    return (u32_encode_bits(desc_info.wp_offset, RTW89_TXWD_BODY0_WP_OFFSET)
            | u32_encode_bits(desc_info.en_wd_info, RTW89_TXWD_BODY0_WD_INFO_EN)
            | u32_encode_bits(desc_info.ch_dma, RTW89_TXWD_BODY0_CHANNEL_DMA)
            | u32_encode_bits(desc_info.hdr_llc_len, RTW89_TXWD_BODY0_HDR_LLC_LEN)
            | u32_encode_bits(desc_info.wd_page, RTW89_TXWD_BODY0_WD_PAGE)
            | u32_encode_bits(desc_info.fw_dl, RTW89_TXWD_BODY0_FW_DL)
            | u32_encode_bits(desc_info.hw_ssn_sel, RTW89_TXWD_BODY0_HW_SSN_SEL)
            | u32_encode_bits(desc_info.hw_seq_mode, RTW89_TXWD_BODY0_HW_SSN_MODE))


def rtw89_build_txwd_body2(desc_info: rtw89_tx_desc_info) -> int:
    return (u32_encode_bits(desc_info.tid_indicate, RTW89_TXWD_BODY2_TID_INDICATE)
            | u32_encode_bits(desc_info.qsel, RTW89_TXWD_BODY2_QSEL)
            | u32_encode_bits(desc_info.pkt_size, RTW89_TXWD_BODY2_TXPKT_SIZE)
            | u32_encode_bits(desc_info.mac_id, RTW89_TXWD_BODY2_MACID))


def rtw89_build_txwd_body3(desc_info: rtw89_tx_desc_info) -> int:
    return (u32_encode_bits(desc_info.seq, RTW89_TXWD_BODY3_SW_SEQ)
            | u32_encode_bits(desc_info.agg_en, RTW89_TXWD_BODY3_AGG_EN)
            | u32_encode_bits(desc_info.bk, RTW89_TXWD_BODY3_BK))


def rtw89_build_txwd_info0(desc_info: rtw89_tx_desc_info) -> int:
    return (u32_encode_bits(desc_info.use_rate, RTW89_TXWD_INFO0_USE_RATE)
            | u32_encode_bits(desc_info.data_rate, RTW89_TXWD_INFO0_DATA_RATE)
            | u32_encode_bits(desc_info.dis_data_fb, RTW89_TXWD_INFO0_DISDATAFB)
            | u32_encode_bits(desc_info.port, RTW89_TXWD_INFO0_MULTIPORT_ID))


def rtw89_build_txwd_info1(desc_info: rtw89_tx_desc_info) -> int:
    return (u32_encode_bits(desc_info.data_retry_lowest_rate, RTW89_TXWD_INFO1_DATA_RTY_LOWEST_RATE)
            | u32_encode_bits(desc_info.tx_cnt_lmt_en, RTW89_TXWD_INFO1_DATA_TXCNT_LMT_SEL)
            | u32_encode_bits(desc_info.tx_cnt_lmt, RTW89_TXWD_INFO1_DATA_TXCNT_LMT))


def rtw89_build_txwd_info3(desc_info: rtw89_tx_desc_info) -> int:
    return u32_encode_bits(desc_info.report, RTW89_TXWD_INFO3_SPE_RPT)


def rtw89_build_txwd_info4(desc_info: rtw89_tx_desc_info) -> int:
    rts_en = not desc_info.is_bmc
    return (u32_encode_bits(rts_en, RTW89_TXWD_INFO4_RTS_EN)
            | u32_encode_bits(1, RTW89_TXWD_INFO4_HW_RTS_EN)
            | u32_encode_bits(desc_info.sn, RTW89_TXWD_INFO4_SW_DEFINE))


def rtw89_core_fill_txdesc(desc_info: rtw89_tx_desc_info) -> bytes:
    """No rtw89_build_txwd_info2: A-MPDU density and the hardware key."""
    txwd_body = _TXWD_BODY.pack(rtw89_build_txwd_body0(desc_info), 0, rtw89_build_txwd_body2(desc_info),
                                rtw89_build_txwd_body3(desc_info), 0, 0)
    if not desc_info.en_wd_info:
        return txwd_body
    return txwd_body + _TXWD_INFO.pack(
        rtw89_build_txwd_info0(desc_info), rtw89_build_txwd_info1(desc_info), 0, rtw89_build_txwd_info3(desc_info),
        rtw89_build_txwd_info4(desc_info), 0)


def rtw89_usb_tx_write_fwcmd(rtwdev: rtw89_dev, tx_req: rtw89_core_tx_request) -> int:
    desc_info = tx_req.desc_info
    if (desc_info.pkt_size + rtwdev.chip.h2c_desc_size) % 512 == 0:
        logger.debug("avoiding multiple of 512")
        tx_req.skb += bytes(RTW89_USB_MOD512_PADDING)
        desc_info.pkt_size += RTW89_USB_MOD512_PADDING
    tx_req.skb = rtw89_core_fill_txdesc(desc_info) + tx_req.skb
    rtwdev.tx_queue[desc_info.ch_dma].append(tx_req.skb)
    return 0


def rtw89_usb_ops_tx_write(rtwdev: rtw89_dev, tx_req: rtw89_core_tx_request) -> int:
    ch_dma = tx_req.desc_info.ch_dma
    if (ch_dma == RTW89_TXCH_CH12) != (tx_req.tx_type == RTW89_CORE_TX_TYPE_FWCMD):
        logger.error("dma channel %d/TX type %d mismatch", ch_dma, tx_req.tx_type)
        return -errno.EINVAL
    if ch_dma == RTW89_TXCH_CH12:
        return rtw89_usb_tx_write_fwcmd(rtwdev, tx_req)
    txdesc = bytearray(rtw89_core_fill_txdesc(tx_req.desc_info))
    dword0, = struct.unpack_from("<I", txdesc)
    struct.pack_into("<I", txdesc, 0, u32_replace_bits(dword0, 1, RTW89_TXWD_BODY0_STF_MODE))
    tx_req.skb = bytes(txdesc) + tx_req.skb
    rtwdev.tx_queue[ch_dma].append(tx_req.skb)
    return 0


def rtw89_core_tx_kick_off(rtwdev: rtw89_dev, qsel: int) -> None:
    rtwdev.ops_tx_kick_off(rtw89_core_get_ch_dma_v2(qsel))


def rtw89_core_tx_write(rtwdev: rtw89_dev, tx_req: rtw89_core_tx_request) -> int:
    """With rtw89_core_tx_write_link. No rtw89_core_tx_wake: wifit3 has no power save."""
    if tx_req.rtwvif_link is None:
        logger.error("tx: find no vif designated link")
        return -errno.ENOLINK
    rtw89_traffic_stats_accu(rtwdev, tx_req.skb)
    rtw89_core_tx_update_desc_info(rtwdev, tx_req)
    ret = rtw89_usb_ops_tx_write(rtwdev, tx_req)
    if ret:
        logger.error("failed to transmit skb to HCI")
    return ret


def rtw89_h2c_tx(rtwdev: rtw89_dev, skb: bytes, fwdl: bool) -> int:
    """With the FWCMD branch of rtw89_core_tx_update_desc_info (core.c:1286). The resource check always passes
    for CH12 (usb.c:186). A firmware chunk that times out fails, where the C carries on: with 500 ms per chunk, a
    card that stopped taking them would hold each download try for 96 s."""
    if RTW89_FLAG_POWERON not in rtwdev.flags:
        logger.debug("ignore h2c due to power is off with firmware state=%d", RTW89_FLAG_FW_RDY in rtwdev.flags)
        return 0
    tx_req = rtw89_core_tx_request(RTW89_CORE_TX_TYPE_FWCMD, skb, rtw89_tx_desc_info(
        pkt_size=len(skb), ch_dma=RTW89_DMA_H2C, fw_dl=fwdl))
    ret = rtw89_usb_ops_tx_write(rtwdev, tx_req)
    if ret:
        logger.error("failed to transmit skb to HCI")
        return ret
    ret = rtwdev.ops_tx_kick_off(RTW89_TXCH_CH12)
    if fwdl and ret == -errno.ETIMEDOUT:
        return ret
    return 0
