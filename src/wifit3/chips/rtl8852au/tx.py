"""TX path of the rtw89 driver (core.c), with the USB descriptor step on top of the transport (usb.c)."""
import errno
import logging
import struct
from dataclasses import dataclass, field

from .bitfield import u32_encode_bits
from .constants import (
    RTW89_CORE_TX_TYPE_FWCMD, RTW89_DMA_H2C, RTW89_FLAG_FW_RDY, RTW89_FLAG_POWERON, RTW89_TXCH_CH12,
    RTW89_TXWD_BODY0_CHANNEL_DMA, RTW89_TXWD_BODY0_FW_DL, RTW89_TXWD_BODY0_HDR_LLC_LEN,
    RTW89_TXWD_BODY0_HW_SSN_MODE, RTW89_TXWD_BODY0_HW_SSN_SEL, RTW89_TXWD_BODY0_WD_INFO_EN,
    RTW89_TXWD_BODY0_WD_PAGE, RTW89_TXWD_BODY0_WP_OFFSET, RTW89_TXWD_BODY2_MACID, RTW89_TXWD_BODY2_QSEL,
    RTW89_TXWD_BODY2_TID_INDICATE, RTW89_TXWD_BODY2_TXPKT_SIZE, RTW89_TXWD_BODY3_AGG_EN, RTW89_TXWD_BODY3_BK,
    RTW89_TXWD_BODY3_SW_SEQ, RTW89_USB_MOD512_PADDING,
)
from .state import rtw89_dev

logger = logging.getLogger(__name__)

_TXWD_BODY = struct.Struct("<6I")       # struct rtw89_txwd_body


@dataclass
class rtw89_tx_desc_info:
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


@dataclass
class rtw89_core_tx_request:
    tx_type: int
    skb: bytes
    desc_info: rtw89_tx_desc_info = field(default_factory=rtw89_tx_desc_info)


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


def rtw89_core_fill_txdesc(desc_info: rtw89_tx_desc_info) -> bytes:
    """TODO: core.c:1659-1665, the txwd_info of en_wd_info, is unported."""
    return _TXWD_BODY.pack(rtw89_build_txwd_body0(desc_info), 0, rtw89_build_txwd_body2(desc_info),
                           rtw89_build_txwd_body3(desc_info), 0, 0)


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
    # TODO: usb.c:424-444, the descriptor of an 802.11 frame, is unported.
    return -errno.EOPNOTSUPP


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
