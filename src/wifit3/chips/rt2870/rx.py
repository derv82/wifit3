"""rt2800usb RX: one bulk-IN URB -> 802.11 MPDU and rxdone_entry_desc.

URB layout (rt2800usb.c:497-499); RX_BULK_AGG_EN is 0 (rt2800usb.c:304), so one frame per URB:
    | RXINFO | RXWI | header | L2 pad | payload | pad | RXD | USB pad |
             |<------------ rx_pkt_len -------------->|
"""
from __future__ import annotations

import logging
import struct
from dataclasses import dataclass
from typing import Optional

import usb.core

from ..log_trace import TRACE
from . import constants as C
from .constants import get_field
from .eeprom import EepromValues
from .transport import RT2870Transport
from .tx import ieee80211_hdrlen

logger = logging.getLogger(__name__)


@dataclass
class rxdone_entry_desc:
    """rt2x00queue.h:168-184, without timestamp, iv and icv (rt2800usb sets none)."""
    signal: int = 0
    rssi: int = 0
    size: int = 0
    flags: int = 0
    dev_flags: int = 0
    rate_mode: int = 0
    enc_flags: int = 0
    encoding: int = C.RX_ENC_LEGACY
    bw: int = C.RATE_INFO_BW_20
    cipher: int = 0
    cipher_status: int = 0


def rt2800_agc_to_rssi(rxwi_w2: int, ev: EepromValues, lna_gain: int, curr_band_2ghz: bool) -> int:
    """rt2800lib.c:856-898; rssiN is s8, so each result wraps."""
    def s8(value: int) -> int:
        value &= 0xFF
        return value - 0x100 if value >= 0x80 else value

    rssi0 = s8(get_field(rxwi_w2, C.RXWI_W2_RSSI0))
    rssi1 = s8(get_field(rxwi_w2, C.RXWI_W2_RSSI1))
    rssi2 = s8(get_field(rxwi_w2, C.RXWI_W2_RSSI2))
    base_val = C.RSSI_BASE_VAL

    if curr_band_2ghz:
        offset0 = get_field(ev.word(C.EEPROM_RSSI_BG), C.EEPROM_RSSI_BG_OFFSET0)
        offset1 = get_field(ev.word(C.EEPROM_RSSI_BG), C.EEPROM_RSSI_BG_OFFSET1)
        offset2 = get_field(ev.word(C.EEPROM_RSSI_BG2), C.EEPROM_RSSI_BG2_OFFSET2)
    else:
        offset0 = get_field(ev.word(C.EEPROM_RSSI_A), C.EEPROM_RSSI_A_OFFSET0)
        offset1 = get_field(ev.word(C.EEPROM_RSSI_A), C.EEPROM_RSSI_A_OFFSET1)
        offset2 = get_field(ev.word(C.EEPROM_RSSI_A2), C.EEPROM_RSSI_A2_OFFSET2)

    rssi0 = s8(base_val - offset0 - lna_gain - rssi0) if rssi0 else -128
    rssi1 = s8(base_val - offset1 - lna_gain - rssi1) if rssi1 else -128
    rssi2 = s8(base_val - offset2 - lna_gain - rssi2) if rssi2 else -128

    rssi0 = max(rssi0, rssi1)
    return max(rssi0, rssi2)


def rt2800_process_rxwi(data: bytes, skb_len: int, rxdesc: rxdone_entry_desc, ev: EepromValues,
                        lna_gain: int, curr_band_2ghz: bool) -> bytes:
    """rt2800lib.c:900-942. ``data`` is the skb buffer from skb->data, ``skb_len`` the skb's length:
    the C reads the RXWI words from the buffer whatever the length."""
    word = struct.unpack_from("<I", data, 0)[0]

    rxdesc.cipher = get_field(word, C.RXWI_W0_UDF)
    rxdesc.size = get_field(word, C.RXWI_W0_MPDU_TOTAL_BYTE_COUNT)

    word = struct.unpack_from("<I", data, 4)[0]

    if get_field(word, C.RXWI_W1_SHORT_GI):
        rxdesc.enc_flags |= C.RX_ENC_FLAG_SHORT_GI

    if get_field(word, C.RXWI_W1_BW):
        rxdesc.bw = C.RATE_INFO_BW_40

    rxdesc.dev_flags |= C.RXDONE_SIGNAL_MCS
    rxdesc.signal = get_field(word, C.RXWI_W1_MCS)
    rxdesc.rate_mode = get_field(word, C.RXWI_W1_PHYMODE)

    if rxdesc.rate_mode == C.RATE_MODE_CCK:
        rxdesc.signal &= ~0x8

    word = struct.unpack_from("<I", data, 8)[0]

    rxdesc.rssi = rt2800_agc_to_rssi(word, ev, lna_gain, curr_band_2ghz)

    # skb_pull returns NULL and pulls nothing when the skb is shorter than winfo_size
    if skb_len < C.RXWI_DESC_SIZE_4WORDS:
        return data[:skb_len]
    return data[C.RXWI_DESC_SIZE_4WORDS:skb_len]


def rt2800usb_fill_rxdone(skb: bytes, rxdesc: rxdone_entry_desc, ev: EepromValues, lna_gain: int,
                          curr_band_2ghz: bool) -> bytes:
    """rt2800usb.c:481-577."""
    word = struct.unpack_from("<I", skb, 0)[0]
    rx_pkt_len = get_field(word, C.RXINFO_W0_USB_DMA_RX_PKT_LEN)

    skb = skb[C.RXINFO_DESC_SIZE:]

    if rx_pkt_len == 0 or rx_pkt_len > C.AGGREGATION_SIZE:
        logger.error("Bad frame size %d, forcing to 0", rx_pkt_len)
        return skb

    word = struct.unpack_from("<I", skb, rx_pkt_len)[0]

    if get_field(word, C.RXD_W0_CRC_ERROR):
        rxdesc.flags |= C.RX_FLAG_FAILED_FCS_CRC

    rxdesc.cipher_status = get_field(word, C.RXD_W0_CIPHER_ERROR)

    if get_field(word, C.RXD_W0_DECRYPTED):
        rxdesc.flags |= C.RX_FLAG_IV_STRIPPED
        rxdesc.flags |= C.RX_FLAG_MMIC_STRIPPED
        if rxdesc.cipher_status == C.RX_CRYPTO_SUCCESS:
            rxdesc.flags |= C.RX_FLAG_DECRYPTED
        elif rxdesc.cipher_status == C.RX_CRYPTO_FAIL_MIC:
            rxdesc.flags |= C.RX_FLAG_DECRYPTED
            rxdesc.flags |= C.RX_FLAG_MMIC_ERROR

    if get_field(word, C.RXD_W0_MY_BSS):
        rxdesc.dev_flags |= C.RXDONE_MY_BSS

    if get_field(word, C.RXD_W0_L2PAD):
        rxdesc.dev_flags |= C.RXDONE_L2PAD

    # skb_trim(entry->skb, rx_pkt_len)
    return rt2800_process_rxwi(skb, rx_pkt_len, rxdesc, ev, lna_gain, curr_band_2ghz)


def ieee80211_get_hdrlen_from_skb(skb: bytes) -> int:
    """net/wireless/util.c:476-488."""
    if len(skb) < 10:
        return 0
    hdrlen = ieee80211_hdrlen(int.from_bytes(skb[0:2], "little"))
    if hdrlen > len(skb):
        return 0
    return hdrlen


def rt2x00lib_rxdone(t: RT2870Transport, buf: bytes, ev: EepromValues, lna_gain: int,
                     curr_band_2ghz: bool) -> Optional[tuple[bytes, rxdone_entry_desc]]:
    """rt2x00dev.c:737-859; None where the C drops the frame. Not ported: rxdone_read_signal (811) and
    rx_status (839-857), no consumer; check_ba (826) feeds TX status; check_ps (820), link_update_stats (831) return."""
    if not t.device_present or not t.device_enabled_radio:
        return None

    # ENTRY_DATA_IO_FAILED (rt2x00usb.c:385-386); a failed URB raises in read_rx_burst
    if len(buf) < C.RXINFO_DESC_SIZE:
        return None

    # The C reads the skb's stale tail past actual_length (rt2800usb.c:513-518); wifit3 drops the frame
    rx_pkt_len = get_field(struct.unpack_from("<I", buf, 0)[0], C.RXINFO_W0_USB_DMA_RX_PKT_LEN)
    if C.RXINFO_DESC_SIZE + rx_pkt_len + C.RXD_DESC_SIZE > len(buf):
        return None

    # The skb is frame_size long whatever the URB's actual_length (rt2x00queue.c:37, 68)
    skb = buf.ljust(C.AGGREGATION_SIZE + C.RXINFO_DESC_SIZE + C.RXWI_DESC_SIZE_4WORDS, bytes(1))

    rxdesc = rxdone_entry_desc()
    skb = rt2800usb_fill_rxdone(skb, rxdesc, ev, lna_gain, curr_band_2ghz)

    if rxdesc.size == 0 or rxdesc.size > C.AGGREGATION_SIZE:
        logger.error("Wrong frame size %d max %d", rxdesc.size, C.AGGREGATION_SIZE)
        return None

    header_length = ieee80211_get_hdrlen_from_skb(skb)

    if header_length and rxdesc.size > header_length and rxdesc.dev_flags & C.RXDONE_L2PAD:
        # rt2x00queue_remove_l2pad (rt2x00queue.c:165-174)
        l2pad = (-header_length & 3) if len(skb) > header_length else 0
        skb = skb[:header_length] + skb[header_length + l2pad:]

    # skb_trim (rt2x00dev.c:806) keeps a frame shorter than the MPDU size; wifit3 drops it
    if rxdesc.size > len(skb):
        return None
    skb = skb[:rxdesc.size]

    if rxdesc.rate_mode == C.RATE_MODE_HT_MIX or rxdesc.rate_mode == C.RATE_MODE_HT_GREENFIELD:
        rxdesc.encoding = C.RX_ENC_HT

    return skb, rxdesc


def read_rx_burst(dev: usb.core.Device, ep: int, *, timeout_ms: int = 100) -> bytes | None:
    """One bulk-IN read of the RX skb's frame_size (rt2x00queue.c:37, rt2800usb.c:727-730);
    ``None`` on timeout."""
    try:
        data = bytes(dev.read(ep, C.AGGREGATION_SIZE + C.RXINFO_DESC_SIZE + C.RXWI_DESC_SIZE_4WORDS,
                              timeout_ms))
        if logger.isEnabledFor(TRACE):
            logger.log(TRACE, "RX bulk-IN <%dB>", len(data))
        return data
    except usb.core.USBError as e:
        err = getattr(e, "errno", None)
        if (isinstance(e, usb.core.USBTimeoutError) or err in (110, 10060)
                or "timeout" in str(e).lower()):
            if logger.isEnabledFor(TRACE):
                logger.log(TRACE, "RX bulk-IN timeout")
            return None
        raise
