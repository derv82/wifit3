"""rt2800usb RX path: bulk-IN URB -> 802.11 MPDU + RSSI.

URB layout (rt2800usb.c:495-499):
    | RXINFO | RXWI | header | L2 pad | payload | pad | RXD | USB pad |
             |<------------ rx_pkt_len -------------->|
"""
from __future__ import annotations

import logging
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from .eeprom import EepromValues

import usb.core

from .constants import (
    AGGREGATION_SIZE,
    RATE_MODE_CCK,
    RT_RT5592,
    RXD_DESC_SIZE,
    RXD_W0_CIPHER_ERROR,
    RXD_W0_CRC_ERROR,
    RXD_W0_DECRYPTED,
    RXD_W0_L2PAD,
    RXD_W0_MY_BSS,
    RXINFO_DESC_SIZE,
    RXINFO_W0_USB_DMA_RX_PKT_LEN,
    RXWI_DESC_SIZE_4WORDS,
    RXWI_DESC_SIZE_6WORDS,
    RXWI_W0_MPDU_TOTAL_BYTE_COUNT,
    RXWI_W0_UDF,
    RXWI_W1_BW,
    RXWI_W1_MCS,
    RXWI_W1_PHYMODE,
    RXWI_W1_SHORT_GI,
    RXWI_W2_RSSI0,
    RXWI_W2_RSSI1,
    RXWI_W2_RSSI2,
)
from .tx import ieee80211_hdrlen

logger = logging.getLogger(__name__)


# ----------------------------------------------------------------------
# RX frame
# ----------------------------------------------------------------------
@dataclass(frozen=True)
class RxFrame:
    mpdu: bytes
    rssi_dbm: int
    mcs: int
    has_fcs_error: bool
    cipher: int
    cipher_status: int
    decrypted: bool
    my_bss: bool
    short_gi: bool
    bw: bool
    rate_mode: int


def rxwi_size_for_silicon(silicon_id: int) -> int:
    """RT5592 uses 6-word RXWI (24 B); everything else in our supported
    set uses 4-word (16 B). [SRC] rt2800lib.c:603-625 rt2800_get_txwi_rxwi_size."""
    if silicon_id == RT_RT5592:
        return RXWI_DESC_SIZE_6WORDS
    return RXWI_DESC_SIZE_4WORDS


# base_val is -12 for every silicon this driver supports (-2 only on RT6352,
# which we don't). [SRC] rt2800lib.c:861.
_RSSI_BASE_VAL = -12


@dataclass(frozen=True)
class RssiCal:
    """The per-band RSSI offsets + per-channel LNA gain that kernel
    rt2800_agc_to_rssi subtracts. All-zero until the first channel config."""
    offset0: int = 0
    offset1: int = 0
    offset2: int = 0
    lna_gain: int = 0


_DEFAULT_RSSI_CAL = RssiCal()


def rssi_cal_for_channel(eeprom: "EepromValues", channel: int) -> RssiCal:
    """Band offsets (rt2800_agc_to_rssi) + channel-range LNA gain
    (rt2800_config_lna_gain) for `channel`. [SRC] rt2800lib.c:867-878, 2407-2437."""
    if channel <= 14:
        return RssiCal(eeprom.rssi_bg_offset0, eeprom.rssi_bg_offset1,
                       eeprom.rssi_bg_offset2, eeprom.lna_gain_bg)
    if channel <= 64:
        lna = eeprom.lna_gain_a          # LNA_A0
    elif channel <= 128:
        lna = eeprom.lna_gain_a1
    else:
        lna = eeprom.lna_gain_a2
    return RssiCal(eeprom.rssi_a_offset0, eeprom.rssi_a_offset1,
                   eeprom.rssi_a_offset2, lna)


def _agc_to_rssi(rxwi_w2: int, cal: RssiCal) -> int:
    """rt2800_agc_to_rssi: rssiN is s8, so the subtraction wraps (rt2800lib.c:858-860, 886-888)."""
    def _s8(value: int) -> int:
        value &= 0xFF
        return value - 256 if value >= 128 else value

    rssi0 = _s8(rxwi_w2 & RXWI_W2_RSSI0)
    rssi1 = _s8((rxwi_w2 & RXWI_W2_RSSI1) >> 8)
    rssi2 = _s8((rxwi_w2 & RXWI_W2_RSSI2) >> 16)

    base_val = _RSSI_BASE_VAL
    rssi0 = _s8(base_val - cal.offset0 - cal.lna_gain - rssi0) if rssi0 else -128
    rssi1 = _s8(base_val - cal.offset1 - cal.lna_gain - rssi1) if rssi1 else -128
    rssi2 = _s8(base_val - cal.offset2 - cal.lna_gain - rssi2) if rssi2 else -128

    rssi0 = max(rssi0, rssi1)
    return max(rssi0, rssi2)


def parse_rx_urb(
    buf: bytes, *, rxwi_size: int = RXWI_DESC_SIZE_4WORDS, rssi_cal: "RssiCal | None" = None,
) -> Optional[RxFrame]:
    """One bulk-IN URB through rt2x00usb_interrupt_rxdone, rt2800usb_fill_rxdone,
    rt2800_process_rxwi and rt2x00lib_rxdone; None where the C drops it."""
    if len(buf) < RXINFO_DESC_SIZE:                  # rt2x00usb.c:385
        return None

    # The skb is frame_size long whatever the URB's actual_length (rt2x00queue.c:37, 68).
    skb = bytes(buf).ljust(AGGREGATION_SIZE + RXINFO_DESC_SIZE + rxwi_size, b"\0")

    rxinfo_w0 = struct.unpack_from("<I", skb, 0)[0]
    rx_pkt_len = rxinfo_w0 & RXINFO_W0_USB_DMA_RX_PKT_LEN
    skb = skb[RXINFO_DESC_SIZE:]
    if rx_pkt_len == 0 or rx_pkt_len > AGGREGATION_SIZE:
        logger.error("Bad frame size %d, forcing to 0", rx_pkt_len)
        return None
    # The C reads the skb's stale tail past actual_length (rt2800usb.c:513-518); wifit3 drops the frame
    if RXINFO_DESC_SIZE + rx_pkt_len + RXD_DESC_SIZE > len(buf):
        return None

    rxd_w0 = struct.unpack_from("<I", skb, rx_pkt_len)[0]
    crc_error = bool(rxd_w0 & RXD_W0_CRC_ERROR)
    cipher_status = (rxd_w0 & RXD_W0_CIPHER_ERROR) >> 9
    decrypted = bool(rxd_w0 & RXD_W0_DECRYPTED)
    my_bss = bool(rxd_w0 & RXD_W0_MY_BSS)
    l2pad = bool(rxd_w0 & RXD_W0_L2PAD)

    # rt2800_process_rxwi reads the RXWI words from the buffer, past a shorter skb.
    rxwi_w0, rxwi_w1, rxwi_w2 = struct.unpack_from("<3I", skb, 0)
    skb = skb[:rx_pkt_len]

    cipher = (rxwi_w0 & RXWI_W0_UDF) >> 13
    size = (rxwi_w0 & RXWI_W0_MPDU_TOTAL_BYTE_COUNT) >> 16
    short_gi = bool(rxwi_w1 & RXWI_W1_SHORT_GI)
    bw = bool(rxwi_w1 & RXWI_W1_BW)
    signal = (rxwi_w1 & RXWI_W1_MCS) >> 16
    rate_mode = (rxwi_w1 & RXWI_W1_PHYMODE) >> 30
    if rate_mode == RATE_MODE_CCK:
        signal &= ~0x8
    rssi = _agc_to_rssi(rxwi_w2, rssi_cal or _DEFAULT_RSSI_CAL)

    # skb_pull returns NULL and pulls nothing when the skb is shorter than the RXWI.
    if len(skb) >= rxwi_size:
        skb = skb[rxwi_size:]

    if size == 0 or size > AGGREGATION_SIZE:
        logger.error("Wrong frame size %d max %d", size, AGGREGATION_SIZE)
        return None

    # ieee80211_get_hdrlen_from_skb (net/wireless/util.c:476-487)
    header_length = 0
    if len(skb) >= 10:
        header_length = ieee80211_hdrlen(int.from_bytes(skb[0:2], "little"))
        if header_length > len(skb):
            header_length = 0

    if header_length and size > header_length and l2pad:
        # rt2x00queue_remove_l2pad (rt2x00queue.c:165-174): memmove the header up, skb_pull.
        pad = (-header_length & 3) if len(skb) > header_length else 0
        skb = (skb[:header_length] + skb[header_length + pad:])[:len(skb) - pad]

    # skb_trim (rt2x00dev.c:806) keeps a frame shorter than the MPDU size; wifit3 drops it
    if size > len(skb):
        return None
    mpdu = skb[:size]

    return RxFrame(
        mpdu=mpdu,
        rssi_dbm=rssi,
        mcs=signal,
        has_fcs_error=crc_error,
        cipher=cipher,
        cipher_status=cipher_status,
        decrypted=decrypted,
        my_bss=my_bss,
        short_gi=short_gi,
        bw=bw,
        rate_mode=rate_mode,
    )


def read_rx_burst(
    dev: usb.core.Device,
    ep: int,
    rxwi_size: int,
    *,
    timeout_ms: int = 100,
) -> Optional[bytes]:
    """One bulk-IN read of the RX skb's frame_size (rt2x00queue.c:37, rt2x00usb.c:410-413).
    Returns None on timeout, bytes on success."""
    try:
        data = dev.read(ep, AGGREGATION_SIZE + RXINFO_DESC_SIZE + rxwi_size, timeout_ms)
        return bytes(data)
    except usb.core.USBError as e:
        err = getattr(e, "errno", None)
        if (isinstance(e, usb.core.USBTimeoutError) or err in (110, 10060)
                or "timeout" in str(e).lower()):
            return None
        raise
