"""rt2500usb RX path: bulk-IN URB → 802.11 MPDU + RSSI.

URB layout (rt2500usb.c:1216-1287, rt2500usb_fill_rxdone). Unlike most
chips, the RX descriptor **trails** the frame data:

    [802.11 frame (DATABYTE_COUNT bytes)] [align pad] [RXD (16B)]

The kernel locates the RXD at ``skb->data + (actual_length - desc_size)``
and trims the skb to ``RXD_W0_DATABYTE_COUNT``. So:
  * RXD       = buf[-16:]            (4 x __le32)
  * frame     = buf[0 : DATABYTE_COUNT]
  * RSSI dBm  = RXD_W1_RSSI - rssi_offset   (DEFAULT_RSSI_OFFSET 120, rt2500usb.c:1791)
  * RXD_W0 carries CRC/PHYSICAL error + OFDM/MY_BSS flags

Verified against driver_captures/captures_rt2500usb/capture-2 frame 1453: a
232-byte URB decoded to a 215-byte CCK beacon at RSSI -46 dBm with one
alignment-pad byte before the descriptor.
"""
from __future__ import annotations

import errno
import logging
import os
import struct
from dataclasses import dataclass
from typing import Optional

import usb.core

from .constants import (
    DATA_FRAME_SIZE,
    DEFAULT_RSSI_OFFSET,
    FCS_LEN,
    RATE_MODE_CCK,
    RXD_DESC_SIZE,
    RXD_W0_CRC_ERROR,
    RXD_W0_DATABYTE_COUNT,
    RXD_W0_MY_BSS,
    RXD_W0_OFDM,
    RXD_W0_PHYSICAL_ERROR,
    RXD_W1_RSSI,
    RXD_W1_SIGNAL,
    RXDONE_SIGNAL_BITRATE,
    RXDONE_SIGNAL_PLCP,
    USB_ENDPOINT_MAXP_MASK,
    rt2x00_rate,
    rt2x00_supported_rates,
)

logger = logging.getLogger(__name__)


def rt2x00usb_find_endpoints(dev: usb.core.Device) -> tuple[int, int, int]:
    """rx->usb_endpoint, tx[0]'s usb_endpoint and usb_maxpacket, endpoints as addresses
    (rt2x00usb.c:579-636)."""
    rx_usb_endpoint = 0
    tx_usb_endpoint = 0
    tx_usb_maxpacket = 0
    for ep_desc in dev.get_active_configuration()[(0, 0)]:
        if ep_desc.bmAttributes & 0x03 != 0x02:
            continue
        if ep_desc.bEndpointAddress & 0x80:
            rx_usb_endpoint = ep_desc.bEndpointAddress
        elif not tx_usb_endpoint:
            # Later bulk-OUTs go to tx[1], bcn, atim; mac80211 queues every frame on tx[0]:
            # hw->queues 2 < IEEE80211_NUM_ACS (rt2x00dev.c:1135, iface.c:917-918).
            tx_usb_endpoint = ep_desc.bEndpointAddress
            tx_usb_maxpacket = ep_desc.wMaxPacketSize & USB_ENDPOINT_MAXP_MASK
            if not tx_usb_maxpacket:
                tx_usb_maxpacket = 1

    if not rx_usb_endpoint or not tx_usb_endpoint:
        logger.error("Bulk-in/Bulk-out endpoints not found")
        raise IOError(errno.EPIPE, os.strerror(errno.EPIPE))
    return rx_usb_endpoint, tx_usb_endpoint, tx_usb_maxpacket


@dataclass(frozen=True)
class RxFrame:
    mpdu: bytes
    rssi_dbm: int
    signal: int
    ofdm: bool
    my_bss: bool
    has_fcs_error: bool


def rt2x00lib_rxdone_read_signal(signal: int, type: int, bitrates: tuple[rt2x00_rate, ...]) -> int:
    """rt2x00dev.c:691-735 for rate_mode RATE_MODE_CCK: rt2500usb_fill_rxdone never sets rate_mode
    (memset 0, rt2x00dev.c:769) nor RXDONE_SIGNAL_MCS."""
    for i, rate in enumerate(bitrates):
        if ((type == RXDONE_SIGNAL_PLCP and rate.plcp == signal)
                or (type == RXDONE_SIGNAL_BITRATE and rate.bitrate == signal)):
            return i

    logger.warning("Frame received with unrecognized signal, mode=0x%.4x, signal=0x%.4x, type=%d",
                   RATE_MODE_CCK, signal, type)
    return 0


def parse_rx_urb(buf: bytes, *, rssi_offset: int = DEFAULT_RSSI_OFFSET,
                 bitrates: tuple[rt2x00_rate, ...] = rt2x00_supported_rates) -> Optional[RxFrame]:
    """rt2500usb_fill_rxdone with rt2x00lib_rxdone's size check (rt2x00dev.c:776-781) and signal lookup
    (811) on the curr_band's bitrates, and mac80211's FCS_LEN drop (rx.c:893-899); None where those drop."""
    if len(buf) < RXD_DESC_SIZE:                # ENTRY_DATA_IO_FAILED (rt2x00usb.c:385-386)
        return None

    rxd = buf[-RXD_DESC_SIZE:]
    word0, word1 = struct.unpack_from("<II", rxd, 0)

    rssi_raw = word1 & RXD_W1_RSSI
    signal = (word1 & RXD_W1_SIGNAL) >> 8
    if word0 & RXD_W0_OFDM:
        type = RXDONE_SIGNAL_PLCP
    else:
        type = RXDONE_SIGNAL_BITRATE

    size = (word0 & RXD_W0_DATABYTE_COUNT) >> 16
    if size == 0 or size > DATA_FRAME_SIZE:
        logger.error("Wrong frame size %d max %d", size, DATA_FRAME_SIZE)
        return None
    if size > len(buf) - RXD_DESC_SIZE:
        # Frame must fit before the trailing descriptor (allowing for the
        # optional 1-byte alignment pad).
        return None

    # rx_status->rate_idx has no consumer; the lookup's effect is its warn
    rt2x00lib_rxdone_read_signal(signal, type, bitrates)

    if size <= FCS_LEN:                         # RX_INCLUDES_FCS (rt2500usb.c:1680)
        return None

    # rt2500usb hardware reports DATABYTE_COUNT inclusive of the on-air
    # 4-byte 802.11 FCS — strip it so consumers see only the MPDU body.
    # Confirmed via FCSDIAG CRC tally on hardware (100% has_fcs ratio); the
    # has_fcs_error flag above is set separately by the chip and survives
    # this strip.
    return RxFrame(
        mpdu=bytes(buf[:size - FCS_LEN]),
        rssi_dbm=rssi_raw - rssi_offset,
        signal=signal,
        ofdm=bool(word0 & RXD_W0_OFDM),
        my_bss=bool(word0 & RXD_W0_MY_BSS),
        has_fcs_error=bool(word0 & (RXD_W0_CRC_ERROR | RXD_W0_PHYSICAL_ERROR)),
    )


def read_rx_burst(
    dev: usb.core.Device,
    ep: int,
    *,
    timeout_ms: int = 100,
) -> Optional[bytes]:
    """One bulk-IN read of the RX skb's frame_size, data_size + desc_size (rt2x00queue.c:37,
    rt2500usb.c:1856-1857); None on timeout."""
    try:
        data = dev.read(ep, DATA_FRAME_SIZE + RXD_DESC_SIZE, timeout_ms)
        return bytes(data)
    except usb.core.USBError as e:
        err = getattr(e, "errno", None)
        if (isinstance(e, usb.core.USBTimeoutError) or err in (110, 10060)
                or "timeout" in str(e).lower()):
            return None
        raise
