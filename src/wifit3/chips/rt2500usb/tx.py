"""rt2500usb TX path: 802.11 frame → TXD + bulk-OUT.

rt2x00queue_create_tx_descriptor (rt2x00queue.c:384-479) + rt2500usb_write_tx_desc (rt2500usb.c:1056-1111)
+ rt2500usb_get_tx_data_len (rt2500usb.c:1199-1211). The 5×u32 TX descriptor is prepended to the frame; the
whole buffer goes out on the bulk-OUT endpoint. The chip appends the 4-byte FCS, so ``frame`` excludes it.

TX is only ever invoked behind explicit user action [[passive_by_default]].
"""
from __future__ import annotations

import logging
import struct

import usb.core

from .constants import (
    DEV_RATE_OFDM,
    IEEE80211_FCTL_FROMDS,
    IEEE80211_FCTL_FTYPE,
    IEEE80211_FCTL_MOREFRAGS,
    IEEE80211_FCTL_ORDER,
    IEEE80211_FCTL_STYPE,
    IEEE80211_FCTL_TODS,
    IEEE80211_FTYPE_CTL,
    IEEE80211_FTYPE_DATA,
    IEEE80211_FTYPE_EXT,
    IEEE80211_FTYPE_MGMT,
    IEEE80211_HT_CTL_LEN,
    IEEE80211_QOS_CTL_LEN,
    IEEE80211_STYPE_QOS_DATA,
    IEEE80211_STYPE_RTS,
    IFS_BACKOFF,
    IFS_SIFS,
    RATE_MODE_CCK,
    RATE_MODE_OFDM,
    TXD_W0_ACK,
    TXD_W0_DATABYTE_COUNT,
    TXD_W0_IFS,
    TXD_W0_MORE_FRAG,
    TXD_W0_NEW_SEQ,
    TXD_W0_OFDM,
    TXD_W0_RETRY_LIMIT,
    TXD_W1_AIFS,
    TXD_W1_CWMIN,
    TXD_W1_CWMAX,
    TXD_W2_PLCP_LENGTH_HIGH,
    TXD_W2_PLCP_LENGTH_LOW,
    TXD_W2_PLCP_SERVICE,
    TXD_W2_PLCP_SIGNAL,
    rt2x00_rate,
)
from .transport import set_field16 as set_field   # width-agnostic

logger = logging.getLogger(__name__)

# queue->aifs / cw_min / cw_max (rt2x00queue.c:1222-1224).
_AIFS = 2
_CWMIN = 5
_CWMAX = 10

# The URB has no timeout (rt2x00usb.c:325-330); wifit3 can't hang, so a write the chip never drains
# times out after 1000 ms and the frame is dropped.
_TX_TIMEOUT_MS = 1000


def ieee80211_has_a4(fc: int) -> bool:
    return (fc & (IEEE80211_FCTL_TODS | IEEE80211_FCTL_FROMDS)) == IEEE80211_FCTL_TODS | IEEE80211_FCTL_FROMDS


def ieee80211_is_data_qos(fc: int) -> bool:
    return (fc & (IEEE80211_FCTL_FTYPE | IEEE80211_STYPE_QOS_DATA)
            == IEEE80211_FTYPE_DATA | IEEE80211_STYPE_QOS_DATA)


def ieee80211_get_qos_ctl(frame: bytes) -> int:
    """The byte ieee80211_get_qos_ctl points at (ieee80211.h:2287-2299)."""
    fc = int.from_bytes(frame[0:2], "little")
    if ieee80211_has_a4(fc):
        return frame[30]
    return frame[24]


def ieee80211_hdrlen(fc: int) -> int:
    """net/wireless/util.c:430-474."""
    hdrlen = 24
    if (fc & IEEE80211_FCTL_FTYPE) == IEEE80211_FTYPE_EXT:
        return 4
    if (fc & IEEE80211_FCTL_FTYPE) == IEEE80211_FTYPE_DATA:
        if ieee80211_has_a4(fc):
            hdrlen = 30
        if ieee80211_is_data_qos(fc):
            hdrlen += IEEE80211_QOS_CTL_LEN
            if fc & IEEE80211_FCTL_ORDER:
                hdrlen += IEEE80211_HT_CTL_LEN
        return hdrlen
    if (fc & IEEE80211_FCTL_FTYPE) == IEEE80211_FTYPE_MGMT:
        if fc & IEEE80211_FCTL_ORDER:
            hdrlen += IEEE80211_HT_CTL_LEN
        return hdrlen
    if (fc & IEEE80211_FCTL_FTYPE) == IEEE80211_FTYPE_CTL:
        if (fc & 0x00E0) == 0x00C0:
            hdrlen = 10
        else:
            hdrlen = 16
    return hdrlen


def build_tx_desc(frame: bytes, ack: bool, hwrate: rt2x00_rate) -> bytes:
    """The 5×u32 LE TX descriptor for ``frame`` (no FCS) at ``hwrate``: rt2x00queue_create_tx_descriptor and
    its _plcp half (rt2x00queue.c:226-282, 384-479), then rt2500usb_write_tx_desc (rt2500usb.c:1056-1111)."""
    fc = int.from_bytes(frame[0:2], "little")
    # info->control.rates[0].count with no radiotap rate: hw->max_rate_tries is 0 for rt2500usb, so 1
    # (mac80211 rate.c:408-410, tx.c:799-800)
    count = 1
    retry_limit = count - 1
    more_frag = bool(fc & IEEE80211_FCTL_MOREFRAGS)
    # IEEE80211_TX_CTL_FIRST_FRAGMENT (mac80211 tx.c:1295) unless ENTRY_TXD_RTS_FRAME (rt2x00queue.c:412-418, 449-451)
    first_fragment = (fc & (IEEE80211_FCTL_FTYPE | IEEE80211_FCTL_STYPE)) != IEEE80211_FTYPE_CTL | IEEE80211_STYPE_RTS
    if hwrate.flags & DEV_RATE_OFDM:
        rate_mode = RATE_MODE_OFDM
    else:
        rate_mode = RATE_MODE_CCK

    if first_fragment:
        ifs = IFS_BACKOFF
    else:
        ifs = IFS_SIFS
    data_length = len(frame) + 4                # + CRC; no crypto overhead
    signal = hwrate.plcp
    service = 0x04
    if hwrate.flags & DEV_RATE_OFDM:
        length_high = (data_length >> 6) & 0x3f
        length_low = data_length & 0x3f
    else:
        residual = (data_length * 8 * 10) % hwrate.bitrate     # GET_DURATION_RES (rt2x00.h:85)
        duration = (data_length * 8 * 10) // hwrate.bitrate    # GET_DURATION (rt2x00.h:84)
        if residual != 0:
            duration += 1
            if hwrate.bitrate == 110 and residual <= 30:
                service |= 0x80
        length_high = (duration >> 8) & 0xff
        length_low = duration & 0xff

    word0 = 0
    word0 = set_field(word0, TXD_W0_RETRY_LIMIT, retry_limit)
    word0 = set_field(word0, TXD_W0_MORE_FRAG, int(more_frag))
    word0 = set_field(word0, TXD_W0_ACK, int(ack))
    word0 = set_field(word0, TXD_W0_OFDM, int(rate_mode == RATE_MODE_OFDM))
    word0 = set_field(word0, TXD_W0_NEW_SEQ, int(first_fragment))
    word0 = set_field(word0, TXD_W0_IFS, ifs)
    word0 = set_field(word0, TXD_W0_DATABYTE_COUNT, len(frame))

    word1 = 0
    word1 = set_field(word1, TXD_W1_AIFS, _AIFS)
    word1 = set_field(word1, TXD_W1_CWMIN, _CWMIN)
    word1 = set_field(word1, TXD_W1_CWMAX, _CWMAX)

    word2 = 0
    word2 = set_field(word2, TXD_W2_PLCP_SIGNAL, signal)
    word2 = set_field(word2, TXD_W2_PLCP_SERVICE, service)
    word2 = set_field(word2, TXD_W2_PLCP_LENGTH_LOW, length_low)
    word2 = set_field(word2, TXD_W2_PLCP_LENGTH_HIGH, length_high)

    return struct.pack("<5I", word0, word1, word2, 0, 0)


def _tx_data_len(buf_len: int, usb_maxpacket: int) -> int:
    """rt2500usb_get_tx_data_len: even length, and never an exact multiple
    of the USB packet size (would need a ZLP the chip doesn't expect)."""
    length = (buf_len + 1) & ~1                 # roundup to 2
    if length % usb_maxpacket == 0:
        length += 2
    return length


def build_tx_urb(frame: bytes, ack: bool, hwrate: rt2x00_rate, *, usb_maxpacket: int) -> bytes:
    """TXD + frame, zero-padded to the length rt2x00usb would send."""
    buf = build_tx_desc(frame, ack, hwrate) + frame
    length = _tx_data_len(len(buf), usb_maxpacket)
    if length > len(buf):
        buf = buf + b"\x00" * (length - len(buf))
    return buf


def inject(dev: usb.core.Device, ep_out: int, frame: bytes, ack: bool, hwrate: rt2x00_rate, *,
           usb_maxpacket: int) -> int:
    """Send one raw 802.11 frame (no FCS) out the bulk-OUT endpoint. Returns the number of bytes written."""
    urb = build_tx_urb(frame, ack, hwrate, usb_maxpacket=usb_maxpacket)
    return dev.write(ep_out, urb, _TX_TIMEOUT_MS)
