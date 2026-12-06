"""TX path for the RT3070: build TXINFO + TXWI + bulk-OUT (WIRE ONLY).

Ported from ``rt2800usb_write_tx_desc`` (rt2800usb.c:401-451) + ``rt2800_write_tx_data``
(rt2800lib.c:795-853). The descriptor is built and the bulk-OUT path is wired, but this
driver NEVER fires a frame on its own — injection/deauth is the user's explicit action
[[passive_by_default]]. Bulk-OUT is chip-bound and out of the control gate, so the
descriptor is verified against the kernel + the family wire-format scars, not by
``verify_pcap``.

Wire layout (``rt2800usb_get_tx_data_len`` :440-451):

    | TXINFO | TXWI | 802.11 header | L2 pad | payload | pad | USB end pad |
             |<------------- tx_pkt_len ------------->|

Family scars honored (re-derived; see chips/rt3572/RT3572.md §TX): the trailing
+4 USB end pad is mandatory (the chip silently drops bulk-OUT without it); ``QSEL=2``
(EDCA — the only QSEL the data path accepts); ``WIV=1`` + zeroed
IV words so the inject isn't WEP-encrypted with a zero IV.
"""
from __future__ import annotations

import logging
import struct

import usb.core

from wifit3.chips import log_trace

from . import constants as C
from .constants import set_field

logger = logging.getLogger(__name__)

BROADCAST_MAC = b"\xff" * 6
DEAUTH_REASON_CLASS3 = 7
# 802.11 duration/ID (NAV) aireplay-ng stamps into its deauth template — matched against
# capture-1's bulk-OUT (every wire deauth carried dur=0x013a). The sequence number is
# stamped per-frame by the injector (driver.inject_frame), not here.
DEAUTH_DURATION = 0x013A

# wme.c:23-32; IEEE80211_AC_* (mac80211.h:169-172) equal QID_AC_* (rt2x00queue.h:47-50).
ieee802_1d_to_ac = (C.QID_AC_BE, C.QID_AC_BK, C.QID_AC_BK, C.QID_AC_BE,
                    C.QID_AC_VI, C.QID_AC_VI, C.QID_AC_VO, C.QID_AC_VO)


def ieee80211_has_a4(fc: int) -> bool:
    return (fc & (C.IEEE80211_FCTL_TODS | C.IEEE80211_FCTL_FROMDS)) == C.IEEE80211_FCTL_TODS | C.IEEE80211_FCTL_FROMDS


def ieee80211_is_data_qos(fc: int) -> bool:
    return (fc & (C.IEEE80211_FCTL_FTYPE | C.IEEE80211_STYPE_QOS_DATA)
            == C.IEEE80211_FTYPE_DATA | C.IEEE80211_STYPE_QOS_DATA)


def ieee80211_get_qos_ctl(frame: bytes) -> int:
    """The byte ieee80211_get_qos_ctl points at (ieee80211.h:2287-2299)."""
    fc = int.from_bytes(frame[0:2], "little")
    if ieee80211_has_a4(fc):
        return frame[30]
    return frame[24]


def ieee80211_hdrlen(fc: int) -> int:
    """net/wireless/util.c:430-474."""
    hdrlen = 24
    if (fc & C.IEEE80211_FCTL_FTYPE) == C.IEEE80211_FTYPE_EXT:
        return 4
    if (fc & C.IEEE80211_FCTL_FTYPE) == C.IEEE80211_FTYPE_DATA:
        if ieee80211_has_a4(fc):
            hdrlen = 30
        if ieee80211_is_data_qos(fc):
            hdrlen += C.IEEE80211_QOS_CTL_LEN
            if fc & C.IEEE80211_FCTL_ORDER:
                hdrlen += C.IEEE80211_HT_CTL_LEN
        return hdrlen
    if (fc & C.IEEE80211_FCTL_FTYPE) == C.IEEE80211_FTYPE_MGMT:
        if fc & C.IEEE80211_FCTL_ORDER:
            hdrlen += C.IEEE80211_HT_CTL_LEN
        return hdrlen
    if (fc & C.IEEE80211_FCTL_FTYPE) == C.IEEE80211_FTYPE_CTL:
        if (fc & 0x00E0) == 0x00C0:
            hdrlen = 10
        else:
            hdrlen = 16
    return hdrlen


def ieee80211_select_queue_80211(frame: bytes) -> int:
    """skb->priority as wme.c:132-144 sets it for a monitor vif (no wmm_acm, no sta), then the queue
    mapping ieee80211_ac_from_tid(skb->priority) (tx.c:2443-2444)."""
    fc = int.from_bytes(frame[0:2], "little")
    if (fc & C.IEEE80211_FCTL_FTYPE) != C.IEEE80211_FTYPE_DATA:
        priority = 7
    elif not ieee80211_is_data_qos(fc):
        priority = 0
    else:
        priority = ieee80211_get_qos_ctl(frame) & C.IEEE80211_QOS_CTL_TAG1D_MASK
    return ieee802_1d_to_ac[priority & 7]


def rt2x00queue_insert_l2pad(skb: bytes, hdr_len: int) -> bytes:
    """skb_push + memmove of the header leave its last L2PAD_SIZE bytes in the pad (rt2x00queue.c:154-163)."""
    if len(skb) > hdr_len:
        l2pad = -hdr_len & 3
    else:
        l2pad = 0
    return skb[:hdr_len] + skb[hdr_len - l2pad:]


def rt2800_write_tx_data(length: int, more_frag: bool, ack: bool, qid: int, entry_idx: int) -> bytes:
    """TXWI. TX_OP: CONFIG_HT_DISABLED and IEEE80211_TX_CTL_FIRST_FRAGMENT (tx.c:1295) (rt2x00queue.c:329-335);
    MCS / PHYMODE: 1 Mbps, RATE_MCS(RATE_MODE_CCK, 0) (rt2x00dev.c:880-886)."""
    word0 = 0
    word0 = set_field(word0, C.TXWI_W0_FRAG, more_frag)
    word0 = set_field(word0, C.TXWI_W0_TX_OP, C.TXOP_BACKOFF)
    word0 = set_field(word0, C.TXWI_W0_MCS, 0)
    word0 = set_field(word0, C.TXWI_W0_PHYMODE, C.RATE_MODE_CCK)

    word1 = 0
    word1 = set_field(word1, C.TXWI_W1_ACK, ack)
    word1 = set_field(word1, C.TXWI_W1_NSEQ, 0)
    word1 = set_field(word1, C.TXWI_W1_WIRELESS_CLI_ID, 0)
    word1 = set_field(word1, C.TXWI_W1_MPDU_TOTAL_BYTE_COUNT, length)
    word1 = set_field(word1, C.TXWI_W1_PACKETID_QUEUE, qid)
    word1 = set_field(word1, C.TXWI_W1_PACKETID_ENTRY, (entry_idx % 3) + 1)
    return struct.pack("<4I", word0, word1, 0, 0)


def rt2800usb_write_tx_desc(skb_len: int, burst: bool) -> bytes:
    """TXINFO for an skb of ``skb_len`` bytes counting TXINFO and TXWI."""
    word = 0
    word = set_field(word, C.TXINFO_W0_USB_DMA_TX_PKT_LEN, ((skb_len + 3) & ~3) - C.TXINFO_DESC_SIZE)
    word = set_field(word, C.TXINFO_W0_WIV, 1)
    word = set_field(word, C.TXINFO_W0_QSEL, C.QSEL_EDCA)
    word = set_field(word, C.TXINFO_W0_SW_USE_LAST_ROUND, 0)
    word = set_field(word, C.TXINFO_W0_USB_DMA_NEXT_VALID, 0)
    word = set_field(word, C.TXINFO_W0_USB_DMA_TX_BURST, burst)
    return struct.pack("<I", word)


def rt2800usb_get_tx_data_len(skb_len: int) -> int:
    return ((skb_len + 3) & ~3) + 4


def rt2x00usb_kick_tx_entry(dev: usb.core.Device, usb_endpoint: int, skb: bytes) -> None:
    """The URB has no timeout (rt2x00usb.c:325-330); 0 is libusb's none."""
    length = rt2800usb_get_tx_data_len(len(skb))
    skb = skb + bytes(length - len(skb))          # skb_padto
    if logger.isEnabledFor(log_trace.TRACE):
        logger.trace("bulk-OUT EP 0x%02x (%dB): %s", usb_endpoint, length, skb.hex())
    dev.write(usb_endpoint, skb, 0)


def rt2x00queue_write_tx_frame(dev: usb.core.Device, usb_endpoint: int, frame: bytes, no_ack: bool, qid: int,
                               entry_idx: int) -> None:
    """rt2x00queue.c:614-706 under the caller's queue->tx_lock and Q_INDEX. The caller dropped frames under
    10 B or their header, so ieee80211_get_hdrlen_from_skb (util.c:476-487) is ieee80211_hdrlen."""
    fc = int.from_bytes(frame[0:2], "little")
    length = len(frame)
    header_length = ieee80211_hdrlen(fc)
    burst = False
    if (fc & (C.IEEE80211_FCTL_FTYPE | C.IEEE80211_FCTL_STYPE)
            in (C.IEEE80211_FTYPE_CTL | C.IEEE80211_STYPE_RTS, C.IEEE80211_FTYPE_CTL | C.IEEE80211_STYPE_CTS)):
        burst = True
    more_frag = False
    if fc & C.IEEE80211_FCTL_MOREFRAGS:
        burst = True
        more_frag = True

    skb = rt2x00queue_insert_l2pad(frame, header_length)   # REQUIRE_L2PAD (rt2800lib.c:12082)
    txwi = rt2800_write_tx_data(length, more_frag, not no_ack, qid, entry_idx)
    txinfo = rt2800usb_write_tx_desc(C.TXINFO_DESC_SIZE + len(txwi) + len(skb), burst)
    rt2x00usb_kick_tx_entry(dev, usb_endpoint, txinfo + txwi + skb)


def build_deauth(target_mac: bytes, bssid: bytes, *, src_mac: bytes | None = None,
                 reason: int = DEAUTH_REASON_CLASS3) -> bytes:
    """A 26-byte 802.11 deauth MPDU (no FCS), byte-matching aireplay-ng's template:
    FC=0xC000, duration=0x013a, addr1=target / addr2=src / addr3=bssid, seqctl=0 (the
    injector stamps the running sequence number), reason. Verified against capture-1."""
    if len(target_mac) != 6 or len(bssid) != 6:
        raise ValueError("MAC addresses must be 6 bytes")
    src_mac = bssid if src_mac is None else src_mac
    if len(src_mac) != 6:
        raise ValueError("src_mac must be 6 bytes")
    return (bytes([0xC0, 0x00]) + struct.pack("<H", DEAUTH_DURATION)
            + target_mac + src_mac + bssid + bytes([0x00, 0x00]) + struct.pack("<H", reason))
