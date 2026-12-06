"""TX path for the RT5372 (RT5392): build TXINFO + TXWI + bulk-OUT (WIRE ONLY).

Ported from ``rt2800usb_write_tx_desc`` (rt2800usb.c:401-451) + ``rt2800_write_tx_data``
(rt2800lib.c:795-853). The descriptor is built and the bulk-OUT path is wired, but this
driver NEVER fires a frame on its own — injection/deauth is the user's explicit action
[[passive_by_default]]. Bulk-OUT is chip-bound and out of the control gate, so the
descriptor is verified against the kernel wire-format, not by ``verify_pcap``.

Wire layout (``rt2800usb_get_tx_data_len`` :440-451):

    | TXINFO(4) | TXWI(16) | 802.11 header | L2 pad | payload | pad | USB end pad(4) |
                |<----------------- USB_DMA_TX_PKT_LEN ----------------->|

Family wire-format facts honored, all from the kernel: the trailing +4 USB end pad is
mandatory [SRC rt2800usb.c:440-451 ``roundup(skb_len, 4) + 4``] — the chip silently drops
the bulk-OUT without it; ``QSEL=2`` (EDCA — the only QSEL the data path accepts,
rt2800usb.c:422); ``TX_OP=TXOP_BACKOFF`` (rt2x00queue.c:329-335); ``WIV=1`` +
zeroed IV words so the inject isn't WEP-encrypted with a zero IV (the crypto engine is
disarmed at init). RT539x uses a 16-byte (4-word) TXWI — same as the RF30xx family.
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
# 802.11 duration/ID (NAV) aireplay-ng stamps into its deauth template. The sequence
# number is stamped per-frame by the injector (driver.inject_frame), not here.
DEAUTH_DURATION = 0x013A

# wme.c:23-32; IEEE80211_AC_* (mac80211.h:169-172) equal QID_AC_* (rt2x00queue.h:47-50).
ieee802_1d_to_ac = (C.QID_AC_BE, C.QID_AC_BK, C.QID_AC_BK, C.QID_AC_BE,
                    C.QID_AC_VI, C.QID_AC_VI, C.QID_AC_VO, C.QID_AC_VO)


def ieee80211_has_a4(fc: int) -> bool:
    a4 = C.IEEE80211_FCTL_TODS | C.IEEE80211_FCTL_FROMDS
    return (fc & a4) == a4


def ieee80211_is_data_qos(fc: int) -> bool:
    return (fc & (C.IEEE80211_FCTL_FTYPE | C.IEEE80211_STYPE_QOS_DATA)
            == C.IEEE80211_FTYPE_DATA | C.IEEE80211_STYPE_QOS_DATA)


def ieee80211_get_qos_ctl(frame: bytes) -> int:
    """The QoS control byte ieee80211_get_qos_ctl points at (ieee80211.h:2287-2299)."""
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


def build_mgmt_txdesc(length: int, skb_len: int, qid: int, entry_idx: int, *, use_no_ack: bool, burst: bool,
                      more_frag: bool) -> bytes:
    """TXINFO + TXWI for a frame of txdesc->length ``length`` that is ``skb_len`` bytes after the
    L2 pad [SRC rt2800usb.c:401-435, rt2800lib.c:795-853]."""
    aligned = (skb_len + 3) & ~3
    pkt_len = C.TXWI_DESC_SIZE_4WORDS + aligned        # TXWI + frame + pad; NOT TXINFO

    txinfo_w0 = 0
    txinfo_w0 = set_field(txinfo_w0, C.TXINFO_W0_USB_DMA_TX_PKT_LEN, pkt_len)
    txinfo_w0 = set_field(txinfo_w0, C.TXINFO_W0_WIV, 1)        # use descriptor IV (zeros)
    txinfo_w0 = set_field(txinfo_w0, C.TXINFO_W0_QSEL, C.QSEL_EDCA)
    txinfo_w0 = set_field(txinfo_w0, C.TXINFO_W0_USB_DMA_TX_BURST, burst)

    # TX_OP: CONFIG_HT_DISABLED and IEEE80211_TX_CTL_FIRST_FRAGMENT (tx.c:1295) pick TXOP_BACKOFF
    # (rt2x00queue.c:329-335); MCS and PHYMODE of 1 Mbps, RATE_MCS(RATE_MODE_CCK, 0) (rt2x00dev.c:879-886)
    txwi_w0 = 0
    txwi_w0 = set_field(txwi_w0, C.TXWI_W0_FRAG, more_frag)
    txwi_w0 = set_field(txwi_w0, C.TXWI_W0_TX_OP, C.TXOP_BACKOFF)
    txwi_w0 = set_field(txwi_w0, C.TXWI_W0_MCS, 0)
    txwi_w0 = set_field(txwi_w0, C.TXWI_W0_PHYMODE, C.RATE_MODE_CCK)

    txwi_w1 = 0
    txwi_w1 = set_field(txwi_w1, C.TXWI_W1_ACK, 0 if use_no_ack else 1)
    txwi_w1 = set_field(txwi_w1, C.TXWI_W1_NSEQ, 0)            # use the frame's seqctl
    txwi_w1 = set_field(txwi_w1, C.TXWI_W1_WIRELESS_CLI_ID, 0)  # broadcast / unassociated
    txwi_w1 = set_field(txwi_w1, C.TXWI_W1_MPDU_TOTAL_BYTE_COUNT, length)
    txwi_w1 = set_field(txwi_w1, C.TXWI_W1_PACKETID_QUEUE, qid)
    txwi_w1 = set_field(txwi_w1, C.TXWI_W1_PACKETID_ENTRY, (entry_idx % 3) + 1)

    # TXWI W2/W3 are IV/EIV — zeroed (no HW crypto on an inject).
    return struct.pack("<5I", txinfo_w0, txwi_w0, txwi_w1, 0, 0)


def build_frame(frame: bytes, qid: int, entry_idx: int, *, use_no_ack: bool) -> bytes:
    """Full bulk-OUT payload: ``[TXINFO|TXWI|header|L2 pad|payload|align pad|USB end pad]``.

    ``frame`` is the MPDU without FCS (the chip appends it). The +4 USB end pad is
    mandatory [SRC rt2800usb.c:440-451 ``roundup(skb_len, 4) + 4``]."""
    # rt2x00queue_create_tx_descriptor (rt2x00queue.c:400-433); ieee80211_get_hdrlen_from_skb is
    # ieee80211_hdrlen here: the caller dropped frames under 10 B or under their header.
    fc = int.from_bytes(frame[0:2], "little")
    length = len(frame)
    header_length = ieee80211_hdrlen(fc)
    burst = (fc & (C.IEEE80211_FCTL_FTYPE | C.IEEE80211_FCTL_STYPE)
             in (C.IEEE80211_FTYPE_CTL | C.IEEE80211_STYPE_RTS, C.IEEE80211_FTYPE_CTL | C.IEEE80211_STYPE_CTS))
    more_frag = bool(fc & C.IEEE80211_FCTL_MOREFRAGS)
    if more_frag:
        burst = True

    # rt2x00queue_insert_l2pad (rt2x00queue.c:154-163), REQUIRE_L2PAD (rt2800lib.c:12082): skb_push
    # then memmove of the header leaves the header's last l2pad bytes in the pad
    l2pad = (-header_length & 3) if length > header_length else 0
    frame = frame[:header_length] + frame[header_length - l2pad:header_length] + frame[header_length:]

    prefix = build_mgmt_txdesc(length, len(frame), qid, entry_idx, use_no_ack=use_no_ack, burst=burst,
                               more_frag=more_frag)
    pad = (-len(frame)) & 3
    return prefix + frame + b"\x00" * pad + b"\x00\x00\x00\x00"


def send_frame(dev: usb.core.Device, ep: int, frame: bytes, qid: int, entry_idx: int, *, use_no_ack: bool) -> int:
    """Build + bulk-OUT one frame on ``ep``. The driver gates this behind an explicit
    user action — nothing on the scan/connect path calls it [[passive_by_default]]."""
    payload = build_frame(frame, qid, entry_idx, use_no_ack=use_no_ack)
    if logger.isEnabledFor(log_trace.TRACE):
        logger.trace("bulk-OUT EP 0x%02x (%dB): %s", ep, len(payload), payload.hex())
    return dev.write(ep, payload, 0)     # the URB has no timeout (rt2x00usb.c:324-330); 0 is libusb's none


def build_deauth(target_mac: bytes, bssid: bytes, *, src_mac: bytes | None = None,
                 reason: int = DEAUTH_REASON_CLASS3) -> bytes:
    """A 26-byte 802.11 deauth MPDU (no FCS), matching aireplay-ng's template:
    FC=0xC000, duration=0x013a, addr1=target / addr2=src / addr3=bssid, seqctl=0 (the
    injector stamps the running sequence number), reason."""
    if len(target_mac) != 6 or len(bssid) != 6:
        raise ValueError("MAC addresses must be 6 bytes")
    src_mac = bssid if src_mac is None else src_mac
    if len(src_mac) != 6:
        raise ValueError("src_mac must be 6 bytes")
    return (bytes([0xC0, 0x00]) + struct.pack("<H", DEAUTH_DURATION)
            + target_mac + src_mac + bssid + bytes([0x00, 0x00]) + struct.pack("<H", reason))
