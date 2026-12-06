"""rt2800usb TX path: build TXINFO + TXWI + bulk-OUT inject.

Ported from rt2800_write_tx_data (rt2800lib.c:795-853) +
rt2800usb_kick_tx_queue / rt2x00usb tx submit (USB transport bits).

Wire layout for an injected frame:

    [TXINFO (4B)] [TXWI (16B for RT539x, 20B for RT5592)]
    [802.11 frame] [pad to 4-byte alignment]

TXINFO_W0.USB_DMA_TX_PKT_LEN counts TXWI + frame + alignment pad
(but NOT TXINFO itself).

Defaults used by inject_frame:
  * MCS = 0, PHYMODE = CCK   (1 Mbps — robust broadcast rate)
  * QSEL = MGMT              (matches our use of bulk-OUT EP 0x06)
  * WIV = 1                  (no HW crypto, use IV from descriptor zeros)
  * NSEQ = 1                 (let HW assign sequence number — kernel does
                              this when ENTRY_TXD_GENERATE_SEQ is set)
  * WCID = 0xFF              (no associated station — broadcast/inject)
  * PACKETID = QUEUE 2 + ENTRY 1
  * ACK = 0  when use_no_ack=True  (matches our spoofed-deauth use case)
  * ACK = 1  when use_no_ack=False (normal unicast — chip will retry)

For unicast frames where you actually want delivery, set
``use_no_ack=False`` (this is what the driver's inject_frame already
does based on the WlanInterface flag).
"""
from __future__ import annotations

import logging
import struct

import usb.core

from wifit3.chips import log_trace

from .constants import (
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
    IEEE80211_QOS_CTL_TAG1D_MASK,
    IEEE80211_STYPE_CTS,
    IEEE80211_STYPE_QOS_DATA,
    IEEE80211_STYPE_RTS,
    QID_AC_BE,
    QID_AC_BK,
    QID_AC_VI,
    QID_AC_VO,
    RT_RT5592,
    TXINFO_W0_QSEL,
    TXINFO_W0_USB_DMA_NEXT_VALID,
    TXINFO_W0_USB_DMA_TX_BURST,
    TXINFO_W0_USB_DMA_TX_PKT_LEN,
    TXINFO_W0_WIV,
    TXWI_DESC_SIZE_4WORDS,
    TXWI_DESC_SIZE_5WORDS,
    TXOP_BACKOFF,
    TXWI_PHYMODE_CCK,
    TXWI_W0_FRAG,
    TXWI_W0_MCS,
    TXWI_W0_PHYMODE,
    TXWI_W0_TX_OP,
    TXWI_W1_ACK,
    TXWI_W1_MPDU_TOTAL_BYTE_COUNT,
    TXWI_W1_NSEQ,
    TXWI_W1_PACKETID_ENTRY,
    TXWI_W1_PACKETID_QUEUE,
    TXWI_W1_WIRELESS_CLI_ID,
)

logger = logging.getLogger(__name__)

# wme.c:23-32; IEEE80211_AC_* (mac80211.h:168-173) equal QID_AC_* (rt2x00queue.h:46-50).
ieee802_1d_to_ac = (QID_AC_BE, QID_AC_BK, QID_AC_BK, QID_AC_BE,
                    QID_AC_VI, QID_AC_VI, QID_AC_VO, QID_AC_VO)


def ieee80211_has_a4(fc: int) -> bool:
    a4 = IEEE80211_FCTL_TODS | IEEE80211_FCTL_FROMDS
    return (fc & a4) == a4


def ieee80211_is_data_qos(fc: int) -> bool:
    return (fc & (IEEE80211_FCTL_FTYPE | IEEE80211_STYPE_QOS_DATA)
            == IEEE80211_FTYPE_DATA | IEEE80211_STYPE_QOS_DATA)


def ieee80211_get_qos_ctl(frame: bytes) -> int:
    """The QoS control byte ieee80211_get_qos_ctl points at (ieee80211.h:2287-2299)."""
    fc = int.from_bytes(frame[0:2], "little")
    return frame[30] if ieee80211_has_a4(fc) else frame[24]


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


def ieee80211_select_queue_80211(frame: bytes) -> int:
    """skb->priority as wme.c:132-144 sets it for a monitor vif (no wmm_acm, no sta), then
    the queue mapping ieee80211_ac_from_tid(skb->priority) (tx.c:2443-2444)."""
    fc = int.from_bytes(frame[0:2], "little")
    if (fc & IEEE80211_FCTL_FTYPE) != IEEE80211_FTYPE_DATA:
        priority = 7
    elif not ieee80211_is_data_qos(fc):
        priority = 0
    else:
        priority = ieee80211_get_qos_ctl(frame) & IEEE80211_QOS_CTL_TAG1D_MASK
    return ieee802_1d_to_ac[priority & 7]


def txwi_size_for_silicon(silicon_id: int) -> int:
    """RT5592 uses 5-word TXWI (20 B); everything else uses 4-word (16 B)."""
    if silicon_id == RT_RT5592:
        return TXWI_DESC_SIZE_5WORDS
    return TXWI_DESC_SIZE_4WORDS


def _set_field32(reg: int, mask: int, value: int) -> int:
    """Mirror of kernel rt2x00_set_field32 — see reg_init._set_field32."""
    shift = (mask & -mask).bit_length() - 1
    return ((reg & ~mask) | ((value << shift) & mask)) & 0xFFFFFFFF


def build_tx_descriptors(
    length: int,
    skb_len: int,
    txwi_size: int,
    *,
    use_no_ack: bool = True,
    burst: bool,
    more_frag: bool,
    mcs: int = 0,
    phymode: int = TXWI_PHYMODE_CCK,
    qid: int,
    entry_idx: int,
) -> bytes:
    """TXINFO + TXWI for a frame of txdesc->length ``length`` that is ``skb_len`` bytes after
    the L2 pad (rt2800usb_write_tx_desc, rt2800_write_tx_data)."""
    pkt_len = txwi_size + ((skb_len + 3) & ~3)      # roundup(skb->len, 4) - TXINFO_DESC_SIZE

    # TXINFO_W0
    txinfo_w0 = 0
    txinfo_w0 = _set_field32(txinfo_w0, TXINFO_W0_USB_DMA_TX_PKT_LEN, pkt_len)
    txinfo_w0 = _set_field32(txinfo_w0, TXINFO_W0_WIV, 1)
    txinfo_w0 = _set_field32(txinfo_w0, TXINFO_W0_QSEL, 2)
    txinfo_w0 = _set_field32(txinfo_w0, TXINFO_W0_USB_DMA_NEXT_VALID, 0)
    txinfo_w0 = _set_field32(txinfo_w0, TXINFO_W0_USB_DMA_TX_BURST, burst)

    # TXWI_W0: CONFIG_HT_DISABLED and IEEE80211_TX_CTL_FIRST_FRAGMENT (tx.c:1295) pick
    # TXOP_BACKOFF (rt2x00queue.c:329-335)
    txwi_w0 = 0
    txwi_w0 = _set_field32(txwi_w0, TXWI_W0_FRAG, more_frag)
    txwi_w0 = _set_field32(txwi_w0, TXWI_W0_TX_OP, TXOP_BACKOFF)
    txwi_w0 = _set_field32(txwi_w0, TXWI_W0_MCS, mcs)
    txwi_w0 = _set_field32(txwi_w0, TXWI_W0_PHYMODE, phymode)

    # TXWI_W1 — ACK / WCID / length / packet id
    # Field choices below mirror kernel rt2800usb aireplay-ng deauth TXWI
    # (verified against capture-1.pcap frame 43087): WCID=0, NSEQ=0. Earlier
    # choices (WCID=0xFF, NSEQ=1, PACKETID_QUEUE=2, PACKETID_ENTRY=1) were producing
    # TX_SUCCESS=1 but no on-air emission on RT3572.
    txwi_w1 = 0
    txwi_w1 = _set_field32(txwi_w1, TXWI_W1_ACK, 0 if use_no_ack else 1)
    txwi_w1 = _set_field32(txwi_w1, TXWI_W1_NSEQ, 0)              # use seqctl from frame
    txwi_w1 = _set_field32(txwi_w1, TXWI_W1_WIRELESS_CLI_ID, 0)   # broadcast/unassoc
    txwi_w1 = _set_field32(txwi_w1, TXWI_W1_MPDU_TOTAL_BYTE_COUNT, length)
    txwi_w1 = _set_field32(txwi_w1, TXWI_W1_PACKETID_QUEUE, qid)
    txwi_w1 = _set_field32(txwi_w1, TXWI_W1_PACKETID_ENTRY, (entry_idx % 3) + 1)

    # TXWI W2..(N-1) are IV/EIV/etc — kernel zeros them when no
    # encryption is in play. Pad to txwi_size.
    txwi_words = [txwi_w0, txwi_w1] + [0] * (txwi_size // 4 - 2)

    return struct.pack("<I", txinfo_w0) + struct.pack(f"<{len(txwi_words)}I", *txwi_words)


def inject_frame(
    dev: usb.core.Device,
    frame: bytes,
    *,
    qid: int,
    entry_idx: int,
    ep: int,
    txwi_size: int = TXWI_DESC_SIZE_4WORDS,
    use_no_ack: bool = True,
    mcs: int = 0,
    phymode: int = TXWI_PHYMODE_CCK,
) -> int:
    """Build TX descriptors + pad-align frame + bulk-OUT write.

    Wire layout (kernel rt2800usb_get_tx_data_len, rt2800usb.c:440-451):

        [TXINFO 4B] [TXWI 16/20B] [802.11 header] [L2 pad] [payload]
        [4-byte align pad] [4-byte USB end pad]

    The trailing 4-byte USB end pad is mandatory — kernel comment:
    "USB end pad(4 bytes) is needed at each USB bulk out packet end."
    Without it the chip silently drops bulk-OUT writes (Errno 10060
    timeout — controller forwards bytes, chip never accepts).

    Returns bytes accepted by the controller. Raises USBError on
    transport failure.
    """
    # rt2x00queue_create_tx_descriptor (rt2x00queue.c:400-433); ieee80211_get_hdrlen_from_skb
    # is ieee80211_hdrlen here: the caller dropped frames under 10 B or under their header.
    fc = int.from_bytes(frame[0:2], "little")
    length = len(frame)
    header_length = ieee80211_hdrlen(fc)
    burst = (fc & (IEEE80211_FCTL_FTYPE | IEEE80211_FCTL_STYPE)
             in (IEEE80211_FTYPE_CTL | IEEE80211_STYPE_RTS, IEEE80211_FTYPE_CTL | IEEE80211_STYPE_CTS))
    more_frag = bool(fc & IEEE80211_FCTL_MOREFRAGS)
    if more_frag:
        burst = True

    # rt2x00queue_insert_l2pad (rt2x00queue.c:154-163), REQUIRE_L2PAD (rt2800lib.c:12082)
    l2pad = (-header_length & 3) if length > header_length else 0
    frame = frame[:header_length] + bytes(l2pad) + frame[header_length:]

    prefix = build_tx_descriptors(
        length, len(frame), txwi_size,
        use_no_ack=use_no_ack, burst=burst, more_frag=more_frag, mcs=mcs, phymode=phymode,
        qid=qid, entry_idx=entry_idx,
    )

    # 4-byte align the frame body, then add the mandatory 4-byte USB
    # end pad. Kernel: `roundup(skb_len, 4) + 4`.
    pad_len = (-len(frame)) & 3
    payload = prefix + frame + (b"\x00" * pad_len) + b"\x00\x00\x00\x00"

    if logger.isEnabledFor(log_trace.TRACE):
        logger.trace("bulk-OUT EP 0x%02x (%dB): %s", ep, len(payload), payload.hex())
    sent = dev.write(ep, payload, 0)     # the URB has no timeout (rt2x00usb.c:325-330); 0 is libusb's none
    if sent != len(payload):
        logger.warning(
            "bulk-OUT short write: sent=%d expected=%d", sent, len(payload)
        )
    return sent


# Convenience: reuse the rtl8187 deauth-building helper since the
# 802.11 frame format is identical across chips. We define a local
# copy here so M5 has zero cross-chip imports.
BROADCAST_MAC = bytes.fromhex("ffffffffffff")
DEAUTH_REASON_CLASS3 = 7


def build_deauth(
    target_mac: bytes,
    bssid: bytes,
    *,
    src_mac: bytes | None = None,
    reason: int = DEAUTH_REASON_CLASS3,
) -> bytes:
    """Construct a 26-byte 802.11 deauth frame (same layout as rtl8187)."""
    if len(target_mac) != 6 or len(bssid) != 6:
        raise ValueError("MAC addresses must be 6 bytes")
    if src_mac is None:
        src_mac = bssid
    if len(src_mac) != 6:
        raise ValueError("src_mac must be 6 bytes")

    fc = bytes([0xC0, 0x00])
    duration = bytes([0x00, 0x00])
    seq_ctrl = bytes([0x00, 0x00])
    reason_bytes = struct.pack("<H", reason)
    return fc + duration + target_mac + src_mac + bssid + seq_ctrl + reason_bytes
