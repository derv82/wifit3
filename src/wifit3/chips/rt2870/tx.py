"""TX path for the RT2870 family: TXINFO + TXWI + bulk-OUT [SRC rt2800usb.c:401-451
rt2800usb_write_tx_desc / rt2800usb_get_tx_data_len, rt2800lib.c:795-853 rt2800_write_tx_data].

    | TXINFO(4) | TXWI(16) | 802.11 frame | 4-byte align pad | USB end pad(4) |
                |<------------- USB_DMA_TX_PKT_LEN ---------->|

The rate is mac80211's lowest basic rate for the band: CCK 1 Mbps on 2.4 GHz, OFDM 6 Mbps on
5 GHz (the capture's 5 GHz bulk-OUT carries PHYMODE=OFDM, MCS=0). QSEL=2 (EDCA), TX_OP=HT_NONE,
WIV=1 with zeroed IV words.
"""
from __future__ import annotations

import logging
import struct

import usb.core

from wifit3.chips import log_trace

from . import constants as C
from .constants import set_field

logger = logging.getLogger(__name__)

# wme.c:23-32; IEEE80211_AC_* (mac80211.h:169-172) equal QID_AC_* (rt2x00queue.h:47-50).
ieee802_1d_to_ac = (C.QID_AC_BE, C.QID_AC_BK, C.QID_AC_BK, C.QID_AC_BE,
                    C.QID_AC_VI, C.QID_AC_VI, C.QID_AC_VO, C.QID_AC_VO)


def ieee80211_select_queue_80211(frame: bytes) -> int:
    """skb->priority as wme.c:132-144 sets it for a monitor vif (no wmm_acm, no sta), then the queue
    mapping ieee80211_ac_from_tid(skb->priority) (tx.c:2443-2444)."""
    fc = int.from_bytes(frame[0:2], "little")
    if (fc & C.IEEE80211_FCTL_FTYPE) != C.IEEE80211_FTYPE_DATA:
        priority = 7
    elif (fc & (C.IEEE80211_FCTL_FTYPE | C.IEEE80211_STYPE_QOS_DATA)
          != C.IEEE80211_FTYPE_DATA | C.IEEE80211_STYPE_QOS_DATA):
        priority = 0
    else:
        # ieee80211_get_qos_ctl: struct ieee80211_qos_hdr_4addr or ieee80211_qos_hdr
        if (fc & (C.IEEE80211_FCTL_TODS | C.IEEE80211_FCTL_FROMDS)) == C.IEEE80211_FCTL_TODS | C.IEEE80211_FCTL_FROMDS:
            qos_ctl = 30
        else:
            qos_ctl = 24
        priority = frame[qos_ctl] & C.IEEE80211_QOS_CTL_TAG1D_MASK
    return ieee802_1d_to_ac[priority & 7]


def build_mgmt_txdesc(frame_len: int, qid: int, entry_idx: int, *, use_no_ack: bool = True, mcs: int = 0,
                      phymode: int = C.RATE_MODE_CCK) -> bytes:
    """TXINFO + TXWI prefix for a management frame [SRC rt2800usb.c:401-435,
    rt2800lib.c:795-853]. Returns ``TXINFO_DESC_SIZE + TXWI_DESC_SIZE_4WORDS`` bytes."""
    aligned = (frame_len + 3) & ~3
    pkt_len = C.TXWI_DESC_SIZE_4WORDS + aligned        # TXWI + frame + pad; NOT TXINFO

    txinfo_w0 = 0
    txinfo_w0 = set_field(txinfo_w0, C.TXINFO_W0_USB_DMA_TX_PKT_LEN, pkt_len)
    txinfo_w0 = set_field(txinfo_w0, C.TXINFO_W0_WIV, 1)        # use descriptor IV (zeros)
    txinfo_w0 = set_field(txinfo_w0, C.TXINFO_W0_QSEL, C.QSEL_EDCA)

    txwi_w0 = 0
    txwi_w0 = set_field(txwi_w0, C.TXWI_W0_MCS, mcs)
    txwi_w0 = set_field(txwi_w0, C.TXWI_W0_PHYMODE, phymode)
    txwi_w0 = set_field(txwi_w0, C.TXWI_W0_TX_OP, C.TXWI_TX_OP_HT_NONE)

    txwi_w1 = 0
    txwi_w1 = set_field(txwi_w1, C.TXWI_W1_ACK, 0 if use_no_ack else 1)
    txwi_w1 = set_field(txwi_w1, C.TXWI_W1_NSEQ, 0)            # use the frame's seqctl
    txwi_w1 = set_field(txwi_w1, C.TXWI_W1_WIRELESS_CLI_ID, 0)  # broadcast / unassociated
    txwi_w1 = set_field(txwi_w1, C.TXWI_W1_MPDU_TOTAL_BYTE_COUNT, frame_len)
    txwi_w1 = set_field(txwi_w1, C.TXWI_W1_PACKETID_QUEUE, qid)
    txwi_w1 = set_field(txwi_w1, C.TXWI_W1_PACKETID_ENTRY, (entry_idx % 3) + 1)

    # TXWI W2/W3 are IV/EIV — zeroed (no HW crypto on an inject).
    return struct.pack("<5I", txinfo_w0, txwi_w0, txwi_w1, 0, 0)


def build_frame(frame: bytes, qid: int, entry_idx: int, *, use_no_ack: bool = True, phymode: int = C.RATE_MODE_CCK) -> bytes:
    """Full bulk-OUT payload: ``[TXINFO|TXWI|frame|align pad|USB end pad]``.

    ``frame`` is the MPDU without FCS (the chip appends it). The +4 USB end pad is
    mandatory [SRC rt2800usb.c:440-451 ``roundup(skb_len, 4) + 4``]."""
    if not frame:
        raise ValueError("frame is empty")
    if len(frame) > 0x0FFF:
        raise ValueError(f"frame too long for TXWI MPDU field ({len(frame)} > 4095)")
    prefix = build_mgmt_txdesc(len(frame), qid, entry_idx, use_no_ack=use_no_ack, phymode=phymode)
    pad = (-len(frame)) & 3
    return prefix + frame + b"\x00" * pad + b"\x00\x00\x00\x00"


def phymode_for(channel: int) -> int:
    """mac80211's lowest basic rate for the band: CCK on 2.4 GHz, OFDM on 5 GHz."""
    return C.RATE_MODE_CCK if channel <= 14 else C.RATE_MODE_OFDM


def send_frame(dev: usb.core.Device, ep: int, frame: bytes, qid: int, entry_idx: int, *, use_no_ack: bool = True,
               phymode: int = C.RATE_MODE_CCK, timeout_ms: int = 1000) -> int:
    """Build and bulk-OUT one frame on ``ep``."""
    payload = build_frame(frame, qid, entry_idx, use_no_ack=use_no_ack, phymode=phymode)
    if logger.isEnabledFor(log_trace.TRACE):
        logger.trace("bulk-OUT EP 0x%02x (%dB): %s", ep, len(payload), payload.hex())
    return dev.write(ep, payload, timeout_ms)
