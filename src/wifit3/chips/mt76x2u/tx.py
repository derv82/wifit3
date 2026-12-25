"""MT76x2U TX inject path.

SPDX-License-Identifier: GPL-2.0-or-later
Ported from Linux mt76 (kernel v6.18) by wifit3, 2026.

Mirrors:
  - mt76x02_mac.c::mt76x02_mac_write_txwi (20-byte mt76x02_txwi build)
  - mt76x02_usb_core.c::mt76x02u_skb_dma_info (4-byte TXINFO prefix + 4B tail pad)
  - mt76x02_usb_core.c::mt76x02u_tx_prepare_skb (full assembly + QSEL)

Wire format on bulk-OUT (endpoint from select_out_ep):

    [4B  TXINFO         ]   LEN | TYPE_80211 | WIV | QSEL=EDCA | DPORT=WLAN_PORT
    [20B mt76x02_txwi   ]   flags, rate, ack_ctl, wcid, len_ctl, iv, eiv, ...
    [2B  hdr-pad (opt)  ]   inserted if 802.11 hdr is not 4-byte aligned
    [N   802.11 frame   ]
    [pad to 4B align +4 ]   trailing zero bytes
"""
from __future__ import annotations

import logging
import struct

import usb.core

from wifit3.errors import is_device_gone

from .constants import (
    MT76XX_REV_E3,
    MT76XX_REV_E4,
    MT_EP_OUT_AC_BE,
    MT_EP_OUT_AC_BK,
    MT_EP_OUT_AC_VI,
    MT_EP_OUT_AC_VO,
    MT_TX_STAT_FIFO,
    MT_TX_STAT_FIFO_EXT,
    MT_TX_STAT_FIFO_VALID,
)
from .rx import ieee80211_get_hdrlen_from_skb
from .transport import MT76x2UTransport

logger = logging.getLogger(__name__)

# TXINFO bitfields. [SRC] mt76x02_dma.h:12
_TXD_INFO_LEN_MASK   = 0xFFFF
_TXD_INFO_80211      = 1 << 19
_TXD_INFO_WIV        = 1 << 24
_TXD_INFO_QSEL_SHIFT = 25      # bits 26:25
_TXD_INFO_DPORT_SHIFT = 27     # bits 29:27

_QSEL_MGMT = 0
_QSEL_EDCA = 2
_WLAN_PORT = 0                 # enum dma_msg_port = 0

_TXWI_LEN = 20

# TXWI rate field (16-bit `rateval`). [SRC] mt76x02_mac.c:218-220 composes it as
# FIELD_PREP(MT_RXWI_RATE_INDEX, idx) | FIELD_PREP(MT_RXWI_RATE_PHY, phy), with
# MT_RXWI_RATE_PHY = GENMASK(15,13) [SRC] mt76x02_mac.h:92 and MT_PHY_TYPE_CCK=0 /
# MT_PHY_TYPE_OFDM=1 [SRC] mt76.h:327.
#
# 2.4 GHz: CCK 1 Mbps (PHY=CCK, idx=0 → 0x0000) — verified on the wire in
# driver_captures/captures_mt76x2u/capture-1.pcap (frame 32207, aireplay-ng's first
# deauth bulk-OUT). 1 Mbps CCK is universally a basic rate so the AP accepts it.
_TXWI_RATE_CCK_1MBPS = 0x0000
# 5 GHz: OFDM 6 Mbps (OFDM_RATE(0,60) → hw_value=(OFDM<<8)|0 → phy=1,idx=0 →
# 1<<13 = 0x2000) [SRC] mt76.h:1172. CCK is a 2.4 GHz-only modulation: a CCK rate
# on a 5 GHz channel is invalid and the chip drops the frame, so a 5 GHz inject
# MUST go out as OFDM. The AP can still reject ToDS DATA at OFDM 6 (silently
# killing ARP-replay / ChopChop), but on 5 GHz there is no CCK fallback to pick.
_TXWI_RATE_OFDM_6MBPS = 0x2000

# 5 GHz starts at channel 36 (UNII-1); anything below is 2.4 GHz.
_CH_5GHZ_MIN = 36

# TXWI flags / ack_ctl. [SRC] mt76x02_mac.h:118
_TXWI_ACK_CTL_REQ = 1 << 0
MT_TXWI_FLAGS_TS = 1 << 3


def build_txwi(frame_802_11: bytes, ack: bool, rate: int, asic_rev: int, chainmask: int) -> bytes:
    """mt76x02_mac_write_txwi for a wcid-less, unencrypted frame. [SRC] mt76x02_mac.c:335"""
    txwi_flags = 0
    rate_ht_mask = (1 << 1 | 1 << 2) << 13   # FIELD_PREP(MT_RXWI_RATE_PHY, BIT(1) | BIT(2))
    nstreams = chainmask & 0xF
    ack_ctl = _TXWI_ACK_CTL_REQ if ack else 0
    wcid = 0xFF
    aid = 0
    txstream = 0
    if nstreams > 1 and asic_rev >= MT76XX_REV_E4:
        txstream = 0x13
    elif nstreams > 1 and asic_rev >= MT76XX_REV_E3 and not rate & rate_ht_mask:
        txstream = 0x93
    ctl2 = 0
    # mt76_tx_status_skb_add with no wcid. [SRC] tx.c:132-133, mt76x02_usb_core.c:83-92
    pktid = 0   # MT_PACKET_ID_NO_ACK
    iv = 0
    eiv = 0
    fc0 = frame_802_11[0] & 0xFC
    if fc0 == 0x50 or fc0 == 0x80:   # ieee80211_is_probe_resp || ieee80211_is_beacon
        txwi_flags |= MT_TXWI_FLAGS_TS
    return struct.pack(
        "<HH BB H II BBBB",
        txwi_flags,
        rate & 0xFFFF,
        ack_ctl,
        wcid,
        len(frame_802_11) & 0xFFFF,
        iv,
        eiv,
        aid,
        txstream,
        ctl2,
        pktid,
    )


def _txinfo_word(payload_len_rounded: int, ack: bool) -> int:
    """Build the 4-byte TXINFO prefix word.

    `payload_len_rounded` = `round_up(TXWI + hdr_pad + 802.11, 4)`.
    [SRC] mt76x02_usb_core.c:46 (mt76x02u_skb_dma_info).
    """
    # MGMT on USB → kernel uses QSEL_EDCA (see mt76x02u_tx_prepare_skb:97).
    # MGMT on HCCA endpoint → QSEL_MGMT. We send on AC_VO, so EDCA.
    info = (
        (payload_len_rounded & _TXD_INFO_LEN_MASK)
        | (_WLAN_PORT << _TXD_INFO_DPORT_SHIFT)
        | (_QSEL_EDCA << _TXD_INFO_QSEL_SHIFT)
        | _TXD_INFO_80211
        | _TXD_INFO_WIV     # no hardware key — sw_iv path
    )
    return info


def _txwi_rate_for_channel(channel: int) -> int:
    """TXWI rate word for an inject on `channel`: OFDM 6 Mbps on 5 GHz, CCK 1 Mbps
    on 2.4 GHz. CCK does not exist on 5 GHz, so a 5 GHz inject at CCK is dropped by
    the chip — picking by band is mandatory, not a tuning preference."""
    return _TXWI_RATE_OFDM_6MBPS if channel >= _CH_5GHZ_MIN else _TXWI_RATE_CCK_1MBPS


def assemble_tx_frame(frame_802_11: bytes, ack: bool, rate: int, asic_rev: int,
                      chainmask: int) -> bytes:
    """Build the full bulk-OUT bytes for one TX inject.

    `rate` is the 16-bit TXWI rate word: CCK 1 Mbps on 2.4 GHz, OFDM on 5 GHz. Returns:
    [TXINFO 4B] + [TXWI 20B] + [hdr-pad 0 or 2B] + [802.11] + [tail-pad].
    """
    # mt76_insert_hdr_pad [SRC] mt76.h:1462
    hdrlen = ieee80211_get_hdrlen_from_skb(frame_802_11)
    if hdrlen % 4 == 0:
        frame_with_pad = frame_802_11
    else:
        frame_with_pad = frame_802_11[:hdrlen] + b"\x00\x00" + frame_802_11[hdrlen:]

    txwi = build_txwi(frame_802_11, ack, rate, asic_rev, chainmask)
    skb_body = txwi + frame_with_pad
    rounded = (len(skb_body) + 3) & ~3
    if rounded > len(skb_body):
        skb_body = skb_body + b"\x00" * (rounded - len(skb_body))
    txinfo = struct.pack("<I", _txinfo_word(rounded, ack))
    # Tail pad: 4 trailing zero bytes per mt76_skb_adjust_pad.
    return txinfo + skb_body + b"\x00\x00\x00\x00"


# ---------------------------------------------------------------------------
# 802.11 frame builders (driver-agnostic — could live in wlan/ but kept
# inline so the file is self-contained per chip).
# ---------------------------------------------------------------------------
def build_deauth(target_mac: bytes, bssid: bytes,
                 reason: int = 7,            # CLASS3_FROM_NONASSOC
                 from_ap: bool = True) -> bytes:
    """Build a single 26-byte 802.11 deauth frame.

    For the standard "kick client" attack, `from_ap=True` sends the deauth
    AS the AP (src/bssid = AP MAC, dst = client MAC).
    """
    if len(target_mac) != 6 or len(bssid) != 6:
        raise ValueError("target_mac and bssid must be 6 bytes each")
    fc0 = 0xC0   # type=MGMT, subtype=DEAUTH (12 << 4) = 0xC0
    fc1 = 0x00
    duration = 0x013A
    if from_ap:
        addr1 = target_mac    # DA = client
        addr2 = bssid         # SA = AP
        addr3 = bssid         # BSSID = AP
    else:
        addr1 = bssid
        addr2 = target_mac
        addr3 = bssid
    seq = 0
    return struct.pack(
        "<BB H 6s 6s 6s H H",
        fc0, fc1, duration,
        addr1, addr2, addr3,
        seq, reason,
    )


def stamp_seq_ctrl(frame: bytearray, seqno: int) -> int:
    """Stamp an incrementing 802.11 sequence number into seq_ctrl (bytes 22-23),
    preserving the fragment number (low 4 bits); return the advanced seqno.

    The mt76x02 chip transmits the seq_ctrl already present in the MPDU: the 20-byte
    txwi carries no sequence field and build_txwi sets no NSEQ bit, so bytes 22-23 go
    on the wire verbatim (bench-confirmed 2026-07-16: injects left at seq 0 all arrived
    as seq 0, folding a whole retransmit run into one sequence number). Without this
    every inject reuses seq 0 and an AP dedups a multi-frame conversation as
    retransmissions. The number lives in bits [4:15], so one step is 0x10; a fragment
    burst (frag>0) reuses one sequence number.
    """
    if len(frame) < 24:               # control frames carry no seq_ctrl
        return seqno
    frag = frame[22] & 0x0F
    if frag == 0:
        seqno = (seqno + 0x10) & 0xFFF0
    sctl = seqno | frag
    frame[22] = sctl & 0xFF           # seq_ctrl is __le16
    frame[23] = (sctl >> 8) & 0xFF
    return seqno


# ieee802_1d_to_ac (mac80211 wme.c:23), then mt76_ac_to_hwq (tx.c:780) + 1 (usb.c:935)
_IEEE802_1D_TO_OUT_EP = [
    MT_EP_OUT_AC_BE, MT_EP_OUT_AC_BK, MT_EP_OUT_AC_BK, MT_EP_OUT_AC_BE,
    MT_EP_OUT_AC_VI, MT_EP_OUT_AC_VI, MT_EP_OUT_AC_VO, MT_EP_OUT_AC_VO,
]


def select_out_ep(frame_802_11: bytes) -> int:
    """out_ep index for an injected frame: ieee80211_select_queue_80211 (mac80211 wme.c:117)."""
    fc0, fc1 = frame_802_11[0], frame_802_11[1]
    if (fc0 & 0x0C) != 0x08:        # !ieee80211_is_data
        priority = 7
    elif not fc0 & 0x80:            # !ieee80211_is_data_qos
        priority = 0
    else:
        qos_ctl = 30 if (fc1 & 0x03) == 0x03 else 24   # ieee80211_get_qos_ctl
        priority = frame_802_11[qos_ctl] & 0x07        # IEEE80211_QOS_CTL_TAG1D_MASK
    return _IEEE802_1D_TO_OUT_EP[priority]


async def inject_frame(transport: MT76x2UTransport, frame_802_11: bytes, ack: bool,
                       channel: int, asic_rev: int, chainmask: int) -> None:
    """Send a raw 802.11 frame on the endpoint select_out_ep picks.

    `channel` is the currently-tuned channel; it selects the TXWI rate band (OFDM
    on 5 GHz, CCK on 2.4 GHz).
    """
    blob = assemble_tx_frame(frame_802_11, ack, _txwi_rate_for_channel(channel), asic_rev,
                             chainmask)
    ep = transport.out_ep[select_out_ep(frame_802_11)]
    try:
        written = await transport.async_write_bulk(ep, blob, timeout_ms=500)
    except Exception as e:
        if isinstance(e, usb.core.USBError) and is_device_gone(e):
            raise
        logger.error("TX inject failed: %s", e)
        return
    if written != len(blob):
        logger.error("TX inject short write %d/%d", written, len(blob))
        return
    logger.debug("TX inject sent %d bytes on EP 0x%02x", written, ep)


def mt76x02_tx_status_data(transport: MT76x2UTransport) -> bool:
    """mt76x02_mac_load_tx_status; False once MT_TX_STAT_FIFO is empty. [SRC] mt76x02_txrx.c:123
    mt76x02_send_tx_status drops every entry: build_txwi's pktid is MT_PACKET_ID_NO_ACK (mt76x02_mac.c:562)."""
    transport.read32(MT_TX_STAT_FIFO_EXT)
    stat1 = transport.read32(MT_TX_STAT_FIFO)
    return bool(stat1 & MT_TX_STAT_FIFO_VALID)


def mt76u_tx_status_data_pass(transport: MT76x2UTransport) -> int:
    """One pass of mt76u_tx_status_data's read loop; returns the entries read. [SRC] usb.c:806-812"""
    count = 0
    while not transport.removed:
        if not mt76x02_tx_status_data(transport):
            break
        count += 1
    return count
