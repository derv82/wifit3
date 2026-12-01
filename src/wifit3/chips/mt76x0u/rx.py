"""MT76x0U RX-descriptor decode — strips the bulk-IN packet header to
hand a raw 802.11 frame + RSSI to `WlanFrameParser`.

[SRC] dma.h:44-47 (MT_DMA_HDR_LEN=4, MT_RX_RXWI_LEN=32, MT_FCE_INFO_LEN=4)
[SRC] mt76x02_mac.h:97-108 (struct mt76x02_rxwi — 32 bytes total)
[SRC] mt76x02_mac.c:771-873 (mt76x02_mac_process_rx)
[SRC] mt76x02_mac.h:46-74 (MT_RXINFO_* bit defs)
[SRC] mt76x02_txrx.c:35-53 (mt76x02_queue_rx_skb — `skb_pull(sizeof rxwi)`
       i.e. 32 bytes before the 802.11 frame, confirmed against kernel)
[SRC] usb.c:454-470 (mt76u_get_rx_entry_len — dma_len is le16 of first 2B)

Each bulk-IN packet on EP 0x84 looks like:

  Offset  Size  Field
  0       2     dma_len (le16) — length of the rest of the buffer (RXWI +
                  frame + FCE trailer + alignment pad). Always 4-byte aligned.
  2       2     reserved (kernel doesn't decode these — zero on our card)
  4       4     rxwi.rxinfo (le32) — BEACON/UNICAST/AMPDU/L2PAD/etc flags
  8       4     rxwi.ctl (le32) — WCID (b0-7), MPDU_LEN (b16-29)
  12      2     rxwi.tid_sn (le16) — TID (b0-3), SN (b4-15)
  14      2     rxwi.rate (le16) — rate index + PHY/BW/SGI/STBC
  16      4     rxwi.rssi[4] — per-chain raw RSSI (s8 each)
  20      16    rxwi.bbp_rxinfo[4] (le32 ×4) — BBP-derived metadata
  36      ...   802.11 frame (MPDU_LEN bytes; if MT_RXINFO_L2PAD bit is set
                  there are 2 padding bytes BETWEEN the 802.11 header and
                  body — removed before trimming to MPDU_LEN, mirroring
                  mt76x02_remove_hdr_pad → pskb_trim.)
  ...     4     FCE info trailer (le32) — at the end, NOT the beginning
  END     ...   alignment padding to 4-byte boundary

Total header size before the 802.11 frame = MT_DMA_HDR_LEN + MT_RX_RXWI_LEN
= 4 + 32 = 36 bytes.
"""
from __future__ import annotations

import asyncio
import logging
import struct
from dataclasses import dataclass
from typing import Callable, Optional

import usb.core

from .constants import MT_EP_IN_PKT_RX
from .eeprom import MT76x02RxFreqCal
from ..rx_reader import RxReaderThread

logger = logging.getLogger(__name__)


# --- bit-field masks (from kernel mt76x02_dma.h + mt76x02_mac.h) -------------

MT_RXINFO_BA               = 1 << 0
MT_RXINFO_DATA             = 1 << 1
MT_RXINFO_NULL             = 1 << 2
MT_RXINFO_FRAG             = 1 << 3
MT_RXINFO_UNICAST          = 1 << 4
MT_RXINFO_MULTICAST        = 1 << 5
MT_RXINFO_BROADCAST        = 1 << 6
MT_RXINFO_MYBSS            = 1 << 7
MT_RXINFO_CRCERR           = 1 << 8
MT_RXINFO_ICVERR           = 1 << 9
MT_RXINFO_MICERR           = 1 << 10
MT_RXINFO_AMSDU            = 1 << 11
MT_RXINFO_HTC              = 1 << 12
MT_RXINFO_RSSI             = 1 << 13
MT_RXINFO_L2PAD            = 1 << 14
MT_RXINFO_AMPDU            = 1 << 15
MT_RXINFO_DECRYPT          = 1 << 16
MT_RXINFO_PN_LEN           = 0x7 << 19    # GENMASK(21, 19)

MT_RXWI_CTL_WCID_MASK      = 0xFF         # GENMASK(7, 0)
MT_RXWI_CTL_MPDU_LEN_MASK  = 0x3FFF0000   # GENMASK(29, 16)
MT_RXWI_CTL_MPDU_LEN_SHIFT = 16

# [SRC] mt76x02_mac.h:84-95
MT_RXWI_SN                 = 0xFFF << 4   # GENMASK(15, 4)
MT_RXWI_RATE_INDEX         = 0x3F         # GENMASK(5, 0)
MT_RXWI_RATE_LDPC          = 1 << 6
MT_RXWI_RATE_BW            = 0x3 << 7     # GENMASK(8, 7)
MT_RXWI_RATE_SGI           = 1 << 9
MT_RXWI_RATE_STBC          = 1 << 10
MT_RXWI_RATE_PHY           = 0x7 << 13    # GENMASK(15, 13)
MT_RATE_INDEX_VHT_IDX      = 0xF          # GENMASK(3, 0)
MT_RATE_INDEX_VHT_NSS      = 0x3 << 4     # GENMASK(5, 4)

# enum mt76x2_phy_bandwidth [SRC] mt76x02_mac.h:112
MT_PHY_BW_20               = 0
MT_PHY_BW_40               = 1
MT_PHY_BW_80               = 2

# enum mt76_phy_type [SRC] mt76.h:326
MT_PHY_TYPE_CCK            = 0
MT_PHY_TYPE_OFDM           = 1
MT_PHY_TYPE_HT             = 2
MT_PHY_TYPE_HT_GF          = 3
MT_PHY_TYPE_VHT            = 4

# enum mac80211_rx_flags, mac80211_rx_encoding_flags, mac80211_rx_encoding [SRC] include/net/mac80211.h:1533-1596
RX_FLAG_DECRYPTED          = 1 << 1
RX_FLAG_MMIC_STRIPPED      = 1 << 3
RX_FLAG_IV_STRIPPED        = 1 << 4
RX_FLAG_AMPDU_DETAILS      = 1 << 9
RX_FLAG_MIC_STRIPPED       = 1 << 21
RX_ENC_FLAG_SHORTPRE       = 1 << 0
RX_ENC_FLAG_SHORT_GI       = 1 << 2
RX_ENC_FLAG_HT_GF          = 1 << 3
RX_ENC_FLAG_LDPC           = 1 << 6
RX_ENC_FLAG_STBC_SHIFT     = 4
RX_ENC_LEGACY              = 0
RX_ENC_HT                  = 1
RX_ENC_VHT                 = 2

# enum rate_info_bw [SRC] include/net/cfg80211.h:1931
RATE_INFO_BW_20            = 0
RATE_INFO_BW_40            = 3
RATE_INFO_BW_80            = 4

# enum nl80211_band [SRC] include/uapi/linux/nl80211.h:5631
NL80211_BAND_2GHZ          = 0
NL80211_BAND_5GHZ          = 1

# Header sizes — kernel dma.h constants.
MT_DMA_HDR_LEN             = 4    # [SRC] dma.h:44
MT_RX_RXWI_LEN             = 32   # [SRC] dma.h:47 (sizeof struct mt76x02_rxwi)
MT_FCE_INFO_LEN            = 4    # [SRC] dma.h:46
HEADER_SIZE                = MT_DMA_HDR_LEN + MT_RX_RXWI_LEN   # 36 bytes


@dataclass
class RxFrame:
    """struct mt76_rx_status (mt76.h:732) and the trimmed 802.11 frame."""
    frame: bytes = b""
    rssi_dbm: int = -128
    mpdu_len: int = 0
    rxinfo: int = 0
    wcid: int = 0
    flag: int = 0
    band: int = NL80211_BAND_2GHZ
    encoding: int = RX_ENC_LEGACY
    enc_flags: int = 0
    bw: int = RATE_INFO_BW_20
    rate_idx: int = 0
    nss: int = 0
    iv: bytes = bytes(6)
    aggr: bool = False
    qos_ctl: int = 0
    seqno: int = 0


def _field_get(mask: int, value: int) -> int:
    """FIELD_GET."""
    return (value & mask) >> ((mask & -mask).bit_length() - 1)


class RxDecodeError(Exception):
    """Raised when a bulk-IN chunk can't be decoded into a frame."""


def mt76x02_mac_get_rssi(cal: MT76x02RxFreqCal, rssi: int, chain: int) -> int:
    """[SRC] mt76x02_mac.c:761, in s8 arithmetic."""
    rssi += cal.rssi_offset[chain]
    rssi -= cal.lna_gain
    return (rssi + 128) % 256 - 128


def mt76_rx_signal(chain_mask: int, chain_signal: list[int]) -> int:
    """[SRC] mac80211.c:1208."""
    signal = -128
    chains = chain_mask
    i = 0
    while chains:
        cur = chain_signal[i]
        if (chains & 1) and cur <= 0:
            if cur > signal:
                cur, signal = signal, cur

            diff = signal - cur
            if diff == 0:
                signal += 3
            elif diff <= 2:
                signal += 2
            elif diff <= 6:
                signal += 1
        chains >>= 1
        i += 1

    return signal


def mt76x02_mac_process_rate(status: RxFrame, rate: int) -> bool:
    """[SRC] mt76x02_mac.c:654; False where the C returns -EINVAL."""
    idx = _field_get(MT_RXWI_RATE_INDEX, rate)

    phy = _field_get(MT_RXWI_RATE_PHY, rate)
    if phy == MT_PHY_TYPE_OFDM:
        if idx >= 8:
            idx = 0

        if status.band == NL80211_BAND_2GHZ:
            idx += 4

        status.rate_idx = idx
        return True
    elif phy == MT_PHY_TYPE_CCK:
        if idx >= 8:
            idx -= 8
            status.enc_flags |= RX_ENC_FLAG_SHORTPRE

        if idx >= 4:
            idx = 0

        status.rate_idx = idx
        return True
    elif phy == MT_PHY_TYPE_HT_GF or phy == MT_PHY_TYPE_HT:
        if phy == MT_PHY_TYPE_HT_GF:
            status.enc_flags |= RX_ENC_FLAG_HT_GF
        status.encoding = RX_ENC_HT
        status.rate_idx = idx
    elif phy == MT_PHY_TYPE_VHT:
        n_rxstream = 0x101 & 0xF   # dev->mphy.chainmask, mt76x02_util.c:196

        status.encoding = RX_ENC_VHT
        status.rate_idx = _field_get(MT_RATE_INDEX_VHT_IDX, idx)
        status.nss = min(n_rxstream, _field_get(MT_RATE_INDEX_VHT_NSS, idx) + 1)
    else:
        return False

    if rate & MT_RXWI_RATE_LDPC:
        status.enc_flags |= RX_ENC_FLAG_LDPC

    if rate & MT_RXWI_RATE_SGI:
        status.enc_flags |= RX_ENC_FLAG_SHORT_GI

    if rate & MT_RXWI_RATE_STBC:
        status.enc_flags |= 1 << RX_ENC_FLAG_STBC_SHIFT

    bw = _field_get(MT_RXWI_RATE_BW, rate)
    if bw == MT_PHY_BW_40:
        status.bw = RATE_INFO_BW_40
    elif bw == MT_PHY_BW_80:
        status.bw = RATE_INFO_BW_80

    return True


def decode_rx_packet(data: bytes, cal: MT76x02RxFreqCal, channel: Optional[int]) -> Optional[RxFrame]:
    """usb.c:mt76u_process_rx_entry -> mt76x02_mac_process_rx; None where the C drops the skb."""
    # mt76u_get_rx_entry_len [SRC] usb.c:454-470
    if len(data) < MT_DMA_HDR_LEN + MT_RX_RXWI_LEN + MT_FCE_INFO_LEN:
        return None
    dma_len = struct.unpack_from("<H", data, 0)[0]
    if dma_len == 0 or (dma_len & 0x3) or (MT_DMA_HDR_LEN + dma_len) > len(data):
        return None

    # mt76u_build_rx_skb + skb_pull(rxwi) [SRC] usb.c:528, mt76x02_txrx.c:46
    skb = bytes(data[HEADER_SIZE:MT_DMA_HDR_LEN + dma_len])

    rxinfo, ctl, tid_sn, rate = struct.unpack_from("<IIHH", data, MT_DMA_HDR_LEN)
    rssi_raw = struct.unpack_from("<b", data, MT_DMA_HDR_LEN + 12)[0]   # rxwi.rssi[0]
    pad_len = 0
    # Before the first tune the chandef is the 2 GHz channels[0], mac80211.c:414.
    band = NL80211_BAND_2GHZ if channel is None or channel < 36 else NL80211_BAND_5GHZ
    status = RxFrame(rxinfo=rxinfo, band=band)

    if rxinfo & MT_RXINFO_L2PAD:
        pad_len += 2

    if rxinfo & MT_RXINFO_DECRYPT:
        status.flag |= RX_FLAG_DECRYPTED
        status.flag |= RX_FLAG_MMIC_STRIPPED
        status.flag |= RX_FLAG_MIC_STRIPPED
        status.flag |= RX_FLAG_IV_STRIPPED

    status.wcid = ctl & MT_RXWI_CTL_WCID_MASK

    length = (ctl & MT_RXWI_CTL_MPDU_LEN_MASK) >> MT_RXWI_CTL_MPDU_LEN_SHIFT
    pn_len = _field_get(MT_RXINFO_PN_LEN, rxinfo)
    if pn_len:
        offset = ieee80211_get_hdrlen_from_skb(skb) + pad_len
        pn = skb[offset:offset + 8]

        if len(pn) == 8:
            status.iv = bytes((pn[7], pn[6], pn[5], pn[4], pn[1], pn[0]))

        if rxinfo & MT_RXINFO_FRAG:
            status.flag &= ~RX_FLAG_IV_STRIPPED
        else:
            pad_len += pn_len << 2
            length -= pn_len << 2

    # mt76x02_remove_hdr_pad [SRC] mt76x02_util.c:595
    if pad_len:
        hdrlen = ieee80211_get_hdrlen_from_skb(skb)
        skb = skb[:hdrlen] + skb[hdrlen + pad_len:]

    if (rxinfo & MT_RXINFO_BA) and not (rxinfo & MT_RXINFO_NULL):
        status.aggr = True

    if rxinfo & MT_RXINFO_AMPDU:
        status.flag |= RX_FLAG_AMPDU_DETAILS
        # TODO: mt76x02_mac.c:838-848 status->ampdu_ref / dev->ampdu_ref is unported

    if length > len(skb):
        return None

    frame = skb[:length]
    if len(frame) < 10:
        return None

    # mt76x02_mac.c:856-858; chainmask 0x101 (mt76x02_util.c:196): nstreams 1, chain 0 only.
    signal = mt76x02_mac_get_rssi(cal, rssi_raw, 0)

    # ieee80211_get_qos_ctl [SRC] include/linux/ieee80211.h:4540
    qos_ctl_offset = 30 if (frame[1] & 0x03) == 0x03 else 24
    status.qos_ctl = frame[qos_ctl_offset] if qos_ctl_offset < len(frame) else 0
    status.seqno = _field_get(MT_RXWI_SN, tid_sn)

    if not mt76x02_mac_process_rate(status, rate):
        return None

    status.frame = frame
    status.rssi_dbm = mt76_rx_signal(1 << 0, [signal])   # mt76_rx_convert, mac80211.c:1272
    status.mpdu_len = len(frame)
    return status


def ack_ra(data: bytes) -> Optional[bytes]:
    """RA (addr1) of a 10-byte 0xD4 802.11 ACK carried in a bulk-IN buffer, else None.
    The MPDU begins at HEADER_SIZE; ctl.MPDU_LEN gives its length. Used by the driver's
    TX-ACK tap, which runs before the parser (which drops control frames)."""
    if len(data) < HEADER_SIZE + 10:
        return None
    ctl = struct.unpack_from("<I", data, MT_DMA_HDR_LEN + 4)[0]
    if (ctl & MT_RXWI_CTL_MPDU_LEN_MASK) >> MT_RXWI_CTL_MPDU_LEN_SHIFT != 10:
        return None
    if data[HEADER_SIZE] != 0xD4:
        return None
    return bytes(data[HEADER_SIZE + 4:HEADER_SIZE + 10])


def ieee80211_hdrlen(fc: int) -> int:
    """[SRC] net/wireless/util.c:430."""
    hdrlen = 24

    if (fc & 0x000C) == 0x000C:  # ieee80211_is_ext
        return 4

    if (fc & 0x000C) == 0x0008:  # ieee80211_is_data
        if (fc & 0x0300) == 0x0300:  # ieee80211_has_a4
            hdrlen = 30
        if fc & 0x0080:  # ieee80211_is_data_qos
            hdrlen += 2  # IEEE80211_QOS_CTL_LEN
            if fc & 0x8000:  # ieee80211_has_order
                hdrlen += 4  # IEEE80211_HT_CTL_LEN
        return hdrlen

    if (fc & 0x000C) == 0x0000:  # ieee80211_is_mgmt
        if fc & 0x8000:  # ieee80211_has_order
            hdrlen += 4  # IEEE80211_HT_CTL_LEN
        return hdrlen

    # ieee80211_is_ctl: 10 for every control frame; util.c:463-466 gives 16 except ACK/CTS.
    return 10


def ieee80211_get_hdrlen_from_skb(skb: bytes) -> int:
    """[SRC] net/wireless/util.c:476."""
    if len(skb) < 10:
        return 0
    hdrlen = ieee80211_hdrlen(skb[0] | skb[1] << 8)
    if hdrlen > len(skb):
        return 0
    return hdrlen


def decode_rx_inventory(data: bytes) -> Optional[dict]:
    """Diagnostic decoder — returns a structured dict with EVERY field of the
    RX descriptor + the first 32 bytes of the 802.11 frame, without filtering
    or stripping ANYTHING. Used by --phase rx_inventory to figure out what
    the chip is actually delivering and what we're (mis)dropping.

    Returns None only for buffers too small to contain a header. Specifically
    does NOT drop on CRCERR / L2PAD / MPDU_LEN out of range — those are
    reported as fields so the caller can decide.
    """
    if len(data) < MT_DMA_HDR_LEN + MT_RX_RXWI_LEN:
        return {"too_short": True, "raw_len": len(data)}

    dma_len = struct.unpack_from("<H", data, 0)[0]
    rxinfo, ctl = struct.unpack_from("<II", data, MT_DMA_HDR_LEN)
    tid_sn = struct.unpack_from("<H", data, MT_DMA_HDR_LEN + 8)[0]
    rate   = struct.unpack_from("<H", data, MT_DMA_HDR_LEN + 10)[0]
    rssi   = list(struct.unpack_from("<bbbb", data, MT_DMA_HDR_LEN + 12))

    mpdu_len = (ctl & MT_RXWI_CTL_MPDU_LEN_MASK) >> MT_RXWI_CTL_MPDU_LEN_SHIFT
    wcid     = ctl & MT_RXWI_CTL_WCID_MASK
    frame_start = HEADER_SIZE
    frame_end = min(frame_start + mpdu_len, len(data))
    raw_frame = bytes(data[frame_start:frame_end])
    fc0 = raw_frame[0] if raw_frame else 0
    fc1 = raw_frame[1] if len(raw_frame) > 1 else 0
    ftype = (fc0 & 0x0C) >> 2
    subtype = (fc0 & 0xF0) >> 4

    flags = []
    for name, mask in [
        ("BA", MT_RXINFO_BA), ("DATA", MT_RXINFO_DATA),
        ("NULL", MT_RXINFO_NULL), ("FRAG", MT_RXINFO_FRAG),
        ("UNICAST", MT_RXINFO_UNICAST), ("MCAST", MT_RXINFO_MULTICAST),
        ("BCAST", MT_RXINFO_BROADCAST), ("MYBSS", MT_RXINFO_MYBSS),
        ("CRCERR", MT_RXINFO_CRCERR), ("ICVERR", MT_RXINFO_ICVERR),
        ("MICERR", MT_RXINFO_MICERR), ("AMSDU", MT_RXINFO_AMSDU),
        ("HTC", MT_RXINFO_HTC), ("RSSI", MT_RXINFO_RSSI),
        ("L2PAD", MT_RXINFO_L2PAD), ("AMPDU", MT_RXINFO_AMPDU),
        ("DECRYPT", MT_RXINFO_DECRYPT),
    ]:
        if rxinfo & mask:
            flags.append(name)

    return {
        "too_short": False,
        "raw_len":   len(data),
        "dma_len":   dma_len,
        "rxinfo":    rxinfo,
        "ctl":       ctl,
        "tid_sn":    tid_sn,
        "rate":      rate,
        "rssi":      rssi,
        "wcid":      wcid,
        "mpdu_len":  mpdu_len,
        "flags":     flags,
        "fc0":       fc0,
        "fc1":       fc1,
        "ftype":     ftype,     # 0=MGMT, 1=CTRL, 2=DATA
        "subtype":   subtype,
        "frame_head_hex": raw_frame[:32].hex(" "),
        "frame_len_seen": len(raw_frame),
    }


# ---------------------------------------------------------------------------
# Async RX drainer — background asyncio task that pulls bulk-IN chunks off
# EP 0x84, decodes each, and pushes the parsed dict to a callback. Required
# for WlanInterface integration (which expects driver.register_rx_callback).
# Pattern mirrored from mt76x2u sibling driver.
# ---------------------------------------------------------------------------

class RxDrainer:
    """Background reader on EP 0x84. For each URB: decode → parse → callback.

    The callback receives a dict shaped like WlanFrameParser.parse_80211_frame
    (which is what WlanInterface._on_frame_parsed expects).
    """

    def __init__(self, transport, cal: MT76x02RxFreqCal,
                 current_channel: Callable[[], Optional[int]],
                 frame_callback: Optional[Callable] = None,
                 raw_callback: Optional[Callable] = None,
                 max_urb_bytes: int = 4096,
                 on_fatal: Optional[Callable] = None):
        self.transport = transport
        self.cal = cal
        self.current_channel = current_channel
        self.frame_callback = frame_callback
        self.raw_callback = raw_callback
        self.max_urb_bytes = max_urb_bytes
        self.on_fatal = on_fatal
        self._reader: Optional[RxReaderThread] = None
        # Stats (helpful for debugging)
        self.rx_count = 0
        self.decoded = 0
        self.decode_failures = 0
        self.parse_failures = 0
        self.dispatched = 0

    async def start(self) -> None:
        if self._reader is not None:
            return
        loop = asyncio.get_running_loop()
        self._reader = RxReaderThread(
            loop, self._read_once, self._dispatch, name="mt76x0u-rx",
            on_fatal=self.on_fatal,
        )
        self._reader.start()

    async def stop(self) -> None:
        if self._reader is not None:
            await self._reader.stop()
            self._reader = None

    # read_once runs on the reader thread; dispatch runs on the event loop.

    def _read_once(self) -> Optional[bytes]:
        """One blocking bulk-IN read; None on a benign timeout (bulk_in raises
        usb.core.USBError on timeout, which the reader thread must NOT count)."""
        try:
            return self.transport.bulk_in(
                self.transport.in_ep[MT_EP_IN_PKT_RX], self.max_urb_bytes, timeout_ms=100,
            )
        except usb.core.USBError as e:
            if (getattr(e, "backend_error_code", None) == -7
                    or getattr(e, "errno", None) in (110, 10060)
                    or "timeout" in str(e).lower()):
                return None
            raise

    def _dispatch(self, buf: bytes) -> None:
        """Decode one RX packet → parse → frame callback (on the loop)."""
        # Defer the WlanFrameParser import to avoid a circular at module load.
        from wifit3.dot11.parser import WlanFrameParser

        self.rx_count += 1
        if self.raw_callback is not None:
            try:
                self.raw_callback(bytes(buf))
            except Exception as e:
                logger.debug("RxDrainer raw_callback error: %s", e)
        rx = decode_rx_packet(bytes(buf), self.cal, self.current_channel())
        if rx is None:
            self.decode_failures += 1
            return
        self.decoded += 1
        parsed = WlanFrameParser.parse_80211_frame(rx.frame, rx.rssi_dbm)
        if parsed is None:
            self.parse_failures += 1
            return
        if self.frame_callback is not None:
            try:
                self.frame_callback(parsed)
                self.dispatched += 1
            except Exception as e:
                logger.debug("RxDrainer callback error: %s", e)
