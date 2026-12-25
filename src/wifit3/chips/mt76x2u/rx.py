"""MT76x2U RX bulk-IN drain + frame decode.

SPDX-License-Identifier: GPL-2.0-or-later
Ported from Linux mt76 (kernel v6.18) by wifit3, 2026.

Mirrors mt76x02_mac.c::mt76x02_mac_process_rx.

Wire format on bulk-IN EP 0x84 (one frame per URB):

    [4B  DMA header   ]   le16 dma_len = RXWI + frame region
    [32B mt76x02_rxwi ]   rxinfo:u32, ctl:u32, tid_sn:u16, rate:u16,
                          rssi[4]:u8, bbp_rxinfo[4]:u32
    [N   802.11 frame ]   length from ctl.MPDU_LEN
    [pad / FCS        ]
    [4B  FCE info     ]

(`[SRC] mt76x02_mac.h:97` for rxwi, `mt76x02_dma.h:23` for rxfce, and
`mt76x02_mac.c:771` for the kernel decoder.)
"""
from __future__ import annotations

import asyncio
import logging
import struct
from typing import Callable, Optional

import usb.core

from .constants import MT_EP_IN_PKT_RX
from .phy import Mt76x2CalState
from .transport import MT76x2UTransport
from ..rx_reader import RxReaderThread

logger = logging.getLogger(__name__)

# [SRC] mt76x02_mac.h:46-95
MT_RXINFO_BA            = 1 << 0
MT_RXINFO_NULL          = 1 << 2
MT_RXINFO_FRAG          = 1 << 3
MT_RXINFO_UNICAST       = 1 << 4
MT_RXINFO_BROADCAST     = 1 << 6
MT_RXINFO_MYBSS         = 1 << 7
MT_RXINFO_CRCERR        = 1 << 8
MT_RXINFO_AMSDU         = 1 << 11
MT_RXINFO_RSSI          = 1 << 13
MT_RXINFO_L2PAD         = 1 << 14
MT_RXINFO_AMPDU         = 1 << 15
MT_RXINFO_DECRYPT       = 1 << 16
MT_RXINFO_PN_LEN        = 0x7 << 19      # GENMASK(21, 19)
MT_RXINFO_PROBE_RESP    = 1 << 24
MT_RXINFO_BEACON        = 1 << 25

MT_RXWI_CTL_MPDU_LEN    = 0x3FFF << 16   # GENMASK(29, 16)

MT_RXWI_SN              = 0xFFF << 4     # GENMASK(15, 4)

MT_RXWI_RATE_INDEX      = 0x3F           # GENMASK(5, 0)
MT_RXWI_RATE_LDPC       = 1 << 6
MT_RXWI_RATE_BW         = 0x3 << 7       # GENMASK(8, 7)
MT_RXWI_RATE_SGI        = 1 << 9
MT_RXWI_RATE_STBC       = 1 << 10
MT_RXWI_RATE_PHY        = 0x7 << 13      # GENMASK(15, 13)

MT_RATE_INDEX_VHT_IDX   = 0xF            # GENMASK(3, 0)
MT_RATE_INDEX_VHT_NSS   = 0x3 << 4       # GENMASK(5, 4)

# enum mt76x2_phy_bandwidth [SRC] mt76x02_mac.h:112
MT_PHY_BW_20            = 0
MT_PHY_BW_40            = 1
MT_PHY_BW_80            = 2

# enum mt76_phy_type [SRC] mt76.h:326
MT_PHY_TYPE_CCK         = 0
MT_PHY_TYPE_OFDM        = 1
MT_PHY_TYPE_HT          = 2
MT_PHY_TYPE_HT_GF       = 3
MT_PHY_TYPE_VHT         = 4

# [SRC] dma.h:44-47
MT_DMA_HDR_LEN          = 4
MT_FCE_INFO_LEN         = 4
MT_RX_RXWI_LEN          = 32
_HEADER_LEN             = MT_DMA_HDR_LEN + MT_RX_RXWI_LEN   # 36 bytes prefix before 802.11

# enum mac80211_rx_flags [SRC] include/net/mac80211.h:1533
RX_FLAG_DECRYPTED       = 1 << 1
RX_FLAG_MMIC_STRIPPED   = 1 << 3
RX_FLAG_IV_STRIPPED     = 1 << 4
RX_FLAG_AMPDU_DETAILS   = 1 << 9
RX_FLAG_MIC_STRIPPED    = 1 << 21

# enum mac80211_rx_encoding_flags, enum mac80211_rx_encoding [SRC] include/net/mac80211.h:1582-1596
RX_ENC_FLAG_SHORTPRE    = 1 << 0
RX_ENC_FLAG_SHORT_GI    = 1 << 2
RX_ENC_FLAG_HT_GF       = 1 << 3
RX_ENC_FLAG_LDPC        = 1 << 6
RX_ENC_FLAG_STBC_SHIFT  = 4
RX_ENC_LEGACY           = 0
RX_ENC_HT               = 1
RX_ENC_VHT              = 2

# enum rate_info_bw [SRC] include/net/cfg80211.h:1931
RATE_INFO_BW_20         = 0
RATE_INFO_BW_40         = 3
RATE_INFO_BW_80         = 4

# enum nl80211_band [SRC] include/uapi/linux/nl80211.h
NL80211_BAND_2GHZ       = 0
NL80211_BAND_5GHZ       = 1


def _field_get(mask: int, value: int) -> int:
    """FIELD_GET."""
    return (value & mask) >> ((mask & -mask).bit_length() - 1)


def mt76x02_mac_get_rssi(cal: Mt76x2CalState, rssi: int, chain: int) -> int:
    """[SRC] mt76x02_mac.c:761, in s8 arithmetic."""
    rssi += cal.rx_rssi_offset[chain]
    rssi -= cal.rx_lna_gain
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


def mt76x02_mac_process_rate(status: dict, rate: int, chainmask: int) -> bool:
    """[SRC] mt76x02_mac.c:654; False where the C returns -EINVAL."""
    idx = _field_get(MT_RXWI_RATE_INDEX, rate)

    phy = _field_get(MT_RXWI_RATE_PHY, rate)
    if phy == MT_PHY_TYPE_OFDM:
        if idx >= 8:
            idx = 0

        if status["band"] == NL80211_BAND_2GHZ:
            idx += 4

        status["rate_idx"] = idx
        return True
    elif phy == MT_PHY_TYPE_CCK:
        if idx >= 8:
            idx -= 8
            status["enc_flags"] |= RX_ENC_FLAG_SHORTPRE

        if idx >= 4:
            idx = 0

        status["rate_idx"] = idx
        return True
    elif phy == MT_PHY_TYPE_HT_GF or phy == MT_PHY_TYPE_HT:
        if phy == MT_PHY_TYPE_HT_GF:
            status["enc_flags"] |= RX_ENC_FLAG_HT_GF
        status["encoding"] = RX_ENC_HT
        status["rate_idx"] = idx
    elif phy == MT_PHY_TYPE_VHT:
        n_rxstream = chainmask & 0xF

        status["encoding"] = RX_ENC_VHT
        status["rate_idx"] = _field_get(MT_RATE_INDEX_VHT_IDX, idx)
        status["nss"] = min(n_rxstream, _field_get(MT_RATE_INDEX_VHT_NSS, idx) + 1)
    else:
        return False

    if rate & MT_RXWI_RATE_LDPC:
        status["enc_flags"] |= RX_ENC_FLAG_LDPC

    if rate & MT_RXWI_RATE_SGI:
        status["enc_flags"] |= RX_ENC_FLAG_SHORT_GI

    if rate & MT_RXWI_RATE_STBC:
        status["enc_flags"] |= 1 << RX_ENC_FLAG_STBC_SHIFT

    bw = _field_get(MT_RXWI_RATE_BW, rate)
    if bw == MT_PHY_BW_40:
        status["bw"] = RATE_INFO_BW_40
    elif bw == MT_PHY_BW_80:
        status["bw"] = RATE_INFO_BW_80

    return True


def decode_urb(urb: bytes, cal: Mt76x2CalState, chainmask: int, channel: int) -> Optional[dict]:
    """mt76_rx_status as usb.c:mt76u_process_rx_entry -> mt76x02_mac_process_rx fill it; None where the C drops."""
    # mt76u_get_rx_entry_len [SRC] usb.c:454-470
    if len(urb) < MT_DMA_HDR_LEN + MT_RX_RXWI_LEN + MT_FCE_INFO_LEN:
        return None
    dma_len = struct.unpack_from("<H", urb, 0)[0]
    if not dma_len or dma_len + MT_DMA_HDR_LEN > len(urb) or dma_len & 0x3:
        return None

    # mt76u_build_rx_skb + skb_pull(rxwi) [SRC] usb.c:528, mt76x02_txrx.c:46
    skb = urb[_HEADER_LEN:MT_DMA_HDR_LEN + dma_len]

    rxinfo, ctl, tid_sn, rate = struct.unpack_from("<IIHH", urb, MT_DMA_HDR_LEN)
    rssi = struct.unpack_from("<4b", urb, MT_DMA_HDR_LEN + 12)   # s8 rssi[4]
    pad_len = 0
    nstreams = chainmask & 0xF
    status = {
        "flag": 0,
        "band": NL80211_BAND_2GHZ if channel < 36 else NL80211_BAND_5GHZ,
        "encoding": RX_ENC_LEGACY,
        "enc_flags": 0,
        "bw": RATE_INFO_BW_20,
        "rate_idx": 0,
        "nss": 0,
        "iv": bytes(6),
        "aggr": False,
    }

    if rxinfo & MT_RXINFO_L2PAD:
        pad_len += 2

    if rxinfo & MT_RXINFO_DECRYPT:
        status["flag"] |= RX_FLAG_DECRYPTED
        status["flag"] |= RX_FLAG_MMIC_STRIPPED
        status["flag"] |= RX_FLAG_MIC_STRIPPED
        status["flag"] |= RX_FLAG_IV_STRIPPED

    length = _field_get(MT_RXWI_CTL_MPDU_LEN, ctl)
    pn_len = _field_get(MT_RXINFO_PN_LEN, rxinfo)
    if pn_len:
        offset = ieee80211_get_hdrlen_from_skb(skb) + pad_len
        data = skb[offset:offset + 8]

        if len(data) == 8:
            status["iv"] = bytes((data[7], data[6], data[5], data[4], data[1], data[0]))

        if rxinfo & MT_RXINFO_FRAG:
            status["flag"] &= ~RX_FLAG_IV_STRIPPED
        else:
            pad_len += pn_len << 2
            length -= pn_len << 2

    # mt76x02_remove_hdr_pad [SRC] mt76x02_util.c:595
    if pad_len:
        hdrlen = ieee80211_get_hdrlen_from_skb(skb)
        skb = skb[:hdrlen] + skb[hdrlen + pad_len:]

    if (rxinfo & MT_RXINFO_BA) and not (rxinfo & MT_RXINFO_NULL):
        status["aggr"] = True

    if rxinfo & MT_RXINFO_AMPDU:
        status["flag"] |= RX_FLAG_AMPDU_DETAILS
        # TODO: mt76x02_mac.c:838-848 status->ampdu_ref / dev->ampdu_ref is unported

    if length > len(skb):
        return None

    frame = skb[:length]
    if len(frame) < 10:
        return None

    # mt76x02_mac_process_rx:857-865, combined as mt76_rx_convert:1272.
    chains = 1 << 0
    chain_signal = [mt76x02_mac_get_rssi(cal, rssi[0], 0), 0]
    if nstreams > 1:
        chains |= 1 << 1
        chain_signal[1] = mt76x02_mac_get_rssi(cal, rssi[1], 1)

    # ieee80211_get_qos_ctl [SRC] include/linux/ieee80211.h:4540
    qos_ctl_offset = 30 if (frame[1] & 0x03) == 0x03 else 24
    status["qos_ctl"] = frame[qos_ctl_offset] if qos_ctl_offset < len(frame) else 0
    status["seqno"] = _field_get(MT_RXWI_SN, tid_sn)

    if not mt76x02_mac_process_rate(status, rate, chainmask):
        return None

    status["frame_bytes"] = frame
    status["rssi"] = mt76_rx_signal(chains, chain_signal)
    status["rxinfo"] = rxinfo
    status["is_beacon"] = bool(rxinfo & MT_RXINFO_BEACON)
    status["is_probe_resp"] = bool(rxinfo & MT_RXINFO_PROBE_RESP)
    status["is_broadcast"] = bool(rxinfo & MT_RXINFO_BROADCAST)
    return status


def ack_ra(data: bytes) -> Optional[bytes]:
    """RA (addr1) of a 10-byte 0xD4 802.11 ACK carried in a bulk-IN URB, else None.
    The MPDU begins at _HEADER_LEN; ctl.MPDU_LEN gives its length. Used by the driver's
    TX-ACK tap, which runs before the parser (which drops control frames)."""
    if len(data) < _HEADER_LEN + 10:
        return None
    ctl = struct.unpack_from("<I", data, 8)[0]
    if _field_get(MT_RXWI_CTL_MPDU_LEN, ctl) != 10:
        return None
    if data[_HEADER_LEN] != 0xD4:
        return None
    return bytes(data[_HEADER_LEN + 4:_HEADER_LEN + 10])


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


class RxDrainer:
    """Background reader on EP 0x84.

    For each URB: parse → decode → dispatch to the registered callback.
    The callback receives the decoded dict shaped like other wifit3 drivers:
    keys produced by `WlanFrameParser.parse_80211_frame`.
    """

    def __init__(self, transport: MT76x2UTransport, cal: Mt76x2CalState, chainmask: int,
                 current_channel: Callable[[], int],
                 frame_callback: Optional[callable] = None,
                 raw_callback: Optional[callable] = None,
                 max_urb_bytes: int = 4096,
                 on_fatal: Optional[callable] = None):
        self.transport = transport
        self.cal = cal
        self.chainmask = chainmask
        self.current_channel = current_channel
        self.frame_callback = frame_callback
        self.raw_callback = raw_callback
        self.max_urb_bytes = max_urb_bytes
        self.on_fatal = on_fatal
        self._reader: Optional[RxReaderThread] = None
        self.rx_count = 0
        self.frames_decoded = 0
        self.frames_dropped = 0
        self.first_frame: Optional[bytes] = None
        self.beacon_count = 0

    async def start(self) -> None:
        if self._reader is not None:
            return
        loop = asyncio.get_running_loop()
        self._reader = RxReaderThread(
            loop, self._read_once, self._dispatch, name="mt76x2u-rx",
            on_fatal=self.on_fatal,
        )
        self._reader.start()

    async def stop(self) -> None:
        if self._reader is not None:
            await self._reader.stop()
            self._reader = None

    # read_once runs on the reader thread; dispatch runs on the event loop.

    def _read_once(self) -> Optional[bytes]:
        """One blocking bulk-IN read; None on a benign timeout (read_bulk raises
        on timeout, which the reader thread must NOT count as an error)."""
        try:
            return self.transport.read_bulk(
                self.transport.in_ep[MT_EP_IN_PKT_RX], self.max_urb_bytes, timeout_ms=100,
            )
        except usb.core.USBError as e:
            if (isinstance(e, usb.core.USBTimeoutError)
                    or getattr(e, "errno", None) in (110, 10060)
                    or "timeout" in str(e).lower()):
                return None
            raise

    def _dispatch(self, buf: bytes) -> None:
        """Decode one URB → dispatch to raw + frame callbacks (on the loop)."""
        self.rx_count += 1
        if self.first_frame is None:
            self.first_frame = buf
        if self.raw_callback is not None:
            try:
                self.raw_callback(buf)
            except Exception as e:
                logger.debug("RX raw_callback error: %s", e)

        decoded = decode_urb(buf, self.cal, self.chainmask, self.current_channel())
        if decoded is None:
            self.frames_dropped += 1
            return
        self.frames_decoded += 1
        if decoded["is_beacon"]:
            self.beacon_count += 1
        if self.frame_callback is not None:
            try:
                self.frame_callback(decoded)
            except Exception as e:
                logger.debug("RX frame_callback error: %s", e)
