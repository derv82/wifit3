"""MT76x2U RX bulk-IN drain + frame decode.

SPDX-License-Identifier: GPL-2.0-or-later
Ported from Linux mt76 (kernel v6.18) by wifit3, 2026.

Mirrors mt76x02_mac.c::mt76x02_mac_process_rx.

Wire format on bulk-IN EP 0x84 (one frame per URB):

    [4B  rxfce        ]   bits 13:0  = LEN (incl. RXWI)
                          bits 31:30 = TYPE (=1 for RX)
    [32B mt76x02_rxwi ]   rxinfo:u32, ctl:u32, tid_sn:u16, rate:u16,
                          rssi[4]:u8, bbp_rxinfo[4]:u32
    [N   802.11 frame ]   length from ctl.MPDU_LEN
    [pad / FCS        ]

(`[SRC] mt76x02_mac.h:97` for rxwi, `mt76x02_dma.h:23` for rxfce, and
`mt76x02_mac.c:771` for the kernel decoder.)
"""
from __future__ import annotations

import asyncio
import logging
import struct
from typing import Optional

import usb.core

from .constants import MT_EP_IN_PKT_RX
from .phy import Mt76x2CalState
from .transport import MT76x2UTransport
from ..rx_reader import RxReaderThread

logger = logging.getLogger(__name__)

# RXWI bitfield positions ([SRC] mt76x02_mac.h:46).
RXINFO_BA           = 1 << 0
RXINFO_NULL         = 1 << 2
RXINFO_UNICAST      = 1 << 4
RXINFO_BROADCAST    = 1 << 6
RXINFO_MYBSS        = 1 << 7
RXINFO_CRCERR       = 1 << 8
RXINFO_AMSDU        = 1 << 11
RXINFO_RSSI         = 1 << 13
RXINFO_L2PAD        = 1 << 14
RXINFO_AMPDU        = 1 << 15
RXINFO_DECRYPT      = 1 << 16
RXINFO_BEACON       = 1 << 25
RXINFO_PROBE_RESP   = 1 << 24

# ctl.MPDU_LEN occupies bits 29:16.
_CTL_MPDU_LEN_SHIFT = 16
_CTL_MPDU_LEN_MASK  = 0x3FFF

# Wire layout offsets.
_RXFCE_LEN          = 4
_RXWI_LEN           = 32
_HEADER_LEN         = _RXFCE_LEN + _RXWI_LEN   # 36 bytes prefix before 802.11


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


def decode_urb(urb: bytes, cal: Mt76x2CalState, chainmask: int) -> Optional[dict]:
    """Parse one bulk-IN URB into a decoded frame record.

    Returns a dict with `frame_bytes`, `rssi`, `rxinfo`, and a few flags,
    or None if the URB is too short / has CRC error / etc.
    """
    if len(urb) < _HEADER_LEN:
        return None

    # rxfce header — currently only used for total-len sanity.
    rxfce = struct.unpack("<I", urb[:_RXFCE_LEN])[0]
    rxfce_len = rxfce & 0x3FFF   # MT_RX_FCE_INFO_LEN

    # RXWI fields.
    rxinfo = struct.unpack("<I", urb[4:8])[0]
    ctl = struct.unpack("<I", urb[8:12])[0]
    # tid_sn = urb[12:14], rate = urb[14:16]  — not used in M4 yet
    rssi_chain = struct.unpack_from("<4b", urb, 16)   # s8 rssi[4]
    nstreams = chainmask & 0xF
    # bbp_rxinfo = urb[20:36] — 16 bytes, ignored

    if rxinfo & RXINFO_CRCERR:
        return None

    mpdu_len = (ctl >> _CTL_MPDU_LEN_SHIFT) & _CTL_MPDU_LEN_MASK
    if mpdu_len < 10:   # smaller than any 802.11 header → bogus
        return None

    # Everything after the RXWI prefix: [802.11 hdr][L2 pad?][body][FCS?].
    body = urb[_HEADER_LEN:]

    # L2 alignment pad: mt76x02 inserts 2 bytes between the 802.11 header and the
    # body when the header isn't 4-byte aligned — which is every QoS-Data frame
    # (26-byte header), exactly what EAPOL rides on. Remove the pad BEFORE
    # trimming to MPDU_LEN, because MPDU_LEN counts the *de-padded* MPDU: trimming
    # first would drop the last 2 body bytes (for EAPOL: the tail of key_data,
    # which loses the M2 hashline). [SRC] mt76x02_mac.c:831,854 — remove_hdr_pad
    # precedes pskb_trim.
    if rxinfo & RXINFO_L2PAD and len(body) >= 2:
        hdrlen = _ieee80211_hdrlen(body[0], body[1])
        if 0 < hdrlen <= len(body) - 2:
            body = body[:hdrlen] + body[hdrlen + 2:]

    # Trim to MPDU_LEN. MPDU_LEN excludes the trailing FCS, so this slice drops it
    # (and any AMPDU tail padding); it also covers a short / truncated URB.
    frame = body[:mpdu_len]
    if len(frame) < 10:
        return None

    # mt76x02_mac_process_rx:856-865, combined as mt76_rx_convert:1272.
    chains = 1 << 0
    chain_signal = [mt76x02_mac_get_rssi(cal, rssi_chain[0], 0), 0]
    if nstreams > 1:
        chains |= 1 << 1
        chain_signal[1] = mt76x02_mac_get_rssi(cal, rssi_chain[1], 1)
    rssi = mt76_rx_signal(chains, chain_signal)

    return {
        "frame_bytes": frame,
        "rssi": rssi,
        "rxinfo": rxinfo,
        "rxfce_len": rxfce_len,
        "is_beacon": bool(rxinfo & RXINFO_BEACON),
        "is_probe_resp": bool(rxinfo & RXINFO_PROBE_RESP),
        "is_broadcast": bool(rxinfo & RXINFO_BROADCAST),
    }


def ack_ra(data: bytes) -> Optional[bytes]:
    """RA (addr1) of a 10-byte 0xD4 802.11 ACK carried in a bulk-IN URB, else None.
    The MPDU begins at _HEADER_LEN; ctl.MPDU_LEN gives its length. Used by the driver's
    TX-ACK tap, which runs before the parser (which drops control frames)."""
    if len(data) < _HEADER_LEN + 10:
        return None
    ctl = struct.unpack_from("<I", data, 8)[0]
    if (ctl >> _CTL_MPDU_LEN_SHIFT) & _CTL_MPDU_LEN_MASK != 10:
        return None
    if data[_HEADER_LEN] != 0xD4:
        return None
    return bytes(data[_HEADER_LEN + 4:_HEADER_LEN + 10])


def _ieee80211_hdrlen(fc0: int, fc1: int) -> int:
    """Compute the 802.11 header length from frame_control bytes."""
    ftype = (fc0 & 0x0C) >> 2
    subtype = (fc0 & 0xF0) >> 4
    if ftype == 1:  # CTRL
        # Most ctrl frames are 16 bytes (RTS/CTS/ACK).
        return 10
    # MGMT / DATA: 24 bytes for non-WDS, 30 for WDS (to_ds & from_ds).
    base = 24
    if (fc1 & 0x03) == 0x03:
        base = 30
    # QoS data adds 2 bytes of QoS control.
    if ftype == 2 and (subtype & 0x08):
        base += 2
    return base


class RxDrainer:
    """Background reader on EP 0x84.

    For each URB: parse → decode → dispatch to the registered callback.
    The callback receives the decoded dict shaped like other wifit3 drivers:
    keys produced by `WlanFrameParser.parse_80211_frame`.
    """

    def __init__(self, transport: MT76x2UTransport, cal: Mt76x2CalState, chainmask: int,
                 frame_callback: Optional[callable] = None,
                 raw_callback: Optional[callable] = None,
                 max_urb_bytes: int = 4096,
                 on_fatal: Optional[callable] = None):
        self.transport = transport
        self.cal = cal
        self.chainmask = chainmask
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

        decoded = decode_urb(buf, self.cal, self.chainmask)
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
