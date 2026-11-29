"""mt76x2u decode_urb byte-level decoding — the RXWI prefix strip, L2-pad
removal, and MPDU_LEN trim. Guards the order-of-operations that keeps EAPOL
key_data intact (remove pad BEFORE trimming to MPDU_LEN — see rx.decode_urb)."""
import struct

import pytest

import wifit3.chips.mt76x2u.rx as rx
from wifit3.chips.mt76x2u.phy import Mt76x2CalState

_RXINFO_L2PAD = 1 << 14
_RXINFO_CRCERR = 1 << 8


def _urb(frame_region: bytes, *, mpdu_len: int, rxinfo: int = 0,
         rssi0: int = 0xC8, rssi1: int = 0xC8) -> bytes:
    """Assemble a bulk-IN URB: 4B rxfce + 32B RXWI + the 802.11 frame region.
    MPDU_LEN lives in ctl bits 29:16; rssi[0] is the first RXWI rssi byte."""
    rxfce = struct.pack("<I", 0)
    rxwi = (
        struct.pack("<I", rxinfo)            # rxinfo
        + struct.pack("<I", mpdu_len << 16)  # ctl: MPDU_LEN @ bits 29:16
        + b"\x00\x00"                        # tid_sn
        + b"\x00\x00"                        # rate
        + bytes([rssi0, rssi1, 0, 0])        # rssi[4]
        + bytes(16)                          # bbp_rxinfo[4]
    )
    assert len(rxfce) + len(rxwi) == 36
    return rxfce + rxwi + frame_region


# A 26-byte QoS-Data header (fc0=0x88 → DATA/QoS, fc1=0x01 → to_ds). This length
# isn't 4-byte aligned, so the hardware inserts the 2-byte L2 pad after it — the
# case that was clipping EAPOL.
_QOS_HDR = bytes([0x88, 0x01]) + bytes(24)
_BODY = bytes(range(20)) + b"\xde\xad\xbe\xef"   # 24 B; last 4 = the tail at risk
_MPDU_LEN = len(_QOS_HDR) + len(_BODY)           # 50: de-padded MPDU, no FCS
_CAL = Mt76x2CalState()
_CHAINMASK = 0x0202


def test_l2pad_frame_keeps_body_tail():
    # [hdr][pad(2)][body][fcs(4)] with L2PAD set. The de-pad must happen before
    # the MPDU_LEN trim, or the last 2 body bytes (here the tail of \xde\xad\xbe
    # \xef) fall outside the window and are lost — exactly the EAPOL clip.
    region = _QOS_HDR + b"\x00\x00" + _BODY + b"\xff\xff\xff\xff"
    decoded = rx.decode_urb(_urb(region, mpdu_len=_MPDU_LEN, rxinfo=_RXINFO_L2PAD), _CAL, _CHAINMASK)
    assert decoded is not None
    frame = decoded["frame_bytes"]
    assert frame == _QOS_HDR + _BODY            # pad removed, FCS trimmed, body whole
    assert frame[-4:] == b"\xde\xad\xbe\xef"    # the tail the old order dropped


def test_no_l2pad_trims_fcs_only():
    # No pad: [hdr][body][fcs]. Trimming to MPDU_LEN drops the FCS; body intact.
    region = _QOS_HDR + _BODY + b"\xff\xff\xff\xff"
    decoded = rx.decode_urb(_urb(region, mpdu_len=_MPDU_LEN, rxinfo=0), _CAL, _CHAINMASK)
    assert decoded is not None
    assert decoded["frame_bytes"] == _QOS_HDR + _BODY


def test_crc_error_is_dropped():
    region = _QOS_HDR + _BODY
    assert rx.decode_urb(_urb(region, mpdu_len=_MPDU_LEN, rxinfo=_RXINFO_CRCERR), _CAL,
                         _CHAINMASK) is None


def test_rssi_is_signed():
    region = _QOS_HDR + _BODY
    decoded = rx.decode_urb(_urb(region, mpdu_len=_MPDU_LEN, rssi0=0xC8), _CAL, 0x0101)
    assert decoded["rssi"] == -56               # 0xC8 as int8


def test_rssi_applies_rssi_offset_and_lna_gain_per_chain():
    # mt76x02_mac_get_rssi: rssi + rssi_offset[chain] - lna_gain.
    # chain 0: -60 + 3 - 5 = -62; chain 1: -57 - 2 - 5 = -64.
    # mt76_rx_signal: strongest -62, chain 1 within 2 dB -> +2.
    cal = Mt76x2CalState(rx_rssi_offset=(3, -2), rx_lna_gain=5)
    urb = _urb(_QOS_HDR + _BODY, mpdu_len=_MPDU_LEN, rssi0=-60 & 0xFF, rssi1=-57 & 0xFF)
    assert rx.decode_urb(urb, cal, 0x0202)["rssi"] == -60
    assert rx.decode_urb(urb, cal, 0x0101)["rssi"] == -62   # nstreams 1: chain 0 only


@pytest.mark.parametrize("chain_signal,signal", [
    ([-50, -50], -47),     # diff 0: +3
    ([-50, -52], -48),     # diff <= 2: +2
    ([-56, -50], -49),     # diff <= 6: +1
    ([-50, -57], -50),     # diff 7: no bonus
    ([-50, 4], -50),       # cur > 0 skipped
    ([1, 2], -128),        # no chain <= 0
])
def test_mt76_rx_signal(chain_signal, signal):
    assert rx.mt76_rx_signal(0b11, chain_signal) == signal


def test_mac_get_rssi_wraps_as_s8():
    cal = Mt76x2CalState(rx_rssi_offset=(-3, 0), rx_lna_gain=5)
    assert rx.mt76x02_mac_get_rssi(cal, -125, 0) == 123    # (s8)(-133)
