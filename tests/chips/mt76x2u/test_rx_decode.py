"""mt76x2u decode_urb against usb.c:mt76u_get_rx_entry_len and mt76x02_mac.c:mt76x02_mac_process_rx /
mt76x02_mac_process_rate. Expected values are computed from the C, not from the port."""
import struct

import pytest

import wifit3.chips.mt76x2u.rx as rx
from wifit3.chips.mt76x2u.phy import Mt76x2CalState

_RXINFO_BA = 1 << 0
_RXINFO_NULL = 1 << 2
_RXINFO_FRAG = 1 << 3
_RXINFO_CRCERR = 1 << 8
_RXINFO_L2PAD = 1 << 14
_RXINFO_AMPDU = 1 << 15
_RXINFO_DECRYPT = 1 << 16


def _pn_len(n: int) -> int:
    return n << 19                                    # MT_RXINFO_PN_LEN GENMASK(21, 19)


def _rate(idx: int, phy: int, *, bw: int = 0, ldpc: bool = False, sgi: bool = False,
          stbc: bool = False) -> int:
    """MT_RXWI_RATE_* [SRC] mt76x02_mac.h:86-92."""
    return idx | ldpc << 6 | bw << 7 | sgi << 9 | stbc << 10 | phy << 13


def _rxwi(*, mpdu_len: int, rxinfo: int = 0, tid_sn: int = 0, rate: int = 0,
          rssi0: int = 0xC8, rssi1: int = 0xC8) -> bytes:
    return (
        struct.pack("<I", rxinfo)
        + struct.pack("<I", mpdu_len << 16)           # ctl: MPDU_LEN @ bits 29:16
        + struct.pack("<HH", tid_sn, rate)
        + bytes([rssi0, rssi1, 0, 0])                 # rssi[4]
        + bytes(16)                                   # bbp_rxinfo[4]
    )


def _urb(frame_region: bytes, *, mpdu_len: int, **rxwi_fields) -> bytes:
    """DMA header (le16 dma_len) + RXWI + frame region padded to 4 + FCE info, as the chip DMAs it."""
    rxwi = _rxwi(mpdu_len=mpdu_len, **rxwi_fields)
    region = frame_region + bytes(-len(frame_region) % 4)
    dma_len = len(rxwi) + len(region)
    return struct.pack("<I", dma_len) + rxwi + region + bytes(4)


# A 26-byte QoS-Data header (fc0=0x88 DATA/QoS, fc1=0x01 to_ds, QoS control 0x05 = TID 5).
_QOS_HDR = bytes([0x88, 0x01]) + bytes(22) + bytes([0x05, 0x00])
_BODY = bytes(range(20)) + b"\xde\xad\xbe\xef"        # 24 B
_FCS = b"\xff\xff\xff\xff"
_MPDU_LEN = len(_QOS_HDR) + len(_BODY)                # 50: de-padded MPDU, no FCS
_CCMP_HDR = bytes([0x10, 0x11, 0x00, 0x20, 0x12, 0x13, 0x14, 0x15])   # PN0 PN1 rsvd keyid PN2..PN5
_CAL = Mt76x2CalState()
_CHAINMASK = 0x0202
_CH_2G = 6
_CH_5G = 36


def _decode(urb: bytes, chainmask: int = _CHAINMASK, channel: int = _CH_2G, cal=_CAL):
    return rx.decode_urb(urb, cal, chainmask, channel)


def test_l2pad_frame_keeps_body_tail():
    # mt76x02_remove_hdr_pad (mac.c:831) precedes pskb_trim (mac.c:854).
    decoded = _decode(_urb(_QOS_HDR + b"\x00\x00" + _BODY + _FCS, mpdu_len=_MPDU_LEN, rxinfo=_RXINFO_L2PAD))
    assert decoded["frame_bytes"] == _QOS_HDR + _BODY


def test_no_l2pad_trims_fcs_only():
    decoded = _decode(_urb(_QOS_HDR + _BODY + _FCS, mpdu_len=_MPDU_LEN))
    assert decoded["frame_bytes"] == _QOS_HDR + _BODY


def test_crc_error_is_not_dropped_in_software():
    # mt76x02_mac_process_rx has no CRCERR check; RX_FILTR_CFG_CRC_ERR drops in hardware.
    decoded = _decode(_urb(_QOS_HDR + _BODY + _FCS, mpdu_len=_MPDU_LEN, rxinfo=_RXINFO_CRCERR))
    assert decoded["frame_bytes"] == _QOS_HDR + _BODY


def test_dma_len_zero_is_dropped():
    urb = bytearray(_urb(_QOS_HDR + _BODY + _FCS, mpdu_len=_MPDU_LEN))
    urb[0:2] = b"\x00\x00"
    assert _decode(bytes(urb)) is None


def test_dma_len_past_urb_is_dropped():
    urb = _urb(_QOS_HDR + _BODY + _FCS, mpdu_len=_MPDU_LEN)
    dma_len = len(urb)                                # dma_len + MT_DMA_HDR_LEN > actual_length
    assert _decode(struct.pack("<H", dma_len) + urb[2:]) is None


def test_dma_len_not_multiple_of_4_is_dropped():
    urb = _urb(_QOS_HDR + _BODY + _FCS, mpdu_len=_MPDU_LEN)
    dma_len = struct.unpack_from("<H", urb)[0] - 2
    assert _decode(struct.pack("<H", dma_len) + urb[2:]) is None


def test_urb_shorter_than_min_len_is_dropped():
    # min_len = MT_DMA_HDR_LEN + MT_RX_RXWI_LEN + MT_FCE_INFO_LEN = 40
    assert _decode(struct.pack("<I", 32) + _rxwi(mpdu_len=0) + bytes(3)) is None


def test_mpdu_len_past_skb_is_dropped():
    # WARN_ON_ONCE(len > skb->len) -> -EINVAL (mac.c:851); the skb ends at 4 + dma_len.
    assert _decode(_urb(_QOS_HDR + _BODY + _FCS, mpdu_len=100)) is None


def test_skb_excludes_fce_info():
    # The skb is dma_len bytes after the DMA header; the trailing FCE info is not frame data.
    region = _QOS_HDR + _BODY[:22]                    # 48 bytes, dma_len = 32 + 48
    assert _decode(_urb(region, mpdu_len=len(region) + 4)) is None


def test_pn_len_strips_ccmp_header_after_l2pad():
    # pad_len = 2 + (pn_len << 2), len -= pn_len << 2 (mac.c:792-829).
    region = _QOS_HDR + b"\x00\x00" + _CCMP_HDR + _BODY + _FCS
    decoded = _decode(_urb(region, mpdu_len=_MPDU_LEN + 8,
                           rxinfo=_RXINFO_L2PAD | _RXINFO_DECRYPT | _pn_len(2)))
    assert decoded["frame_bytes"] == _QOS_HDR + _BODY
    assert decoded["iv"] == bytes([0x15, 0x14, 0x13, 0x12, 0x11, 0x10])
    # RX_FLAG_DECRYPTED | MMIC_STRIPPED | IV_STRIPPED | MIC_STRIPPED = BIT(1) | BIT(3) | BIT(4) | BIT(21)
    assert decoded["flag"] == 0x20001A


def test_pn_len_on_fragment_keeps_ccmp_header():
    region = _QOS_HDR + b"\x00\x00" + _CCMP_HDR + _BODY + _FCS
    decoded = _decode(_urb(region, mpdu_len=_MPDU_LEN + 8,
                           rxinfo=_RXINFO_L2PAD | _RXINFO_DECRYPT | _RXINFO_FRAG | _pn_len(2)))
    assert decoded["frame_bytes"] == _QOS_HDR + _CCMP_HDR + _BODY
    assert decoded["iv"] == bytes([0x15, 0x14, 0x13, 0x12, 0x11, 0x10])
    assert decoded["flag"] == 0x20000A                # IV_STRIPPED cleared


def test_seqno_and_qos_ctl():
    decoded = _decode(_urb(_QOS_HDR + _BODY + _FCS, mpdu_len=_MPDU_LEN, tid_sn=(0xABC << 4) | 5))
    assert decoded["seqno"] == 0xABC                  # MT_RXWI_SN GENMASK(15, 4)
    assert decoded["qos_ctl"] == 0x05                 # *ieee80211_get_qos_ctl(hdr), 3-address


@pytest.mark.parametrize("rxinfo,aggr,flag", [
    (_RXINFO_BA, True, 0),
    (_RXINFO_BA | _RXINFO_NULL, False, 0),
    (_RXINFO_AMPDU, False, 1 << 9),                   # RX_FLAG_AMPDU_DETAILS
])
def test_aggr_and_ampdu(rxinfo, aggr, flag):
    decoded = _decode(_urb(_QOS_HDR + _BODY + _FCS, mpdu_len=_MPDU_LEN, rxinfo=rxinfo))
    assert decoded["aggr"] is aggr
    assert decoded["flag"] == flag


# (rate, chainmask, channel) -> (encoding, rate_idx, nss, enc_flags, bw), per mt76x02_mac_process_rate
# with RX_ENC_LEGACY/HT/VHT = 0/1/2, RX_ENC_FLAG_SHORTPRE/SHORT_GI/HT_GF/LDPC = 1/4/8/0x40,
# STBC = 1 << 4, RATE_INFO_BW_20/40/80 = 0/3/4.
@pytest.mark.parametrize("rate,chainmask,channel,expected", [
    (_rate(3, 1), 0x0202, _CH_2G, (0, 7, 0, 0, 0)),               # OFDM, 2 GHz: idx + 4
    (_rate(3, 1), 0x0202, _CH_5G, (0, 3, 0, 0, 0)),               # OFDM, 5 GHz
    (_rate(9, 1), 0x0202, _CH_2G, (0, 4, 0, 0, 0)),               # OFDM idx >= 8 -> 0, then + 4
    (_rate(10, 0), 0x0202, _CH_2G, (0, 2, 0, 0x01, 0)),           # CCK short preamble
    (_rate(13, 0), 0x0202, _CH_2G, (0, 0, 0, 0x01, 0)),           # CCK idx - 8 >= 4 -> 0
    (_rate(7, 3, bw=1, sgi=True), 0x0202, _CH_5G, (1, 7, 0, 0x0C, 3)),        # HT_GF MCS7 SGI BW40
    (_rate(15, 2, stbc=True), 0x0202, _CH_5G, (1, 15, 0, 0x10, 0)),           # HT MCS15 STBC
    (_rate(0x19, 4, bw=2, ldpc=True, stbc=True), 0x0202, _CH_5G, (2, 9, 2, 0x50, 4)),  # VHT 2SS MCS9
    (_rate(0x34, 4), 0x0101, _CH_5G, (2, 4, 1, 0, 0)),            # VHT nss capped by chainmask
])
def test_process_rate(rate, chainmask, channel, expected):
    decoded = _decode(_urb(_QOS_HDR + _BODY + _FCS, mpdu_len=_MPDU_LEN, rate=rate),
                      chainmask=chainmask, channel=channel)
    got = (decoded["encoding"], decoded["rate_idx"], decoded["nss"], decoded["enc_flags"], decoded["bw"])
    assert got == expected


@pytest.mark.parametrize("phy", [5, 6, 7])
def test_unknown_phy_is_dropped(phy):
    # mt76x02_mac_process_rate default: -EINVAL -> mt76x02_queue_rx_skb frees the skb.
    assert _decode(_urb(_QOS_HDR + _BODY + _FCS, mpdu_len=_MPDU_LEN, rate=_rate(0, phy))) is None


def test_band_from_channel():
    urb = _urb(_QOS_HDR + _BODY + _FCS, mpdu_len=_MPDU_LEN)
    assert _decode(urb, channel=_CH_2G)["band"] == 0       # NL80211_BAND_2GHZ
    assert _decode(urb, channel=_CH_5G)["band"] == 1       # NL80211_BAND_5GHZ


def test_rssi_is_signed():
    decoded = _decode(_urb(_QOS_HDR + _BODY + _FCS, mpdu_len=_MPDU_LEN, rssi0=0xC8), chainmask=0x0101)
    assert decoded["rssi"] == -56               # 0xC8 as int8


def test_rssi_applies_rssi_offset_and_lna_gain_per_chain():
    # mt76x02_mac_get_rssi: rssi + rssi_offset[chain] - lna_gain.
    # chain 0: -60 + 3 - 5 = -62; chain 1: -57 - 2 - 5 = -64.
    # mt76_rx_signal: strongest -62, chain 1 within 2 dB -> +2.
    cal = Mt76x2CalState(rx_rssi_offset=(3, -2), rx_lna_gain=5)
    urb = _urb(_QOS_HDR + _BODY + _FCS, mpdu_len=_MPDU_LEN, rssi0=-60 & 0xFF, rssi1=-57 & 0xFF)
    assert _decode(urb, chainmask=0x0202, cal=cal)["rssi"] == -60
    assert _decode(urb, chainmask=0x0101, cal=cal)["rssi"] == -62   # nstreams 1: chain 0 only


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


# (fc0, fc1) -> ieee80211_hdrlen [SRC] net/wireless/util.c:430-454
_HDRLEN_CASES = [
    ((0x00, 0x03), 24),                               # mgmt with ToDS+FromDS: a4 is data only
    ((0x00, 0x80), 28),                               # mgmt with Order: + IEEE80211_HT_CTL_LEN
    ((0x0C, 0x00), 4),                                # ext
    ((0x0C, 0x03), 4),                                # ext with ToDS+FromDS
    ((0x88, 0x81), 30),                               # QoS data with Order: 24 + 2 + 4
    ((0x08, 0x03), 30),                               # 4-addr data
    ((0x88, 0x83), 36),                               # 4-addr QoS data with Order: 30 + 2 + 4
]


@pytest.mark.parametrize("fc,hdrlen", _HDRLEN_CASES)
def test_ieee80211_hdrlen(fc, hdrlen):
    assert rx.ieee80211_hdrlen(fc[0] | fc[1] << 8) == hdrlen


@pytest.mark.parametrize("fc,hdrlen", _HDRLEN_CASES)
def test_l2pad_removed_after_ieee80211_hdrlen(fc, hdrlen):
    # mt76x02_remove_hdr_pad (mt76x02_util.c:595-605) drops the 2 bytes after ieee80211_get_hdrlen_from_skb.
    hdr = bytes(fc) + bytes(hdrlen - 2)
    decoded = _decode(_urb(hdr + b"\x00\x00" + _BODY + _FCS, mpdu_len=hdrlen + len(_BODY),
                           rxinfo=_RXINFO_L2PAD))
    assert decoded["frame_bytes"] == hdr + _BODY
