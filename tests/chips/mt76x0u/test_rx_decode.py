"""mt76x0u decode_rx_packet against usb.c:mt76u_get_rx_entry_len and mt76x02_mac.c:mt76x02_mac_process_rx.
Expected values are computed from the C, not from the port."""
import struct
from unittest.mock import MagicMock

import pytest

import wifit3.chips.mt76x0u.rx as rx
from wifit3.chips.mt76x0u.eeprom import MT76x02RxFreqCal


def _rxwi(*, mpdu_len: int, rxinfo: int = 0, tid_sn: int = 0, rate: int = 0, rssi0: int = 0xC8) -> bytes:
    return (
        struct.pack("<I", rxinfo)
        + struct.pack("<I", mpdu_len << 16)  # ctl: MPDU_LEN @ bits 29:16
        + struct.pack("<HH", tid_sn, rate)
        + bytes([rssi0, 0, 0, 0])            # rssi[4]
        + bytes(16)                          # bbp_rxinfo[4]
    )


def _packet(frame_region: bytes, *, mpdu_len: int, **rxwi_fields) -> bytes:
    """DMA header (le16 dma_len) + RXWI + frame region padded to 4 + FCE info, as the chip DMAs it."""
    rxwi = _rxwi(mpdu_len=mpdu_len, **rxwi_fields)
    region = frame_region + bytes(-len(frame_region) % 4)
    dma_len = len(rxwi) + len(region)
    return struct.pack("<I", dma_len) + rxwi + region + bytes(4)


def _rate(idx: int, phy: int, *, bw: int = 0, ldpc: bool = False, sgi: bool = False,
          stbc: bool = False) -> int:
    """MT_RXWI_RATE_* [SRC] mt76x02_mac.h:86-92."""
    return idx | ldpc << 6 | bw << 7 | sgi << 9 | stbc << 10 | phy << 13


def _pn_len(n: int) -> int:
    return n << 19                           # MT_RXINFO_PN_LEN GENMASK(21, 19)


# 26-byte QoS-Data header (fc0=0x88 DATA/QoS, fc1=0x01 to_ds, QoS control 0x05 = TID 5):
# not 4-byte aligned, so the hardware inserts the 2-byte L2 pad after it.
_QOS_HDR = bytes([0x88, 0x01]) + bytes(22) + bytes([0x05, 0x00])
_BODY = bytes(range(20)) + b"\xde\xad\xbe\xef"     # 24 B
_FCS = b"\xff\xff\xff\xff"
_MPDU_LEN = len(_QOS_HDR) + len(_BODY)             # 50: de-padded MPDU, no FCS
_CCMP_HDR = bytes([0x10, 0x11, 0x00, 0x20, 0x12, 0x13, 0x14, 0x15])   # PN0 PN1 rsvd keyid PN2..PN5
_CAL = MT76x02RxFreqCal()
_CH_2G = 6
_CH_5G = 36


def test_l2pad_frame_keeps_body_tail():
    # mt76x02_remove_hdr_pad (mac.c:831) precedes pskb_trim (mac.c:854).
    region = _QOS_HDR + b"\x00\x00" + _BODY
    decoded = rx.decode_rx_packet(_packet(region, mpdu_len=_MPDU_LEN, rxinfo=rx.MT_RXINFO_L2PAD), _CAL, _CH_2G)
    assert decoded.frame == _QOS_HDR + _BODY


def test_no_l2pad_passthrough():
    decoded = rx.decode_rx_packet(_packet(_QOS_HDR + _BODY, mpdu_len=_MPDU_LEN), _CAL, _CH_2G)
    assert decoded.frame == _QOS_HDR + _BODY


def test_crc_error_is_not_dropped_in_software():
    # mt76x02_mac_process_rx has no CRCERR/ICVERR/MICERR check; RX_FILTR_CFG_CRC_ERR drops in hardware.
    rxinfo = rx.MT_RXINFO_CRCERR | rx.MT_RXINFO_ICVERR | rx.MT_RXINFO_MICERR
    decoded = rx.decode_rx_packet(_packet(_QOS_HDR + _BODY + _FCS, mpdu_len=_MPDU_LEN, rxinfo=rxinfo), _CAL, _CH_2G)
    assert decoded.frame == _QOS_HDR + _BODY


def test_ack_urb_shorter_than_64_decodes():
    # min_len = MT_DMA_HDR_LEN + MT_RX_RXWI_LEN + MT_FCE_INFO_LEN = 40 (usb.c:462); a 10-byte ACK URB is 52.
    ack = bytes([0xD4, 0x00, 0x00, 0x00]) + bytes(6)
    urb = _packet(ack, mpdu_len=10)
    assert len(urb) == 52
    assert rx.decode_rx_packet(urb, _CAL, _CH_2G).frame == ack


def test_urb_shorter_than_min_len_is_dropped():
    assert rx.decode_rx_packet(struct.pack("<I", 32) + _rxwi(mpdu_len=0) + bytes(3), _CAL, _CH_2G) is None


def test_mpdu_len_over_4096_decodes():
    # mac.c:851 drops only len > skb->len.
    body = bytes(5000 - len(_QOS_HDR))
    decoded = rx.decode_rx_packet(_packet(_QOS_HDR + body + _FCS, mpdu_len=5000), _CAL, _CH_2G)
    assert decoded.frame == _QOS_HDR + body


def test_skb_excludes_fce_info():
    # The skb is dma_len bytes after the DMA header (usb.c:528); the trailing FCE info is not frame data.
    region = _QOS_HDR + _BODY[:22]                 # 48 bytes, dma_len = 32 + 48
    assert rx.decode_rx_packet(_packet(region, mpdu_len=len(region) + 4), _CAL, _CH_2G) is None


def test_pn_len_strips_ccmp_header_after_l2pad():
    # pad_len = 2 + (pn_len << 2), len -= pn_len << 2 (mac.c:792-829).
    region = _QOS_HDR + b"\x00\x00" + _CCMP_HDR + _BODY + _FCS
    rxinfo = rx.MT_RXINFO_L2PAD | rx.MT_RXINFO_DECRYPT | _pn_len(2)
    decoded = rx.decode_rx_packet(_packet(region, mpdu_len=_MPDU_LEN + 8, rxinfo=rxinfo), _CAL, _CH_2G)
    assert decoded.frame == _QOS_HDR + _BODY
    assert decoded.iv == bytes([0x15, 0x14, 0x13, 0x12, 0x11, 0x10])
    # RX_FLAG_DECRYPTED | MMIC_STRIPPED | IV_STRIPPED | MIC_STRIPPED = BIT(1) | BIT(3) | BIT(4) | BIT(21)
    assert decoded.flag == 0x20001A


def test_pn_len_on_fragment_keeps_ccmp_header():
    region = _QOS_HDR + b"\x00\x00" + _CCMP_HDR + _BODY + _FCS
    rxinfo = rx.MT_RXINFO_L2PAD | rx.MT_RXINFO_DECRYPT | rx.MT_RXINFO_FRAG | _pn_len(2)
    decoded = rx.decode_rx_packet(_packet(region, mpdu_len=_MPDU_LEN + 8, rxinfo=rxinfo), _CAL, _CH_2G)
    assert decoded.frame == _QOS_HDR + _CCMP_HDR + _BODY
    assert decoded.iv == bytes([0x15, 0x14, 0x13, 0x12, 0x11, 0x10])
    assert decoded.flag == 0x20000A                # IV_STRIPPED cleared


def test_seqno_and_qos_ctl():
    urb = _packet(_QOS_HDR + _BODY + _FCS, mpdu_len=_MPDU_LEN, tid_sn=(0xABC << 4) | 5)
    decoded = rx.decode_rx_packet(urb, _CAL, _CH_2G)
    assert decoded.seqno == 0xABC                  # MT_RXWI_SN GENMASK(15, 4)
    assert decoded.qos_ctl == 0x05                 # *ieee80211_get_qos_ctl(hdr), 3-address


@pytest.mark.parametrize("rxinfo,aggr,flag", [
    (rx.MT_RXINFO_BA, True, 0),
    (rx.MT_RXINFO_BA | rx.MT_RXINFO_NULL, False, 0),
    (rx.MT_RXINFO_AMPDU, False, 1 << 9),           # RX_FLAG_AMPDU_DETAILS
])
def test_aggr_and_ampdu(rxinfo, aggr, flag):
    decoded = rx.decode_rx_packet(_packet(_QOS_HDR + _BODY + _FCS, mpdu_len=_MPDU_LEN, rxinfo=rxinfo), _CAL, _CH_2G)
    assert decoded.aggr is aggr
    assert decoded.flag == flag


# rate -> (encoding, rate_idx, nss, enc_flags, bw) per mt76x02_mac_process_rate, chainmask 0x101,
# with RX_ENC_LEGACY/HT/VHT = 0/1/2, RX_ENC_FLAG_SHORTPRE/SHORT_GI/HT_GF/LDPC = 1/4/8/0x40,
# STBC = 1 << 4, RATE_INFO_BW_20/40/80 = 0/3/4.
@pytest.mark.parametrize("rate,channel,expected", [
    (_rate(3, 1), _CH_2G, (0, 7, 0, 0, 0)),                       # OFDM, 2 GHz: idx + 4
    (_rate(3, 1), None, (0, 7, 0, 0, 0)),                         # no tune yet: 2 GHz channels[0]
    (_rate(3, 1), _CH_5G, (0, 3, 0, 0, 0)),                       # OFDM, 5 GHz
    (_rate(9, 1), _CH_2G, (0, 4, 0, 0, 0)),                       # OFDM idx >= 8 -> 0, then + 4
    (_rate(10, 0), _CH_2G, (0, 2, 0, 0x01, 0)),                   # CCK short preamble
    (_rate(13, 0), _CH_2G, (0, 0, 0, 0x01, 0)),                   # CCK idx - 8 >= 4 -> 0
    (_rate(7, 3, bw=1, sgi=True), _CH_5G, (1, 7, 0, 0x0C, 3)),    # HT_GF MCS7 SGI BW40
    (_rate(7, 2, stbc=True), _CH_5G, (1, 7, 0, 0x10, 0)),         # HT MCS7 STBC
    (_rate(0x19, 4, bw=2, ldpc=True), _CH_5G, (2, 9, 1, 0x40, 4)),  # VHT 2SS MCS9: nss capped at 1
])
def test_process_rate(rate, channel, expected):
    decoded = rx.decode_rx_packet(_packet(_QOS_HDR + _BODY + _FCS, mpdu_len=_MPDU_LEN, rate=rate), _CAL, channel)
    assert (decoded.encoding, decoded.rate_idx, decoded.nss, decoded.enc_flags, decoded.bw) == expected


@pytest.mark.parametrize("phy", [5, 6, 7])
def test_unknown_phy_is_dropped(phy):
    # mt76x02_mac_process_rate default: -EINVAL -> mt76x02_queue_rx_skb frees the skb.
    urb = _packet(_QOS_HDR + _BODY + _FCS, mpdu_len=_MPDU_LEN, rate=_rate(0, phy))
    assert rx.decode_rx_packet(urb, _CAL, _CH_2G) is None


def test_band_from_channel():
    urb = _packet(_QOS_HDR + _BODY + _FCS, mpdu_len=_MPDU_LEN)
    assert rx.decode_rx_packet(urb, _CAL, _CH_2G).band == 0       # NL80211_BAND_2GHZ
    assert rx.decode_rx_packet(urb, _CAL, _CH_5G).band == 1       # NL80211_BAND_5GHZ


def test_drainer_decodes_on_current_channel(monkeypatch):
    seen = []
    monkeypatch.setattr(rx, "decode_rx_packet", lambda data, cal, channel: seen.append(channel))
    rx.RxDrainer(MagicMock(), _CAL, lambda: 149)._dispatch(b"BULK")
    assert seen == [149]


def test_drainer_reads_page_size_urbs():
    # q->buf_size = PAGE_SIZE (usb.c:678).
    transport = MagicMock()
    rx.RxDrainer(transport, _CAL, lambda: _CH_2G)._read_once()
    assert transport.bulk_in.call_args.args[1] == 4096


def test_rssi_is_raw_plus_rssi_offset_minus_lna_gain():
    cal = MT76x02RxFreqCal(rssi_offset=[5, 0], lna_gain=3)
    decoded = rx.decode_rx_packet(_packet(_QOS_HDR + _BODY, mpdu_len=_MPDU_LEN, rssi0=-60 & 0xFF), cal, _CH_2G)
    assert decoded.rssi_dbm == -60 + 5 - 3


def test_rssi_above_zero_is_no_signal():
    decoded = rx.decode_rx_packet(_packet(_QOS_HDR + _BODY, mpdu_len=_MPDU_LEN, rssi0=10), _CAL, _CH_2G)
    assert decoded.rssi_dbm == -128


def test_mac_get_rssi_wraps_as_s8():
    cal = MT76x02RxFreqCal(rssi_offset=[-3, 0], lna_gain=5)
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
    region = hdr + b"\x00\x00" + _BODY
    decoded = rx.decode_rx_packet(_packet(region, mpdu_len=hdrlen + len(_BODY), rxinfo=rx.MT_RXINFO_L2PAD),
                                  _CAL, _CH_2G)
    assert decoded.frame == hdr + _BODY
