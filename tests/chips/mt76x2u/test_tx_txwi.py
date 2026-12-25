"""mt76x2u TXWI build — must match the inject frames seen on the wire.

Ground truth: capture-1 frame 32207 (aireplay-ng directed deauth) decodes
to rate=0x0000 (CCK 1 Mbps), wcid=0xff, txstream=0x13 (2x2, rev>=E4),
pktid=0x00. The struct is 20 bytes, little-endian, field order:
flags(le16), rate(le16), ack_ctl(u8), wcid(u8), len_ctl(le16),
iv(le32), eiv(le32), aid(u8), txstream(u8), ctl2(u8), pktid(u8).
"""
import struct
from unittest.mock import MagicMock

import pytest

from wifit3.chips.mt76x2u import constants as C
from wifit3.chips.mt76x2u import tx


def _decode(txwi: bytes) -> dict:
    (flags, rate, ack_ctl, wcid, len_ctl, iv, eiv,
     aid, txstream, ctl2, pktid) = struct.unpack("<HH BB H II BBBB", txwi)
    return {
        "flags": flags, "rate": rate, "ack_ctl": ack_ctl, "wcid": wcid,
        "len_ctl": len_ctl, "iv": iv, "eiv": eiv, "aid": aid,
        "txstream": txstream, "ctl2": ctl2, "pktid": pktid,
    }


_DEAUTH = bytes([0xC0, 0x00]) + bytes(24)
_CHAINMASK_2X2 = 0x0202   # mt76x02_init_device, mt76x02_util.c:193


def _txwi(frame=_DEAUTH, ack=False, rate=0x0000, asic_rev=C.MT76XX_REV_E4,
          chainmask=_CHAINMASK_2X2) -> dict:
    return _decode(tx.build_txwi(frame, ack, rate, asic_rev, chainmask))


def test_txwi_is_20_bytes():
    assert len(tx.build_txwi(_DEAUTH, False, 0x0000, C.MT76XX_REV_E4, _CHAINMASK_2X2)) == 20


def test_txwi_matches_wire_inject_defaults():
    """Default (broadcast, no-ack) inject frame == frame 32207's txwi."""
    d = _txwi()
    assert d["rate"] == 0x0000      # CCK 1 Mbps
    assert d["wcid"] == 0xFF        # no-station / inject
    assert d["txstream"] == 0x13    # 2x2 MIMO, rev >= E4
    assert d["pktid"] == 0x00       # MT_PACKET_ID_NO_ACK
    assert d["len_ctl"] == 26


def test_txwi_pktid_stays_zero_even_when_ack_requested():
    """mt76_tx_status_skb_add returns MT_PACKET_ID_NO_ACK for a frame with no wcid,
    whatever the ACK request (tx.c:132-133)."""
    d = _txwi(ack=True)
    assert d["pktid"] == 0x00
    # ack still flips the ack_ctl REQ bit.
    assert d["ack_ctl"] == tx._TXWI_ACK_CTL_REQ


def test_rate_for_channel_band_split():
    """2.4 GHz → CCK 1 Mbps; 5 GHz (ch >= 36) → OFDM 6 Mbps. CCK is invalid on
    5 GHz, so the band split is mandatory, not cosmetic."""
    assert tx._txwi_rate_for_channel(1) == 0x0000
    assert tx._txwi_rate_for_channel(11) == 0x0000
    assert tx._txwi_rate_for_channel(36) == 0x2000
    assert tx._txwi_rate_for_channel(149) == 0x2000


def test_assembled_txwi_rate_follows_band():
    """The rate threads all the way into the assembled bulk-OUT TXWI: CCK by
    default (2.4 GHz wire match) and OFDM 6 Mbps when a 5 GHz rate is passed."""
    frame = b"\xc0\x00" + b"\x00" * 24      # 26-byte deauth, 24B hdr (no pad)
    rate_24 = _decode(tx.assemble_tx_frame(frame, False, tx._txwi_rate_for_channel(1),
                                           C.MT76XX_REV_E4, _CHAINMASK_2X2)[4:24])["rate"]
    rate_5 = _decode(tx.assemble_tx_frame(frame, False, tx._txwi_rate_for_channel(36),
                                          C.MT76XX_REV_E4, _CHAINMASK_2X2)[4:24])["rate"]
    assert rate_24 == 0x0000
    assert rate_5 == 0x2000


def test_select_out_ep_routes_frames_like_mac80211():
    deauth = bytes([0xC0, 0x00]) + bytes(22)
    null_data = bytes([0x48, 0x01]) + bytes(22)
    qos_data_tid5 = bytes([0x88, 0x01]) + bytes(22) + bytes([0x05, 0x00])
    assert tx.select_out_ep(deauth) == C.MT_EP_OUT_AC_VO
    assert tx.select_out_ep(null_data) == C.MT_EP_OUT_AC_BE
    assert tx.select_out_ep(qos_data_tid5) == C.MT_EP_OUT_AC_VI


@pytest.mark.parametrize("fc,hdrlen,padded", [
    ((0x00, 0x03), 24, False),                        # mgmt with ToDS+FromDS
    ((0x0C, 0x00), 4, False),                         # ext
    ((0x88, 0x81), 30, True),                         # QoS data with Order
    ((0x08, 0x03), 30, True),                         # 4-addr data
    ((0x88, 0x83), 36, False),                        # 4-addr QoS data with Order
])
def test_insert_hdr_pad_after_ieee80211_hdrlen(fc, hdrlen, padded):
    # mt76_insert_hdr_pad (mt76.h:1462): 2 zero bytes after the header when ieee80211_hdrlen % 4.
    hdr = bytes(fc) + bytes(range(1, hdrlen - 1))
    body = b"\xde\xad\xbe\xef"
    expected = hdr + b"\x00\x00" + body if padded else hdr + body
    blob = tx.assemble_tx_frame(hdr + body, False, 0x0000, C.MT76XX_REV_E4, _CHAINMASK_2X2)
    assert blob[24:24 + len(expected)] == expected


@pytest.mark.parametrize("asic_rev,chainmask,rate,txstream", [
    (C.MT76XX_REV_E4, 0x0202, 0x0000, 0x13),      # nstreams > 1, rev >= E4
    (C.MT76XX_REV_E4, 0x0202, 0x4000, 0x13),      # E4 ignores the rate's PHY
    (C.MT76XX_REV_E3, 0x0202, 0x0000, 0x93),      # E3, CCK
    (C.MT76XX_REV_E3, 0x0202, 0x2000, 0x93),      # E3, OFDM
    (C.MT76XX_REV_E3, 0x0202, 0x4000, 0x00),      # E3, HT
    (C.MT76XX_REV_E3, 0x0202, 0x8000, 0x00),      # E3, VHT
    (C.MT76XX_REV_E3 - 1, 0x0202, 0x0000, 0x00),  # pre-E3
    (C.MT76XX_REV_E4, 0x0101, 0x0000, 0x00),      # nstreams 1
])
def test_txstream_from_rev_nstreams_and_rate_phy(asic_rev, chainmask, rate, txstream):
    # mt76x02_mac.c:397-401
    assert _txwi(rate=rate, asic_rev=asic_rev, chainmask=chainmask)["txstream"] == txstream


@pytest.mark.parametrize("fc0,flags", [
    (0x80, tx.MT_TXWI_FLAGS_TS),   # beacon
    (0x50, tx.MT_TXWI_FLAGS_TS),   # probe response
    (0x40, 0),                     # probe request
    (0xC0, 0),                     # deauth
    (0x88, 0),                     # QoS data
])
def test_txwi_flags_ts_for_beacon_and_probe_resp(fc0, flags):
    # mt76x02_mac.c:430-432
    assert _txwi(frame=bytes([fc0, 0x00]) + bytes(24))["flags"] == flags


def test_tx_status_data_reads_ext_then_fifo_and_returns_valid():
    # mt76x02_mac.c:257-262
    reads = []
    transport = MagicMock()
    transport.read32 = lambda reg: reads.append(reg) or C.MT_TX_STAT_FIFO_VALID
    assert tx.mt76x02_tx_status_data(transport) is True
    assert reads == [C.MT_TX_STAT_FIFO_EXT, C.MT_TX_STAT_FIFO]
    transport.read32 = lambda reg: 0xFFFFFFFE
    assert tx.mt76x02_tx_status_data(transport) is False
