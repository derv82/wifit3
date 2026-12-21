"""mt76x0u build_inject_packet against mt76x02u_tx_prepare_skb (mt76x02_usb_core.c:64-117)."""
import struct
from types import SimpleNamespace

import pytest

from wifit3.chips.mt76x0u import tx
from wifit3.chips.mt76x0u.constants import (
    MT_EP_OUT_AC_BE,
    MT_EP_OUT_AC_VI,
    MT_EP_OUT_AC_VO,
    MT_TXWI_FLAGS_TS,
)


@pytest.mark.parametrize("fc,hdrlen,padded", [
    ((0x88, 0x01), 26, True),                         # QoS data
    ((0x00, 0x03), 24, False),                        # mgmt with ToDS+FromDS
    ((0x88, 0x81), 30, True),                         # QoS data with Order
    ((0x08, 0x03), 30, True),                         # 4-addr data
    ((0x88, 0x83), 36, False),                        # 4-addr QoS data with Order
])
def test_insert_hdr_pad_after_ieee80211_hdrlen(fc, hdrlen, padded):
    # mt76_insert_hdr_pad (mt76.h:1462): 2 zero bytes after the header when ieee80211_hdrlen % 4.
    hdr = bytes(fc) + bytes(range(1, hdrlen - 1))
    body = b"\xde\xad\xbe\xef"
    expected = hdr + b"\x00\x00" + body if padded else hdr + body
    assert tx.build_inject_packet(hdr + body, rate=tx.TXWI_RATE_OFDM_6MBPS)[24:24 + len(expected)] == expected


def test_len_ctl_is_the_unpadded_frame_length():
    # mt76x02u_tx_prepare_skb passes len = skb->len from before mt76_insert_hdr_pad (mt76x02_usb_core.c:70, :77).
    frame = bytes([0x88, 0x01]) + bytes(24) + b"\xde\xad\xbe\xef"
    packet = tx.build_inject_packet(frame, rate=tx.TXWI_RATE_OFDM_6MBPS)
    assert struct.unpack_from("<H", packet, 4 + 6)[0] == len(frame)
    assert struct.unpack_from("<I", packet, 0)[0] & 0xFFFF == 20 + len(frame) + 2


def test_inject_sends_on_the_out_ep_ieee80211_select_queue_80211_picks():
    # wme.c:132-144, usb.c:935: non-data on AC_VO, non-QoS (incl. null) data on AC_BE, QoS data by TID.
    sent = []
    transport = SimpleNamespace(out_ep=[0x08, 0x04, 0x05, 0x06, 0x07, 0x09],
                                bulk_out=lambda ep, _pkt, timeout_ms: sent.append(ep))
    deauth = bytes([0xC0, 0x00]) + bytes(24)
    null_data = bytes([0x48, 0x01]) + bytes(22)
    qos_data_tid5 = bytes([0x88, 0x01]) + bytes(22) + bytes([0x05, 0x00])
    for frame in (deauth, null_data, qos_data_tid5):
        tx.inject_80211_frame(transport, frame, rate=tx.TXWI_RATE_OFDM_6MBPS)
    assert sent == [transport.out_ep[MT_EP_OUT_AC_VO], transport.out_ep[MT_EP_OUT_AC_BE],
                    transport.out_ep[MT_EP_OUT_AC_VI]]


@pytest.mark.parametrize("fc0,ts", [(0x50, True), (0x80, True), (0xC0, False), (0x40, False)])
def test_txwi_ts_flag_for_probe_response_and_beacon(fc0, ts):
    # mt76x02_mac_write_txwi (mt76x02_mac.c:430-432)
    packet = tx.build_inject_packet(bytes([fc0, 0x00]) + bytes(34), rate=tx.TXWI_RATE_OFDM_6MBPS)
    assert bool(struct.unpack_from("<H", packet, 4)[0] & MT_TXWI_FLAGS_TS) == ts
