"""mt76x0u build_inject_packet against mt76x02u_tx_prepare_skb (mt76x02_usb_core.c:64-117)."""
import struct

import pytest

from wifit3.chips.mt76x0u import tx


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
    assert tx.build_inject_packet(hdr + body)[24:24 + len(expected)] == expected


def test_len_ctl_is_the_unpadded_frame_length():
    # mt76x02u_tx_prepare_skb passes len = skb->len from before mt76_insert_hdr_pad (mt76x02_usb_core.c:70, :77).
    frame = bytes([0x88, 0x01]) + bytes(24) + b"\xde\xad\xbe\xef"
    packet = tx.build_inject_packet(frame)
    assert struct.unpack_from("<H", packet, 4 + 6)[0] == len(frame)
    assert struct.unpack_from("<I", packet, 0)[0] & 0xFFFF == 20 + len(frame) + 2
