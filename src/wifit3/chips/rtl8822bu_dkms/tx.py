"""RTL8822BU TX descriptor build for monitor injection: update_txdesc's MGNT_FRAMETAG branch
(rtl8822bu_xmit.c:35-176) and the buffer rtw_dump_xframe writes (rtl8822bu_xmit.c:406-414)."""
from __future__ import annotations

import struct

from .constants import (
    DESC_RATE1M,
    OFFSET_SZ,
    PACKET_OFFSET_SZ,
    RATEID_IDX_B,
    RTW_DEFAULT_MGMT_MACID,
    TXDESC_QSEL_MGNT,
    TXDESC_SIZE,
)
from .firmware import _set_le32_bits
from .transport import rtw_usb_bulk_size_boundary


def build_inject_txdesc(t, frame: bytes, *, qsel: int = TXDESC_QSEL_MGNT, macid: int = RTW_DEFAULT_MGMT_MACID,
                        hw_rate: int = DESC_RATE1M, rate_id: int = RATEID_IDX_B,
                        retry_limit: int = 12) -> bytes:
    """The bulk-OUT payload: the 48-byte descriptor, the 8-byte zero pad when PKT_OFFSET stays 1, then `frame`.
    `retry_limit` 12 is rtw_monitor_xmit_entry's retry_ctrl = _FALSE (rtw_xmit.c:4940, rtl8822bu_xmit.c:128-131)."""
    sz = len(frame)
    pkt_offset = 1                                      # rtw_init_xmitframe, rtw_xmit.c:3897
    pull = 0
    if not rtw_usb_bulk_size_boundary(t, TXDESC_SIZE + sz):
        pull = 1

    d = bytearray(TXDESC_SIZE)
    _set_le32_bits(d, 0x00, 26, 1, 1)                   # LS         word0[26]
    _set_le32_bits(d, 0x00, 0, 16, sz)                  # TXPKTSIZE  word0[0:16]
    _set_le32_bits(d, 0x00, 16, 8, TXDESC_SIZE + OFFSET_SZ)  # OFFSET word0[16:24]
    bmc = len(frame) >= 5 and (frame[4] & 0x01)         # IS_MCAST(pattrib->ra), ra = addr1
    if bmc:
        _set_le32_bits(d, 0x00, 24, 1, 1)               # BMC        word0[24]
    if pull and pkt_offset > 0:
        pkt_offset = pkt_offset - 1
    if pkt_offset > 0:
        _set_le32_bits(d, 0x04, 24, 5, pkt_offset)      # PKT_OFFSET word1[24:29]
    _set_le32_bits(d, 0x04, 0, 7, macid)                # MACID      word1[0:7]
    _set_le32_bits(d, 0x04, 16, 5, rate_id)             # RATE_ID    word1[16:21]
    _set_le32_bits(d, 0x04, 8, 5, qsel)                 # QSEL       word1[8:13]
    _set_le32_bits(d, 0x00, 31, 1, 1)                   # DISQSELSEQ word0[31]
    _set_le32_bits(d, 0x20, 15, 1, 1)                   # EN_HWSEQ   word8[15]
    _set_le32_bits(d, 0x0C, 8, 1, 1)                    # USE_RATE   word3[8]
    _set_le32_bits(d, 0x10, 0, 7, hw_rate)              # DATARATE   word4[0:7]
    _set_le32_bits(d, 0x10, 17, 1, 1)                   # RTY_LMT_EN word4[17]
    _set_le32_bits(d, 0x10, 18, 6, retry_limit)         # RTS_DATA_RTY_LMT word4[18:24]
    # rtl8822b_fill_txdesc_bf: G_ID = the RA station's BF group, 63 for the bcmc sta (rtw_sta_mgt.c:1012), 0 when
    # a unicast ra finds no sta.
    _set_le32_bits(d, 0x08, 24, 6, 0x3F if bmc else 0)  # G_ID       word2[24:30]
    _set_le32_bits(d, 0x18, 0, 12, 1)                   # SW_DEFINE  word6[0:12] (DriverFixedRate)
    chksum = 0
    for i in range(16):                                 # rtl8822b_cal_txdesc_chksum: XOR-16 over 32 bytes
        chksum ^= struct.unpack_from("<H", d, 2 * i)[0]
    _set_le32_bits(d, 0x1C, 0, 16, chksum)              # TXDESC_CHECKSUM word7[0:16]

    if pull:
        return bytes(d) + frame
    return bytes(d) + bytes(PACKET_OFFSET_SZ) + frame
