"""RTL8822BU RX — 24-byte rx_pkt_desc decode + aggregated bulk-IN buffer walk.

Ports rtl8822bu_recv.c (recvbuf2recvframe) + rtl8822b_rxdesc2attribute `[SRC] rtl8822b_ops.c:3859`
with the HALMAC NIC rx-desc bitfields `[SRC] halmac_rx_desc_nic.h`. The bulk-IN buffer is a run of
8-byte-aligned packets, each `[24B rxdesc | drvinfo (PHY status) | shift | MPDU]`. The MPDU starts
at `RXDESC_SIZE + drvinfo_sz + shift_sz`; the next packet is at `_RND8(that + pkt_len)`.

We deliver NORMAL_RX frames; a CRC/ICV-error packet ends the walk, as the vendor's. The monitor RCR sets APPFCS, so pkt_len includes the trailing 4-byte FCS; we drop it so the
delivered frame ends at the MPDU end — the FCS-stripped convention every other wifit3 driver
follows. Each frame's RSSI is the radiotap dBm antenna signal, phy_info.recv_signal_power
(rtw_radiotap.c:285-288).
"""
from __future__ import annotations

from typing import Iterator, Tuple

RXDESC_SIZE = 24
FCS_LEN = 4
PHYDM_MAX_RF_PATH = 4


def _rnd8(x: int) -> int:
    return (x + 7) & ~7


def _s8(v: int) -> int:
    """C `s8` cast (the vendor stores rx_pow in an s8, so pwdb-110 wraps at the byte boundary)."""
    v &= 0xFF
    return v - 256 if v >= 128 else v


def odm_phy_status_query(t, phy_sts: bytes | memoryview) -> int:
    """recv_signal_power (dBm) from the jgr2 PHY status: phydm_reset_phy_info then phydm_rx_physts_2nd_type
    (phydm_phystatus.c:200-212,3014-3033,3093-3146). Type1 and type2 merged: same rx_pwr max on 8822B."""
    recv_signal_power = -110
    page = phy_sts[0] & 0xF
    if page == 0:
        rx_pow = _s8(phy_sts[1] - 110)
        if not t.dm_dig_table.cck_new_agc:
            rx_pow = 0                     # phydm_get_cck_rssi has no 8822B case (phydm_phystatus.c:697-812)
        recv_signal_power = rx_pow
    elif page in (1, 2):
        num_rf_path = 2                    # ODM_IC_2SS (phydm.c:277-278)
        rx_pwr_db = -120
        rx_count = 0
        for i in range(PHYDM_MAX_RF_PATH):
            if not (t.rxpath & (1 << i)):   # dm->rx_ant_status
                continue
            rx_count += 1
            if rx_count > num_rf_path:
                break
            rx_pwr = _s8(phy_sts[1 + i] - 110)
            if rx_pwr > rx_pwr_db:
                rx_pwr_db = rx_pwr
        recv_signal_power = rx_pwr_db
    return recv_signal_power


def iter_frames(t, buf: bytes) -> Iterator[Tuple[bytes, int]]:
    """recvbuf2recvframe (rtl8822bu_recv.c:72-170): yields (mpdu, rssi) for each NORMAL_RX packet."""
    pbuf = 0
    transfer_len = len(buf)
    while True:
        # rtl8822b_rxdesc2attribute (rtl8822b_ops.c:3859-3893): a C2H packet decodes pkt_len only.
        w0 = int.from_bytes(buf[pbuf:pbuf + 4], "little")
        pkt_len = w0 & 0x3FFF
        c2h = (int.from_bytes(buf[pbuf + 8:pbuf + 12], "little") >> 28) & 1
        crc_err = icv_err = drvinfo_sz = shift_sz = physt = 0
        if not c2h:
            crc_err = (w0 >> 14) & 1
            icv_err = (w0 >> 15) & 1
            drvinfo_sz = ((w0 >> 16) & 0xF) << 3
            shift_sz = (w0 >> 24) & 0x3
            physt = (w0 >> 26) & 1

        if crc_err or icv_err:
            return
        pkt_offset = RXDESC_SIZE + drvinfo_sz + shift_sz + pkt_len
        if pkt_len <= 0 or pkt_offset > transfer_len:
            return

        # TODO rtl8822bu_recv.c:137-142: the C2H dispatch (rtl8822b_c2h_handler_no_io) is unported.
        if not c2h:
            start = pbuf + RXDESC_SIZE + drvinfo_sz + shift_sz
            mpdu = buf[start:start + pkt_len - FCS_LEN]      # drop the appended FCS
            # pre_recv_entry: the phy status at RXDESC_OFFSET whatever drvinfo_sz; physt=0 keeps the memset 0.
            rssi = odm_phy_status_query(t, memoryview(buf)[pbuf + RXDESC_SIZE:]) if physt else 0
            yield mpdu, rssi

        pkt_offset = _rnd8(pkt_offset)
        pbuf += pkt_offset
        transfer_len -= pkt_offset
        if transfer_len <= 0:
            return
