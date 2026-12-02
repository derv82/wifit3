"""RTL8821AU (DKMS) RX path — bulk-IN buffer decode, vendor port.

Mirrors `rtl8812_query_rx_desc_status` [SRC] rtl8812a_rxdesc.c + `recvbuf2recvframe`
[SRC] usb/usb_ops_linux.c:104. One bulk-IN transfer carries several USB-aggregated
RX packets, each:

    [ 24 B RX status desc ][ drvinfo_sz PHY-status ][ shift_sz pad ][ pkt_len MPDU ]

rounded up to an 8-byte boundary. The MPDU's trailing 4-byte FCS is HW-appended
(monitor RCR sets RCR_APPFCS) and stripped here before the frame is yielded — every
wifit3 driver delivers FCS-stripped frames so the parser can trust frame_end==MPDU_end.

The RX-status-desc layout is identical to the 8814au sibling; the PHY-status RSSI
formulas are 8821a-specific (see decode_rssi). The 8821a monitor RCR clears
RCR_ACRC32|RCR_AICV, so the HW drops CRC/ICV-error frames before the FIFO.
"""
from __future__ import annotations

import logging
import struct
from typing import Iterator, NamedTuple, Tuple

logger = logging.getLogger(__name__)

RXDESC_SIZE = 24            # [SRC] rtw_recv.h RXDESC_SIZE/OFFSET (6 dwords)
MAX_RECVBUF_SZ = 32768      # rtl8812a_recv.h:25
NR_RECVFRAME = 256          # rtw_recv.h:51
FCS_LEN = 4                 # IEEE80211_FCS_LEN
_RSSI_UNKNOWN = 0

# hal_com_c2h.h:49-80
C2H_TXBF = 0x02
C2H_CCX_TX_RPT = 0x03
C2H_FW_SCAN_COMPLETE = 0x07
C2H_BT_INFO = 0x09
C2H_BT_MP_INFO = 0x0B
C2H_FW_CHNL_SWITCH_COMPLETE = 0x10
C2H_IQK_FINISH = 0x11
C2H_MAILBOX_STATUS = 0x15
C2H_BCN_EARLY_RPT = 0x1E
C2H_DEFEATURE_DBG = 0x22
C2H_WLAN_INFO = 0x27
C2H_EXTEND = 0xFF
DEFEATURE_DBG_LEN = 1       # hal_com_c2h.h:109
# phydm_interface.h:55-69
PHYDM_C2H_DBG = 0x00
PHYDM_C2H_RA_RPT = 0x0C
PHYDM_C2H_RA_PARA_RPT = 0x0E
PHYDM_C2H_DYNAMIC_TX_PATH_RPT = 0x0F
PHYDM_C2H_IQK_FINISH = 0x11
PHYDM_C2H_CLM_MONITOR = 0x2A
PHYDM_C2H_DBG_CODE = 0xFE
PHYDM_C2H_EXTEND = 0xFF


class RxDesc(NamedTuple):
    pkt_len: int            # MPDU length incl. the HW-appended FCS
    crc_err: bool
    icv_err: bool
    drvinfo_sz: int         # PHY-status size in bytes (desc nibble * 8)
    shift_sz: int
    physt: bool             # PHY-status present (drvinfo carries RSSI)
    rpt_sel: bool           # C2H firmware report, not an 802.11 frame
    data_rate: int          # DESC rate index (<= 3 => CCK)


def query_rx_desc(buf: bytes, off: int = 0) -> RxDesc:
    """[SRC] rtl8812_query_rx_desc_status / rtl8812a_recv.h:64-105.

    dword0: pkt_len[13:0], crc[14], icv[15], drvinfo_sz[19:16], shift[25:24],
    physt[26]; dword2: rpt_sel[28]; dword3: rx_rate[6:0].
    """
    dw0, _, dw2, dw3 = struct.unpack_from("<IIII", buf, off)
    return RxDesc(
        pkt_len=dw0 & 0x3FFF,
        crc_err=bool((dw0 >> 14) & 1),
        icv_err=bool((dw0 >> 15) & 1),
        drvinfo_sz=((dw0 >> 16) & 0xF) * 8,
        shift_sz=(dw0 >> 24) & 0x3,
        physt=bool((dw0 >> 26) & 1),
        rpt_sel=bool((dw2 >> 28) & 1),
        data_rate=dw3 & 0x7F,
    )


def _cck_rssi_8821a(lna_idx: int, vga_idx: int) -> int:
    """[SRC] phydm_cck_rssi_8821a (phydm_rtl8821a.c:26) — CCK signal power (dBm)."""
    base = {5: -38, 4: -30, 2: -17, 1: -1, 0: 15}.get(lna_idx)
    return 0 if base is None else base - 2 * vga_idx


def decode_rssi(phy_status: bytes, data_rate: int, is_mp_chip: bool) -> int:
    """Per-frame RSSI in dBm: CCK phydm_cck_rssi_8821a, OFDM pwdb_all (phydm_phystatus.c:1171-1177)."""
    if len(phy_status) < 6:
        return _RSSI_UNKNOWN
    if data_rate <= 3:                              # CCK (1/2/5.5/11 Mbps)
        cck_agc_rpt = phy_status[5]
        return _cck_rssi_8821a((cck_agc_rpt & 0xE0) >> 5, cck_agc_rpt & 0x1F)
    if is_mp_chip:
        val = phy_status[4] >> 1
    else:
        val = phy_status[4]
    return (val & 0x7F) - 110


def phydm_c2H_content_parsing(c2h_cmd_id: int, c2h_cmd_len: int, tmp_buf: bytes) -> bool:
    """phydm_interface.c:1004-1077. The handlers' state is unread here: no stations (RA_RPT), CLM_DRIVER_MNTR
    (CLM_MONITOR); the rest are PHYDM_DBG traces."""
    if c2h_cmd_len > 12 or c2h_cmd_len == 0:
        logger.debug("[Warning] Error C2H ID=%d, len=%d", c2h_cmd_id, c2h_cmd_len)
        return False
    if c2h_cmd_id in (PHYDM_C2H_DBG, PHYDM_C2H_RA_RPT, PHYDM_C2H_RA_PARA_RPT, PHYDM_C2H_DYNAMIC_TX_PATH_RPT,
                      PHYDM_C2H_IQK_FINISH, PHYDM_C2H_CLM_MONITOR, PHYDM_C2H_DBG_CODE, PHYDM_C2H_EXTEND):
        logger.debug("phydm C2H id=0x%02x: %s", c2h_cmd_id, tmp_buf.hex())
        return True
    return False


def c2h_handler_8812a(id: int, seq: int, plen: int, payload: bytes) -> bool:
    """rtl8812a_cmd.c:605-623; C2H_TXBF's handler is empty without CONFIG_BEAMFORMING (rtl8812a_cmd.c:576)."""
    if id == C2H_TXBF:
        logger.info("[C2H], C2H_TXBF!!")
    elif id == C2H_CCX_TX_RPT:
        # C2HTxFeedbackHandler_8812 -> rtw_ack_tx_done (rtw_xmit.c:6866-6874): nothing sets ack_tx
        logger.info("rtw_ack_tx_done ack_tx not set")
    else:
        return False
    return True


def c2h_handler(id: int, seq: int, plen: int, payload: bytes) -> bool:
    """hal_intf.c:1284-1389."""
    sub_id = 0
    if id == C2H_FW_SCAN_COMPLETE:
        logger.info("[C2H], FW Scan Complete")
    elif id in (C2H_BT_INFO, C2H_BT_MP_INFO, C2H_MAILBOX_STATUS, C2H_WLAN_INFO):
        pass    # rtw_btcoex_*Notify unported: BT runtime out of scope
    elif id == C2H_IQK_FINISH:
        logger.info("IQK offload finish")   # c2h_iqk_offload, hal_com.c:1326-1335; FW IQK unported, no waiter
    elif id in (C2H_FW_CHNL_SWITCH_COMPLETE, C2H_BCN_EARLY_RPT):
        pass    # TDLS channel switch (rtw_tdls.c:985-990, hal_com.c:16548-16559): never on in monitor mode
    elif id == C2H_DEFEATURE_DBG:
        if plen < DEFEATURE_DBG_LEN:        # c2h_defeature_dbg_hdl, hal_com.c:1623-1640
            logger.warning("c2h_defeature_dbg_hdl len(%u) < %d", plen, DEFEATURE_DBG_LEN)
        else:
            for b in payload:
                logger.info("c2h_defeature_dbg_hdl: 0x%02X", b)
    else:
        if id == C2H_EXTEND:
            sub_id = payload[0]
        if not phydm_c2H_content_parsing(id, plen, payload):
            if id == C2H_EXTEND:
                logger.warning("c2h_handler: unknown C2H(0x%02x, 0x%02x)", id, sub_id)
            else:
                logger.warning("c2h_handler: unknown C2H(0x%02x)", id)
            return False
    return True


def rtw_hal_c2h_pkt_pre_hdl(buf: bytes) -> None:
    """hal_com.c:1249-1283. IDs rtw_hal_c2h_id_handle_directly (hal_intf.c:1403-1419) rejects go to the cmd thread's
    rtw_hal_c2h_pkt_hdl (hal_com.c:1285-1323); both end in rtw_hal_c2h_handler, so both run here."""
    if len(buf) > 256 or len(buf) < 3:  # rtw_hal_c2h_pkt_hdr_parse, hal_intf.c:1262-1279
        logger.error("rtw_hal_c2h_pkt_pre_hdl parse fail, len=:%u", len(buf))
        return
    id, seq, plen, payload = buf[0], buf[1], len(buf) - 2, buf[2:]
    # rtw_hal_c2h_handler, hal_intf.c:1392-1401
    if not c2h_handler_8812a(id, seq, plen, payload) and not c2h_handler(id, seq, plen, payload):
        logger.info("rtw_hal_c2h_pkt_pre_hdl: id=0x%02x, seq=%u, plen=%u, handle fail", id, seq, plen)


def _rnd8(x: int) -> int:
    return (x + 7) & ~7


def iter_frames(buf: bytes, is_mp_chip: bool) -> Iterator[Tuple[bytes, int]]:
    """recvbuf2recvframe (usb_ops_linux.c (hal):104): yields (frame, rssi_dbm) per NORMAL_RX MPDU, FCS stripped;
    C2H_PACKETs go to rtw_hal_c2h_pkt_pre_hdl. A crc/icv error or a malformed length ends the walk."""
    transfer_len = len(buf)
    off = 0
    while transfer_len >= RXDESC_SIZE:
        dw0, _, dw2, dw3 = struct.unpack_from("<IIII", buf, off)
        if dw0 & 0xC000:                            # crc_err | icv_err
            break
        pkt_len = dw0 & 0x3FFF
        drvinfo_sz = ((dw0 >> 16) & 0xF) * 8
        shift_sz = (dw0 >> 24) & 0x3
        pkt_offset = RXDESC_SIZE + drvinfo_sz + shift_sz + pkt_len
        if pkt_len <= 0 or pkt_offset > transfer_len:
            break
        phy_start = off + RXDESC_SIZE
        start = phy_start + drvinfo_sz + shift_sz
        if dw2 & 0x10000000:                        # C2H_PACKET, rtl8812a_rxdesc.c:46-49
            rtw_hal_c2h_pkt_pre_hdl(buf[start:start + pkt_len])
        elif pkt_len > FCS_LEN:
            if dw0 & (1 << 26) and drvinfo_sz >= 6:
                data_rate = dw3 & 0x7F
                if data_rate <= 3:
                    cck_agc_rpt = buf[phy_start + 5]
                    rssi = _cck_rssi_8821a((cck_agc_rpt & 0xE0) >> 5, cck_agc_rpt & 0x1F)
                else:
                    if is_mp_chip:                  # phydm_phystatus.c:1172-1175
                        val = buf[phy_start + 4] >> 1
                    else:
                        val = buf[phy_start + 4]
                    rssi = (val & 0x7F) - 110
            else:
                rssi = _RSSI_UNKNOWN
            yield buf[start:start + pkt_len - FCS_LEN], rssi
        pkt_offset = _rnd8(pkt_offset)
        off += pkt_offset
        transfer_len -= pkt_offset
