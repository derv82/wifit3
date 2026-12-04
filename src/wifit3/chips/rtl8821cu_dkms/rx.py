"""RTL8821CU (8821cu_dkms) RX path — bulk-IN buffer decode, vendor port.

[SRC] hal/rtl8821c/rtl8821c_rxdesc.c ``rtl8821c_query_rx_desc_status`` + the USB
``recvbuf2recvframe`` [SRC] os_dep/linux/usb_ops_linux.c. One bulk-IN transfer carries
several USB-aggregated RX packets, each:

    [ 24 B rx_pkt_desc ][ drvinfo_sz PHY-status ][ shift_sz pad ][ pkt_len MPDU ]

rounded up to an 8-byte boundary. The monitor RCR is 0x90000001 (RCR_APP_FCS = BIT31 set),
so the HW appends the 4-byte FCS; it is stripped here before the frame is yielded, so every
wifit3 driver delivers FCS-stripped frames (frame_end == MPDU_end).

The rx_pkt_desc dword layout is the HALMAC NIC format ([SRC] rtl8821c_rxdesc2attribute
rtl8821c_ops.c). RSSI comes from the PHY-status report, which on 8821C is the PHYDM Jaguar-2
``phy_sts_rpt_jgr2_type0/1`` — 8821C is PHYSTS_2ND_TYPE_IC, parsed by ``phydm_rx_physts_2nd_type``
([SRC] phydm_phystatus.c), NOT the Jaguar-1 ``phy_status_rpt_8812``. CCK vs OFDM is the report's
page nibble (byte 0), not the data rate. A C2H packet goes to ``c2h_pre_handler_rtl8821c``; a
crc/icv-error packet ends the walk.
"""
from __future__ import annotations

import logging
from typing import Iterator, NamedTuple, Tuple

logger = logging.getLogger(__name__)

RXDESC_SIZE = 24            # [SRC] rtw_recv.h RXDESC_SIZE (6 dwords)
FCS_LEN = 4                 # IEEE80211_FCS_LEN
_RSSI_UNKNOWN = 0

# enum _RX_PACKET_TYPE [SRC] rtw_recv.h:635-641
NORMAL_RX = 0
C2H_PACKET = 4


class RxDesc(NamedTuple):
    pkt_len: int            # MPDU length incl. the HW-appended FCS
    pkt_rpt_type: int       # NORMAL_RX or C2H_PACKET
    crc_err: bool
    icv_err: bool
    drvinfo_sz: int         # PHY-status size in bytes (desc nibble * 8)
    shift_sz: int
    physt: bool             # PHY-status present (drvinfo carries RSSI)
    data_rate: int          # DESC rate index (<= 3 => CCK)


def query_rx_desc(desc: bytes) -> RxDesc:
    """rtl8821c_rxdesc2attribute rtl8821c_ops.c:3425-3460. dword0: pkt_len[13:0], crc[14], icv[15],
    drvinfo_sz[19:16], shift[25:24], physt[26]; dword2: c2h[28]; dword3: rx_rate[6:0]."""
    dw0 = int.from_bytes(desc[0:4], "little")
    dw2 = int.from_bytes(desc[8:12], "little")
    dw3 = int.from_bytes(desc[12:16], "little")
    pkt_len = dw0 & 0x3FFF
    pkt_rpt_type = C2H_PACKET if (dw2 >> 28) & 1 else NORMAL_RX
    if pkt_rpt_type != NORMAL_RX:
        return RxDesc(pkt_len=pkt_len, pkt_rpt_type=pkt_rpt_type, crc_err=False, icv_err=False,
                      drvinfo_sz=0, shift_sz=0, physt=False, data_rate=0)
    return RxDesc(
        pkt_len=pkt_len,
        pkt_rpt_type=pkt_rpt_type,
        crc_err=bool((dw0 >> 14) & 1),
        icv_err=bool((dw0 >> 15) & 1),
        drvinfo_sz=((dw0 >> 16) & 0xF) * 8,
        shift_sz=(dw0 >> 24) & 0x3,
        physt=bool((dw0 >> 26) & 1),
        data_rate=dw3 & 0x7F,
    )


# CCK old-AGC LNA gain by 4-bit LNA index. [SRC] phydm_cck_rssi_8821c phydm_hal_api8821c.c:47-55.
# The card's default_rf_set picks the table: BTG (report_type 1) -> the 16-entry table_1; WLG/WLA
# (report_type 0) -> the 8-entry table_0 [SRC] phydm_cck_lna_bit_num_chk phydm.c:178-185. The rfe-
# 0x22 reference is BTG -> table_1. The LNA index is 4-bit for both; table_0 has 8 entries, and an
# index > 7 reads past it in the C and raises IndexError here.
_CCK_LNA_GAIN_TABLE_1 = (10, 6, 2, -2, -6, -10, -14, -17, -20, -24, -28, -31, -34, -37, -40, -44)
_CCK_LNA_GAIN_TABLE_0 = (22, 8, -6, -22, -31, -40, -46, -52)


def _cck_rssi(lna_idx: int, vga_idx: int, report_type: int) -> int:
    """CCK signal power (dBm) for the old-AGC path: LNA gain minus the 5-bit VGA back-off. The
    LNA-gain table is selected by cck_agc_report_type (1 -> BTG table_1, 0 -> table_0).
    [SRC] phydm_cck_rssi_8821c phydm_hal_api8821c.c:42-60."""
    table = _CCK_LNA_GAIN_TABLE_1 if report_type else _CCK_LNA_GAIN_TABLE_0
    return table[lna_idx] - 2 * vga_idx


def decode_rssi(phy_status: bytes, cck_new_agc: bool, cck_report_type: int = 1) -> int:
    """Per-frame RSSI (dBm) from the PHYDM Jaguar-2 PHY-status report. The page nibble (byte 0)
    picks the struct: page 0 = CCK (``phy_sts_rpt_jgr2_type0``), page 1/2 = OFDM/HT/VHT
    (``phy_sts_rpt_jgr2_type1/2``); page >= 3 parses nothing and keeps phydm_reset_phy_info's -110.
    [SRC] phydm_rx_physts_2nd_type phydm_phystatus.c:3075-3095, phydm_reset_phy_info :209.

    OFDM is per-path ``pwdb[0]`` (path A, byte 1) - 110. CCK with the new CCK-AGC latch
    (0xa9c[17]) is ``pwdb`` (byte 1) - 100; otherwise the old-AGC 4-bit LNA (byte 13[7:5] | byte
    14[7]) + 5-bit VGA (byte 13[4:0]). This 1T1R card reads ``cck_new_agc`` False, so CCK takes
    the LNA/VGA path."""
    if len(phy_status) < 2:
        return _RSSI_UNKNOWN
    page = phy_status[0] & 0xF
    if page == 0:
        if cck_new_agc:
            return phy_status[1] - 100
        if len(phy_status) < 15:
            return _RSSI_UNKNOWN
        b13, b14 = phy_status[13], phy_status[14]
        vga_idx = b13 & 0x1F
        lna_idx = ((b14 >> 7) << 3) | (b13 >> 5)        # 4-bit LNA = lna_h<<3 | lna_l
        return _cck_rssi(lna_idx, vga_idx, cck_report_type)
    if page == 1 or page == 2:
        return phy_status[1] - 110
    return -110


def _rnd8(x: int) -> int:
    return (x + 7) & ~7


# C2H IDs [SRC] hal_com_c2h.h:50-81, halmac_original_c2h_nic.h:21
CMD_ID_C2H_SND_TXBF = 0x02
C2H_FW_SCAN_COMPLETE = 0x07
C2H_IQK_FINISH = 0x11
C2H_MAC_HIDDEN_RPT = 0x19
C2H_MAC_HIDDEN_RPT_2 = 0x1A
C2H_BCN_EARLY_RPT = 0x1E
C2H_DEFEATURE_DBG = 0x22
MAC_HIDDEN_RPT_LEN = 8
MAC_HIDDEN_RPT_2_LEN = 5
DEFEATURE_DBG_LEN = 1

# 0xFF sub-command IDs [SRC] halmac_fw_offload_c2h_nic.h:18-64
C2H_SUB_CMD_ID_C2H_DBG = 0x00
C2H_SUB_CMD_ID_H2C_ACK_HDR = 0x01
C2H_SUB_CMD_ID_SCAN_STATUS_RPT = 0x03
C2H_SUB_CMD_ID_PSD_DATA = 0x04
C2H_SUB_CMD_ID_EFUSE_DATA = 0x05
C2H_SUB_CMD_ID_C2H_PKT_FTM_DBG = 0x07
C2H_SUB_CMD_ID_C2H_PKT_FTM_2_DBG = 0x08
C2H_SUB_CMD_ID_C2H_PKT_FTM_3_DBG = 0x09
C2H_SUB_CMD_ID_C2H_PKT_FTM_4_DBG = 0x0A
C2H_SUB_CMD_ID_FTMACKRPT_HDL_DBG = 0x0B
C2H_SUB_CMD_ID_FTMC2H_RPT = 0x0C
C2H_SUB_CMD_ID_DRVFTMC2H_RPT = 0x0D
C2H_SUB_CMD_ID_C2H_PKT_FTM_5_DBG = 0x0E
C2H_SUB_CMD_ID_CCX_RPT = 0x0F
C2H_SUB_CMD_ID_C2H_PKT_NAN_RPT = 0x10
C2H_SUB_CMD_ID_C2H_PKT_ATM_RPT = 0x11
C2H_SUB_CMD_ID_C2H_PKT_SCC_CSA_RPT = 0x1A
C2H_SUB_CMD_ID_C2H_PKT_FW_STATUS_NOTIFY = 0x1B
C2H_SUB_CMD_ID_C2H_PKT_FTMSESSION_END = 0x1C
C2H_SUB_CMD_ID_C2H_PKT_DETECT_THERMAL = 0x1D
C2H_SUB_CMD_ID_FW_FWCTRL_RPT = 0x1F
C2H_SUB_CMD_ID_SCAN_CH_NOTIFY = 0x22
C2H_SUB_CMD_ID_FW_TBTT_RPT = 0x23
C2H_SUB_CMD_ID_BCN_OFFLOAD = 0x24
C2H_SUB_CMD_ID_DPK_DATA = 0x25
C2H_SUB_CMD_ID_FW_DBG_MSG = 0xFF
C2H_DBG_HDR_LEN = 4                 # [SRC] halmac_fw_info.h:48-49
C2H_DBG_CONTENT_MAX_LENGTH = 228
HALMAC_RET_SUCCESS = 0x00           # [SRC] halmac_type.h:433,509
HALMAC_RET_C2H_NOT_HANDLED = 0x4C

# enum phydm_c2h_id [SRC] phydm_interface.h:56-68
PHYDM_C2H_DBG = 0
PHYDM_C2H_RA_RPT = 12
PHYDM_C2H_RA_PARA_RPT = 14
PHYDM_C2H_IQK_FINISH = 17
PHYDM_C2H_CLM_MONITOR = 0x2A
PHYDM_C2H_DBG_CODE = 0xFE
PHYDM_C2H_EXTEND = 0xFF


def get_c2h_dbg_88xx(buf: bytes, size: int) -> int:
    """halmac_common_88xx.c:779-840: print each FW debug message as "[RTKFW, SEQ=%d]: %s". next_msg
    and msg_len are u8 in the C and wrap the same way here."""
    content_len = buf[3]                                # C2H_HDR_GET_LEN
    if content_len > C2H_DBG_CONTENT_MAX_LENGTH:
        logger.error("[HALMAC][ERR]c2h size > max len!")
        return HALMAC_RET_C2H_NOT_HANDLED
    next_msg = 0
    for i in range(content_len):
        if buf[C2H_DBG_HDR_LEN + i] == ord("\n"):
            if buf[C2H_DBG_HDR_LEN + i + 1] in (0x00, 0xFF):
                next_msg = (C2H_DBG_HDR_LEN + i + 1) & 0xFF
                break
    msg_len = (next_msg - C2H_DBG_HDR_LEN) & 0xFF
    c2h_buf = buf[C2H_DBG_HDR_LEN:C2H_DBG_HDR_LEN + msg_len]
    seq_num = c2h_buf[0]
    logger.info("[HALMAC][RTKFW, SEQ=%d]: %s", seq_num,
                c2h_buf[1:msg_len - 1].split(b"\0", 1)[0].decode("latin-1"))
    while buf[next_msg] != 0:
        cur_msg = next_msg
        msg_len = (buf[cur_msg + 3] - 1) & 0xFF
        next_msg = (next_msg + C2H_DBG_HDR_LEN + msg_len) & 0xFF
        c2h_buf = buf[cur_msg + C2H_DBG_HDR_LEN:cur_msg + C2H_DBG_HDR_LEN + msg_len]
        seq_num = c2h_buf[0]
        logger.info("[HALMAC][RTKFW, SEQ=%d]: %s", seq_num,
                    c2h_buf[1:msg_len - 1].split(b"\0", 1)[0].decode("latin-1"))
    return HALMAC_RET_SUCCESS


def parse_c2h_pkt_88xx(buf: bytes, size: int) -> int:
    """halmac_common_88xx.c:727-776, reached through get_c2h_info_88xx (:709-724) whose
    GET_RX_DESC_C2H check is always 1 here. H2C-ack, scan, PSD, EFUSE and DPK data feed halmac
    offload commands wifit3 never sends; each C handler drops them on its seq/proc_status check."""
    c2h_pkt = buf[RXDESC_SIZE:]
    c2h_size = size - RXDESC_SIZE
    cmd_id = c2h_pkt[0]
    if cmd_id != 0xFF:
        return HALMAC_RET_C2H_NOT_HANDLED
    sub_cmd_id = c2h_pkt[2]
    if sub_cmd_id == C2H_SUB_CMD_ID_C2H_DBG:
        return get_c2h_dbg_88xx(c2h_pkt, c2h_size)
    if sub_cmd_id in (C2H_SUB_CMD_ID_H2C_ACK_HDR, C2H_SUB_CMD_ID_SCAN_STATUS_RPT,
                      C2H_SUB_CMD_ID_PSD_DATA, C2H_SUB_CMD_ID_EFUSE_DATA,
                      C2H_SUB_CMD_ID_SCAN_CH_NOTIFY, C2H_SUB_CMD_ID_DPK_DATA):
        return HALMAC_RET_SUCCESS
    logger.warning("[HALMAC][WARN]Sub cmd id!!")
    return HALMAC_RET_C2H_NOT_HANDLED


def rtw_halmac_c2h_handle(c2h: bytes, size: int) -> int:
    """hal_halmac.c:4178-4238 with RTW_HALMAC_FILTER_DRV_C2H (:32)."""
    c2h_data = c2h[RXDESC_SIZE:]
    sub = c2h_data[2]
    if sub in (C2H_SUB_CMD_ID_C2H_PKT_FTM_DBG, C2H_SUB_CMD_ID_C2H_PKT_FTM_2_DBG,
               C2H_SUB_CMD_ID_C2H_PKT_FTM_3_DBG, C2H_SUB_CMD_ID_C2H_PKT_FTM_4_DBG,
               C2H_SUB_CMD_ID_FTMACKRPT_HDL_DBG, C2H_SUB_CMD_ID_FTMC2H_RPT,
               C2H_SUB_CMD_ID_DRVFTMC2H_RPT, C2H_SUB_CMD_ID_C2H_PKT_FTM_5_DBG,
               C2H_SUB_CMD_ID_CCX_RPT, C2H_SUB_CMD_ID_C2H_PKT_NAN_RPT,
               C2H_SUB_CMD_ID_C2H_PKT_ATM_RPT, C2H_SUB_CMD_ID_C2H_PKT_SCC_CSA_RPT,
               C2H_SUB_CMD_ID_C2H_PKT_FW_STATUS_NOTIFY, C2H_SUB_CMD_ID_C2H_PKT_FTMSESSION_END,
               C2H_SUB_CMD_ID_C2H_PKT_DETECT_THERMAL, C2H_SUB_CMD_ID_FW_FWCTRL_RPT,
               C2H_SUB_CMD_ID_SCAN_CH_NOTIFY, C2H_SUB_CMD_ID_FW_TBTT_RPT,
               C2H_SUB_CMD_ID_BCN_OFFLOAD, C2H_SUB_CMD_ID_FW_DBG_MSG):
        logger.info("rtw_halmac_c2h_handle: unhandled C2H, id=0xFF subid=0x%x len=%u",
                    sub, c2h_data[3])
        logger.info("C2H: %s", c2h_data[:size - RXDESC_SIZE].hex(" "))
        return 0
    status = parse_c2h_pkt_88xx(c2h, size)
    if status != HALMAC_RET_SUCCESS:
        logger.error("[HALMAC][ERR]Parse c2h pkt")
        return -1
    return 0


def phydm_c2H_content_parsing(c2h_cmd_id: int, c2h_cmd_len: int, tmp_buf: bytes) -> bool:
    """phydm_interface.c:1004-1077. The FW trace handlers print only under PHYDM_DBG
    DBG_FW_TRACE (debug_components 0); RA reports feed RA (none); CLM reports feed CLM_FW_MNTR."""
    if c2h_cmd_len > 12 or c2h_cmd_len == 0:
        logger.debug("[Warning] Error C2H ID=%d, len=%d", c2h_cmd_id, c2h_cmd_len)
        return False
    return c2h_cmd_id in (PHYDM_C2H_DBG, PHYDM_C2H_RA_RPT, PHYDM_C2H_RA_PARA_RPT,
                          PHYDM_C2H_IQK_FINISH, PHYDM_C2H_CLM_MONITOR, PHYDM_C2H_DBG_CODE,
                          PHYDM_C2H_EXTEND)


def c2h_handler(id: int, seq: int, plen: int, payload: bytes) -> None:
    """hal_intf.c:1284-1389, CONFIG_RTW_MAC_HIDDEN_RPT on, BT_COEXIST/TDLS/MCC/CUSTOMER_STR/LPS_ACK
    off. IQK_FINISH completes iqk_sctx, which no monitor tune waits on. The FW sends MAC_HIDDEN_RPT
    only when asked through REG_C2HEVT_MSG_NORMAL (hal_com.c:1575; bringup.read_mac_hidden_rpt)."""
    if id == C2H_FW_SCAN_COMPLETE:
        logger.debug("[C2H], FW Scan Complete")
    elif id == C2H_IQK_FINISH:
        pass
    elif id == C2H_BCN_EARLY_RPT:
        pass
    elif id == C2H_MAC_HIDDEN_RPT:
        if plen < MAC_HIDDEN_RPT_LEN:
            logger.warning("c2h_mac_hidden_rpt_hdl len(%u) < %d", plen, MAC_HIDDEN_RPT_LEN)
    elif id == C2H_MAC_HIDDEN_RPT_2:
        if plen < MAC_HIDDEN_RPT_2_LEN:
            logger.warning("c2h_mac_hidden_rpt_2_hdl len(%u) < %d", plen, MAC_HIDDEN_RPT_2_LEN)
    elif id == C2H_DEFEATURE_DBG:
        if plen < DEFEATURE_DBG_LEN:
            logger.warning("c2h_defeature_dbg_hdl len(%u) < %d", plen, DEFEATURE_DBG_LEN)
        else:
            for i in range(plen):
                logger.info("c2h_defeature_dbg_hdl: 0x%02X", payload[i])
    elif not phydm_c2H_content_parsing(id, plen, payload):
        logger.warning("c2h_handler: unknown C2H(0x%02x)", id)


def c2h_handler_rtl8821c(pbuf: bytes, length: int) -> None:
    """rtl8821c_cmd.c:371-442. c2h_ccx_rpt's rtw_ack_tx_done only completes a waiter armed by
    dump_mgntframe_and_wait_ack_timeout (rtw_mlme_ext.c:7869); monitor inject arms none."""
    desc_size = RXDESC_SIZE
    if length < desc_size:
        logger.debug("c2h_handler_rtl8821c: [ERROR] c2h length(%d) is smaller than RXDESC_SIZE(%d)!!",
                     length, desc_size)
        return
    c2h_id = pbuf[desc_size]
    c2h_sn = pbuf[desc_size + 1]
    c2h_len = length - desc_size - 2
    if c2h_len < 0:
        logger.error("c2h_handler_rtl8821c: [ERROR] C2H_ID(%02x) C2H_SN(%d) warn c2h_len :%d (length:%d)",
                     c2h_id, c2h_sn, c2h_len, length)
        return
    if c2h_id == CMD_ID_C2H_SND_TXBF:
        pass
    elif c2h_id == 0xFF:
        c2h_sub_cmd_id = pbuf[desc_size + 2]
        if c2h_sub_cmd_id == C2H_SUB_CMD_ID_CCX_RPT:
            logger.debug("rtw_ack_tx_done ack_tx not set")
        elif c2h_sub_cmd_id == C2H_SUB_CMD_ID_FW_TBTT_RPT:
            pass                                        # c2h_tbtt_rpt prints only under DBG_FW_TBTT_RPT
        elif rtw_halmac_c2h_handle(pbuf, length) == -1:
            logger.error("c2h_handler_rtl8821c C2H, ID=%d, SubID=%d seq=%d len=%d ,HALMAC not to handle",
                         c2h_id, c2h_sub_cmd_id, c2h_sn, length)
    else:
        c2h_handler(c2h_id, c2h_sn, c2h_len & 0xFF, pbuf[desc_size + 2:])


def c2h_pre_handler_rtl8821c(pbuf: bytes, length: int) -> None:
    """rtl8821c_cmd.c:476-497. Both arms end in c2h_handler_rtl8821c: directly, or via
    rtw_c2h_packet_wk_cmd's cmd thread (rtw_cmd.c:5370 -> hal_com.c:1288); here always inline."""
    if length <= 0 or not pbuf:
        return
    c2h_handler_rtl8821c(pbuf, length & 0xFFFF)


def iter_frames(buf: bytes, cck_new_agc: bool = False,
                cck_report_type: int = 1) -> Iterator[Tuple[bytes, int]]:
    """recvbuf2recvframe rtl8821cu_recv.c:62-166 — walk the aggregated bulk-IN buffer, yielding
    (frame, rssi_dbm) for each NORMAL_RX MPDU, FCS stripped. A crc/icv error or a malformed length
    ends the walk; a C2H packet goes to c2h_pre_handler_rtl8821c with the rest of the buffer. The
    PHY-status passed to ``decode_rssi`` is the ``drvinfo_sz`` block right after the desc."""
    transfer_len = len(buf)
    off = 0
    while transfer_len >= RXDESC_SIZE:
        d = query_rx_desc(buf[off:off + RXDESC_SIZE])
        if d.crc_err or d.icv_err:
            break
        pkt_offset = RXDESC_SIZE + d.drvinfo_sz + d.shift_sz + d.pkt_len
        if d.pkt_len <= 0 or pkt_offset > transfer_len:
            break
        if d.pkt_rpt_type == C2H_PACKET:
            c2h_pre_handler_rtl8821c(buf[off:], transfer_len)
        else:
            phystart = off + RXDESC_SIZE
            start = phystart + d.drvinfo_sz + d.shift_sz
            frame = buf[start:start + d.pkt_len]
            if len(frame) > FCS_LEN:
                rssi = (decode_rssi(buf[phystart:phystart + d.drvinfo_sz], cck_new_agc,
                                    cck_report_type) if d.physt else _RSSI_UNKNOWN)
                yield frame[:-FCS_LEN], rssi
        pkt_offset = _rnd8(pkt_offset)
        off += pkt_offset
        transfer_len -= pkt_offset
