"""RTL8822BU firmware — blob loader + WLAN_FW header parse.

The morrownr DKMS driver compiles its firmware in as ``array_mp_8822b_fw_nic``
(v30.20, 161240 B). That blob — NOT the linux-firmware rtw88 one (161176 B, a
different version) — is what the cold captures download, so it is the wire ground
truth and is shipped verbatim in ``assets/rtl8822bu_fw.bin``. The HALMAC iDDMA
download (the register + bulk-OUT sequence that streams it into MCU IMEM/DMEM) is
wired at the firmware-download milestone; the gate then byte-verifies this blob
against the recorded bulk-OUT packets.

[SRC] hal/rtl8822b/hal8822b_fw.c:13389 (array), halmac_fw_88xx.c:115/234 (download),
      halmac_fw_info.h:22-40 (header layout).
"""
from __future__ import annotations

import struct
import time
from dataclasses import dataclass
from pathlib import Path

import usb.core

from .constants import (
    BIT_DDMACH0_CHKSUM_CONT,
    BIT_DDMACH0_CHKSUM_EN,
    BIT_DDMACH0_CHKSUM_STS,
    BIT_DDMACH0_OWN,
    BIT_DDMACH0_RESET_CHKSUM_STS,
    BIT_DMEM_CHKSUM_OK,
    BIT_DMEM_DW_OK,
    BIT_FW_DW_RDY,
    BIT_HCI_TXDMA_EN,
    BIT_IMEM_CHKSUM_OK,
    BIT_IMEM_DW_OK,
    BIT_MASK_BCN_HEAD_1_V1,
    BIT_MASK_DDMACH0_DLEN,
    BIT_TXDMA_EN,
    C2H_DBG,
    C2H_MAC_HIDDEN_RPT,
    DESC_RATE1M,
    DLFW_RESTORE_REG_NUM,
    DLFW_USB_PKT_SIZE,
    EX_MESSAGE_BOX_SIZE,
    FIFO_DUMP_DATA_BASE,
    FIFO_TX_START_PG,
    FW_BLOB_SIZE,
    GENINFO_EXT_PA,
    GENINFO_MP_MODE,
    GENINFO_REG_CLASS,
    GENINFO_REG_CMD_ID,
    H2C_CATEGORY,
    H2C_CMD_ID,
    H2C_PKT_HDR_SIZE,
    H2C_PKT_SIZE,
    HALMAC_DMA_MAPPING_HIGH,
    HALMAC_RF_1T1R,
    HALMAC_RF_1T2R,
    HALMAC_RF_2T2R,
    HALMAC_RF_2T2R_GREEN,
    HALMAC_RF_2T3R,
    HALMAC_RF_2T4R,
    HALMAC_RF_3T3R,
    HALMAC_RF_3T4R,
    HALMAC_RF_4T4R,
    HALMAC_RF_MAX_TYPE,
    HALMC_DDMA_POLLING_COUNT,
    ILLEGAL_KEY_GROUP,
    LTECOEX_ACCESS_CTRL,
    LTECOEX_REG_OFFSET_DL,
    MAC_HIDDEN_RPT_2_LEN,
    MAC_HIDDEN_RPT_LEN,
    MAX_H2C_BOX_NUMS,
    MCUFW_CTRL_FW_EXIST,
    MCUFW_CTRL_IDMEM_CHKSUM,
    MESSAGE_BOX_SIZE,
    OCPBASE_DMEM_88XX,
    OCPBASE_TXBUF_88XX,
    OFFSET_SZ,
    PACKET_OFFSET_SZ,
    RATEID_IDX_B,
    REG_BCN_CTRL,
    REG_C2HEVT_MSG_NORMAL,
    REG_CPU_DMEM_CON,
    REG_CR,
    REG_DDMA_CH0CTRL,
    REG_DDMA_CH0DA,
    REG_DDMA_CH0SA,
    REG_FIFOPAGE_CTRL_2,
    REG_FIFOPAGE_INFO_1,
    REG_FW_DBG7,
    REG_FWHW_TXQ_CTRL,
    REG_H2C_PKT_READADDR,
    REG_H2C_PKT_WRITEADDR,
    REG_H2CQ_CSR,
    REG_HMEBOX0,
    REG_HMEBOX_E0,
    REG_HMETFR,
    REG_LTECOEX_READ_DATA,
    REG_LTECOEX_WRITE_DATA,
    REG_MCUFW_CTRL,
    REG_PKTBUF_DBG_CTRL,
    REG_RCR,
    REG_RQPN_CTRL_2,
    REG_RSV_CTRL,
    REG_SYS_CLK_CTRL,
    REG_SYS_FUNC_EN,
    REG_TXDMA_PQ_MAP,
    REG_TXDMA_STATUS,
    REG_TXPKT_EMPTY,
    RF_1T1R,
    RF_1T2R,
    RF_2T2R,
    RF_2T3R,
    RF_2T4R,
    RF_3T3R,
    RF_3T4R,
    RF_4T4R,
    RF_TYPE_MAX,
    RSVD_PG_BOUNDARY_FWDL,
    RTW_DEFAULT_MGMT_MACID,
    SUB_CMD_ID_GENERAL_INFO,
    SUB_CMD_ID_PHYDM_INFO,
    TX_DESC_SIZE_88XX,
    TX_PAGE_SIZE_SHIFT,
    TXDESC_OFFSET,
    TXDESC_QSEL_BEACON,
    TXDESC_QSEL_H2C_CMD,
    TXDESC_SIZE,
    WLAN_FW_HDR_CHKSUM_SIZE,
    WLAN_FW_HDR_DMEM_ADDR,
    WLAN_FW_HDR_DMEM_SIZE,
    WLAN_FW_HDR_EMEM_ADDR,
    WLAN_FW_HDR_EMEM_SIZE,
    WLAN_FW_HDR_IMEM_ADDR,
    WLAN_FW_HDR_IMEM_SIZE,
    WLAN_FW_HDR_MEM_USAGE,
    WLAN_FW_HDR_SIZE,
)
from .chipid import rtw_hal_get_trx_path
from .transport import rtw_halmac_usb_get_bulkout_id, rtw_usb_bulk_size_boundary

_FW_PATH = Path(__file__).with_name("assets") / "rtl8822bu_fw.bin"


@dataclass
class FwHeader:
    """Parsed WLAN_FW header. Sizes here already include the 8-byte per-segment
    checksum the downloader appends, matching start_dlfw_88xx's arithmetic."""
    dmem_addr: int
    dmem_size: int          # raw dmem + checksum
    imem_addr: int
    imem_size: int          # raw imem + checksum
    emem_addr: int
    emem_size: int          # raw emem + checksum, or 0 when absent


def load_firmware_blob() -> bytes:
    """The 161240-byte morrownr 8822b NIC firmware (wire ground truth)."""
    blob = _FW_PATH.read_bytes()
    if len(blob) != FW_BLOB_SIZE:
        raise ValueError(f"RTL8822BU FW blob is {len(blob)} B, expected {FW_BLOB_SIZE}")
    return blob


def parse_fw_header(blob: bytes) -> FwHeader:
    """chk_fw_size_88xx + the start_dlfw_88xx header decode [SRC] halmac_fw_88xx.c:319-352,246-257.
    The MEM_USAGE BIT(4) gates emem; each present segment carries an extra 8-byte checksum. The
    high bit of each address is a flag the downloader masks off."""
    def le32(off: int) -> int:
        return struct.unpack_from("<I", blob, off)[0]

    if len(blob) < WLAN_FW_HDR_SIZE:
        raise RuntimeError("RTL8822BU: FW size error (HALMAC_RET_FW_SIZE_ERR)")

    dmem_size = le32(WLAN_FW_HDR_DMEM_SIZE) + WLAN_FW_HDR_CHKSUM_SIZE
    imem_size = le32(WLAN_FW_HDR_IMEM_SIZE) + WLAN_FW_HDR_CHKSUM_SIZE
    emem_size = 0
    if blob[WLAN_FW_HDR_MEM_USAGE] & (1 << 4):
        emem_size = le32(WLAN_FW_HDR_EMEM_SIZE) + WLAN_FW_HDR_CHKSUM_SIZE

    real = WLAN_FW_HDR_SIZE + dmem_size + imem_size + emem_size
    if real != len(blob):
        raise RuntimeError(f"RTL8822BU: FW size {len(blob)} != real size {real} (HALMAC_RET_FW_SIZE_ERR)")

    return FwHeader(
        dmem_addr=le32(WLAN_FW_HDR_DMEM_ADDR) & ~(1 << 31),
        dmem_size=dmem_size,
        imem_addr=le32(WLAN_FW_HDR_IMEM_ADDR) & ~(1 << 31),
        imem_size=imem_size,
        emem_addr=le32(WLAN_FW_HDR_EMEM_ADDR) & ~(1 << 31),
        emem_size=emem_size,
    )


# --- PLTFM_SEND_RSVD_PAGE / PLTFM_SEND_H2C_PKT [SRC] rtl8822bu_halmac.c:127-313 ---------------------
def _set_le32_bits(buf: bytearray, byte_off: int, shift: int, nbits: int, value: int) -> None:
    w = struct.unpack_from("<I", buf, byte_off)[0]
    mask = ((1 << nbits) - 1) << shift
    struct.pack_into("<I", buf, byte_off, (w & ~mask) | ((value << shift) & mask))


def _rtl8822b_cal_txdesc_chksum(ptxdesc: bytearray) -> None:
    """fill_txdesc_check_sum_8822b [SRC] halmac_common_8822b.c:129-156: XOR-16 over the first 32 bytes."""
    _set_le32_bits(ptxdesc, 0x1C, 0, 16, 0x0000)            # TXDESC_CHECKSUM
    chksum = 0
    for i in range(16):
        chksum ^= struct.unpack_from("<H", ptxdesc, 2 * i)[0]
    _set_le32_bits(ptxdesc, 0x1C, 0, 16, chksum)


def _usb_write_data_not_xmitframe(t, pBuf: bytes, qsel: int) -> bool:
    """usb_write_data_not_xmitframe [SRC] rtl8822bu_halmac.c:127-197, usb_write_port_not_xmitframe :57-125."""
    desclen = TX_DESC_SIZE_88XX
    size = len(pBuf)
    length = desclen + size
    add_pkt_offset = 0

    if qsel == TXDESC_QSEL_BEACON:
        if length % t.UsbBulkOutSize == 0:
            add_pkt_offset = 1
        if add_pkt_offset == 1:
            length = length + PACKET_OFFSET_SZ
        buf = bytearray(length)
        if add_pkt_offset == 1:
            buf[desclen + PACKET_OFFSET_SZ:] = pBuf
        else:
            buf[desclen:] = pBuf
        _set_le32_bits(buf, 0x00, 0, 16, size)                       # TXPKTSIZE
        if add_pkt_offset == 1:
            _set_le32_bits(buf, 0x00, 16, 8, desclen + PACKET_OFFSET_SZ)   # OFFSET
            _set_le32_bits(buf, 0x04, 24, 5, 1)                            # PKT_OFFSET
        else:
            _set_le32_bits(buf, 0x00, 16, 8, desclen)                      # OFFSET
    elif qsel == TXDESC_QSEL_H2C_CMD:
        buf = bytearray(length)
        buf[desclen:] = pBuf
        _set_le32_bits(buf, 0x00, 0, 16, size)                       # TXPKTSIZE
    else:
        return False

    _set_le32_bits(buf, 0x04, 8, 5, qsel)                            # QSEL
    _rtl8822b_cal_txdesc_chksum(buf)

    addr = rtw_halmac_usb_get_bulkout_id(t, buf)
    try:
        t.bulk_out(addr, bytes(buf))
    except usb.core.USBError:
        return False
    return True


def _usb_write_data_rsvd_page_normal(t, pBuf: bytes) -> bool:
    """usb_write_data_rsvd_page_normal [SRC] rtl8822bu_halmac.c:199-237: a zeroed MGNT_FRAMETAG cmd frame
    (rtw_xmit.c:3660-3692, 3880-3897) with update_mgntframe_attrib (rtw_mlme_ext.c:7710-7785) and qsel BEACON,
    through dump_mgntframe -> rtw_hal_mgnt_xmit -> rtw_dump_xframe (rtl8822bu_xmit.c:373-457) -> update_txdesc
    (:35-305). The C's MAX_CMDBUF_SZ (5120) guard is unreachable for a <= 4097-byte FW chunk."""
    sz = len(pBuf)
    pmem = bytearray(TXDESC_OFFSET) + pBuf

    # update_mgntframe_attrib_addr (rtw_mlme_ext.c:7787-7812): ra = addr1. rtw_get_stainfo maps any multicast ra
    # to the bcmc sta (bf g_id 63, rtw_sta_mgt.c:1012), the only sta before hal_init; a unicast ra finds none.
    ra = pmem[TXDESC_OFFSET + 4:TXDESC_OFFSET + 10]
    bmcst = ra[0] & 1
    txbf_g_id = 63 if bmcst else 0
    # tx_rate is init_mlme_ext_priv's CCK 1M (rtw_mlme_ext.c:1362-1365, rtw_channel 1, 11B in the wireless mode):
    # raid = rtw_get_mgntframe_raid(WIRELESS_11B) (hal_com.c:2078-2091), DATARATE = MRateToHwRate(MGN_1M).
    raid = RATEID_IDX_B
    pkt_offset = 1                                                    # rtw_init_xmitframe, rtw_xmit.c:3897

    pull = 0
    ptxdesc = 0
    if not rtw_usb_bulk_size_boundary(t, TXDESC_SIZE + sz):
        ptxdesc = PACKET_OFFSET_SZ
        pull = 1

    d = bytearray(TXDESC_SIZE)
    _set_le32_bits(d, 0x00, 26, 1, 1)                                 # LS
    _set_le32_bits(d, 0x00, 0, 16, sz)                                # TXPKTSIZE
    _set_le32_bits(d, 0x00, 16, 8, TXDESC_SIZE + OFFSET_SZ)           # OFFSET
    if bmcst:
        _set_le32_bits(d, 0x00, 24, 1, 1)                             # BMC
    if pull and pkt_offset > 0:
        pkt_offset = pkt_offset - 1
    if pkt_offset > 0:
        _set_le32_bits(d, 0x04, 24, 5, pkt_offset)                    # PKT_OFFSET
    _set_le32_bits(d, 0x04, 0, 7, RTW_DEFAULT_MGMT_MACID)             # MACID
    _set_le32_bits(d, 0x04, 16, 5, raid)                              # RATE_ID
    _set_le32_bits(d, 0x04, 8, 5, TXDESC_QSEL_BEACON)                 # QSEL
    # !qos_en; HW_SSN_SEL (hw_ssn_seq_no) and EN_HWEXSEQ are 0
    _set_le32_bits(d, 0x00, 31, 1, 1)                                 # DISQSELSEQ
    _set_le32_bits(d, 0x20, 15, 1, 1)                                 # EN_HWSEQ
    # MGNT_FRAMETAG; MBSSID is 0; retry_ctrl is TRUE
    _set_le32_bits(d, 0x0C, 8, 1, 1)                                  # USE_RATE
    _set_le32_bits(d, 0x10, 0, 7, DESC_RATE1M)                        # DATARATE
    _set_le32_bits(d, 0x10, 17, 1, 1)                                 # RTY_LMT_EN
    _set_le32_bits(d, 0x10, 18, 6, 6)                                 # RTS_DATA_RTY_LMT
    # rtl8822b_fill_txdesc_mgnt_bf: subtype 0 is no NDPA / BF report poll. rtl8822b_fill_txdesc_bf: P_AID and
    # MU_DATARATE (INIDATA_RATE) are 0.
    _set_le32_bits(d, 0x08, 24, 6, txbf_g_id)                         # G_ID
    _set_le32_bits(d, 0x18, 0, 12, 0x01)                              # SW_DEFINE (DriverFixedRate)
    # PORT_ID, MULTIPLE_PORT: hw_port 0
    _rtl8822b_cal_txdesc_chksum(d)
    pmem[ptxdesc:ptxdesc + TXDESC_SIZE] = d

    mem_addr = 0
    if pull:
        mem_addr += PACKET_OFFSET_SZ
        w_sz = sz + TXDESC_SIZE
    else:
        w_sz = sz + TXDESC_SIZE + PACKET_OFFSET_SZ
    buf = bytes(pmem[mem_addr:mem_addr + w_sz])
    t.usb_write_port(rtw_halmac_usb_get_bulkout_id(t, buf), buf)
    return True


def _usb_write_data_h2c_normal(t, pBuf: bytes) -> bool:
    """usb_write_data_h2c_normal [SRC] rtl8822bu_halmac.c:239-278 -> rtw_dump_xframe -> update_txdesc_h2c_pkt
    (rtl8822bu_xmit.c:23-33,409-411)."""
    sz = len(pBuf)
    ptxdesc = bytearray(TXDESC_SIZE)
    _set_le32_bits(ptxdesc, 0x00, 0, 16, sz)                          # TXPKTSIZE
    _set_le32_bits(ptxdesc, 0x04, 8, 5, TXDESC_QSEL_H2C_CMD)          # QSEL
    _rtl8822b_cal_txdesc_chksum(ptxdesc)
    buf = bytes(ptxdesc) + pBuf
    t.usb_write_port(rtw_halmac_usb_get_bulkout_id(t, buf), buf)
    return True


def _usb_write_data_rsvd_page(t, pBuf: bytes) -> bool:
    """usb_write_data_rsvd_page [SRC] rtl8822bu_halmac.c:281-296"""
    if t.not_xmitframe_fw_dl:
        return _usb_write_data_not_xmitframe(t, pBuf, TXDESC_QSEL_BEACON)
    return _usb_write_data_rsvd_page_normal(t, pBuf)


def _usb_write_data_h2c(t, pBuf: bytes) -> bool:
    """usb_write_data_h2c [SRC] rtl8822bu_halmac.c:298-313"""
    if t.not_xmitframe_fw_dl:
        return _usb_write_data_not_xmitframe(t, pBuf, TXDESC_QSEL_H2C_CMD)
    return _usb_write_data_h2c_normal(t, pBuf)


# --- HALMAC download_firmware_88xx (the register + bulk sequence) -------------
def _txfifo_is_empty(t) -> bool:
    """txfifo_is_empty_88xx(chk_num=10) [SRC] halmac_common_88xx.c:3270-3292 — 10 checks of
    REG_TXPKT_EMPTY == 0xFF and +1 bits[2:1] == 0x06."""
    for _ in range(10):
        if t.read8(REG_TXPKT_EMPTY) != 0xFF:
            return False
        if (t.read8(REG_TXPKT_EMPTY + 1) & 0x06) != 0x06:
            return False
    return True


def _txfifo_wait_empty(t, timeout: int) -> bool:
    """rtw_halmac_txfifo_wait_empty [SRC] hal_halmac.c:3802-3854 (CONFIG_RTW_DEBUG=y, Makefile:163);
    ``timeout`` in ms."""
    start_time = time.monotonic()
    while True:
        empty = _txfifo_is_empty(t)
        if empty:
            break
        if timeout:
            pass_time = (time.monotonic() - start_time) * 1000
            if pass_time > timeout:
                break
        if t.surprise_removed:                     # RTW_CANNOT_IO
            break
        time.sleep(0.002)

    if not empty:
        dbg_reg = [0x210, 0x230, 0x234, 0x238, 0x23C, 0x240, 0x418, 0x10FC, 0x10F8, 0x11F4, 0x11F8]
        if not t.surprise_removed:
            for reg in dbg_reg:
                t.read32(reg)
        return False
    return True


def _mac_reg_dump(t) -> None:
    """mac_reg_dump [SRC] core/rtw_debug.c:306-341 (CONFIG_RTL8822B); the C only prints the values."""
    for i in range(0x0, 0x800, 4):
        t.read32(i)
    for i in range(0x1000, 0x1800, 4):
        t.read32(i)


def _debug_dlfw_fail(t) -> None:
    """_debug_dlfw_fail [SRC] hal_halmac.c:3163-3228; the C only prints the values."""
    t.read16(0x80)
    t.read32(0x10F8)
    for _ in range(5):
        t.read32(0x10FC)

    t.write8(0x3A, 0x28)
    t.read8(0x3A)
    t.write8(0xF6, 0x1)
    t.read8(0xF6)
    for _ in range(5):
        t.read32(0xC0)

    _mac_reg_dump(t)

    time.sleep(10)
    t.read16(0x80)


def _ltecoex_read(t, offset: int) -> int:
    """ltecoex_reg_read_88xx [SRC] halmac_common_88xx.c:3337-3357 — indirect LTE-coex read; the
    50 us retry delay is sub-ms."""
    cnt = 10000
    while (t.read8(LTECOEX_ACCESS_CTRL + 3) & (1 << 5)) == 0:
        if cnt == 0:
            raise RuntimeError("RTL8822BU: lte ready(R) (HALMAC_RET_LTECOEX_READY_FAIL)")
        cnt -= 1
    t.write32(LTECOEX_ACCESS_CTRL, 0x800F0000 | offset)
    return t.read32(REG_LTECOEX_READ_DATA)


def _ltecoex_write(t, offset: int, value: int) -> None:
    """ltecoex_reg_write_88xx [SRC] halmac_common_88xx.c:3368-3388; the 50 us retry delay is sub-ms."""
    cnt = 10000
    while (t.read8(LTECOEX_ACCESS_CTRL + 3) & (1 << 5)) == 0:
        if cnt == 0:
            raise RuntimeError("RTL8822BU: lte ready(W) (HALMAC_RET_LTECOEX_READY_FAIL)")
        cnt -= 1
    t.write32(REG_LTECOEX_WRITE_DATA, value)
    t.write32(LTECOEX_ACCESS_CTRL, 0xC00F0000 | offset)


def _wlan_cpu_en(t, enable: bool) -> None:
    """wlan_cpu_en_88xx [SRC] halmac_fw_88xx.c:354 — gate the WLAN CPU + its IO interface."""
    if enable:
        t.write8(REG_RSV_CTRL + 1, t.read8(REG_RSV_CTRL + 1) | (1 << 0))
        t.write8(REG_SYS_FUNC_EN + 1, t.read8(REG_SYS_FUNC_EN + 1) | (1 << 2))
    else:
        t.write8(REG_SYS_FUNC_EN + 1, t.read8(REG_SYS_FUNC_EN + 1) & ~(1 << 2))
        t.write8(REG_RSV_CTRL + 1, t.read8(REG_RSV_CTRL + 1) & ~(1 << 0))


def _pltfm_reset(t) -> None:
    """pltfm_reset_88xx [SRC] halmac_fw_88xx.c:384 — DMEM reset + the 8822b clock-sync toggle."""
    t.write8(REG_CPU_DMEM_CON + 2, t.read8(REG_CPU_DMEM_CON + 2) & ~(1 << 0))
    t.write8(REG_SYS_CLK_CTRL + 1, t.read8(REG_SYS_CLK_CTRL + 1) & ~(1 << 6))
    t.write8(REG_CPU_DMEM_CON + 2, t.read8(REG_CPU_DMEM_CON + 2) | (1 << 0))
    t.write8(REG_SYS_CLK_CTRL + 1, t.read8(REG_SYS_CLK_CTRL + 1) | (1 << 6))


def _dl_rsvd_page(t, pg_addr: int, buf: bytes, rsvd_boundary: int = RSVD_PG_BOUNDARY_FWDL) -> None:
    """dl_rsvd_page_88xx [SRC] halmac_common_88xx.c:313-373 — bracket PLTFM_SEND_RSVD_PAGE with the
    FIFOPAGE/CR/TXQ save+set, then poll bcn-valid; the restore (DL_RSVD_PG_END) runs on failure too."""
    status = None
    pg_addr &= BIT_MASK_BCN_HEAD_1_V1
    t.write16(REG_FIFOPAGE_CTRL_2, pg_addr | (1 << 15))
    cr1 = t.read8(REG_CR + 1)
    t.write8(REG_CR + 1, cr1 | (1 << 0))
    txq2 = t.read8(REG_FWHW_TXQ_CTRL + 2)
    t.write8(REG_FWHW_TXQ_CTRL + 2, txq2 & ~(1 << 6))

    if not _usb_write_data_rsvd_page(t, buf):
        status = RuntimeError("RTL8822BU: send rvsd pg(pltfm) (HALMAC_RET_DL_RSVD_PAGE_FAIL)")
    else:
        cnt = 1000                                 # the 10 us retry delay is sub-ms
        while not (t.read8(REG_FIFOPAGE_CTRL_2 + 1) & (1 << 7)):
            cnt -= 1
            if cnt == 0:
                status = RuntimeError("RTL8822BU: bcn valid (HALMAC_RET_POLLING_BCN_VALID_FAIL)")
                break

    t.write16(REG_FIFOPAGE_CTRL_2, (rsvd_boundary & BIT_MASK_BCN_HEAD_1_V1) | (1 << 15))
    t.write8(REG_FWHW_TXQ_CTRL + 2, txq2)
    t.write8(REG_CR + 1, cr1)
    if status is not None:
        raise status


def _send_fwpkt(t, pg_addr: int, chunk: bytes, rsvd_boundary: int = RSVD_PG_BOUNDARY_FWDL) -> None:
    """send_fwpkt_88xx [SRC] halmac_fw_88xx.c:719 — for USB, pad one extra byte when
    (chunk + txdesc) is a 512-multiple, so the bulk transfer is never an exact USB packet."""
    if (len(chunk) + TX_DESC_SIZE_88XX) % 512 == 0:
        chunk = chunk + b"\x00"
    _dl_rsvd_page(t, pg_addr, chunk, rsvd_boundary=rsvd_boundary)


def _iddma_dlfw(t, src: int, dest: int, length: int, first: bool) -> None:
    """iddma_dlfw_88xx + iddma_en_88xx [SRC] halmac_fw_88xx.c:753-800 — DDMA-copy the staged
    packet from TXBUF into MCU mem with a running checksum (continued after the first block)."""
    cnt = HALMC_DDMA_POLLING_COUNT
    while t.read32(REG_DDMA_CH0CTRL) & BIT_DDMACH0_OWN:
        cnt -= 1
        if cnt == 0:
            raise RuntimeError("RTL8822BU: ch0 ready (HALMAC_RET_DDMA_FAIL)")
    ctrl = BIT_DDMACH0_CHKSUM_EN | BIT_DDMACH0_OWN | (length & BIT_MASK_DDMACH0_DLEN)
    if not first:
        ctrl |= BIT_DDMACH0_CHKSUM_CONT
    t.write32(REG_DDMA_CH0SA, src)
    t.write32(REG_DDMA_CH0DA, dest)
    t.write32(REG_DDMA_CH0CTRL, ctrl)
    cnt = HALMC_DDMA_POLLING_COUNT
    while t.read32(REG_DDMA_CH0CTRL) & BIT_DDMACH0_OWN:
        cnt -= 1
        if cnt == 0:
            raise RuntimeError("RTL8822BU: iddma en (HALMAC_RET_DDMA_FAIL)")


def _check_fw_chksum(t, dest: int) -> None:
    """check_fw_chksum_88xx [SRC] halmac_fw_88xx.c:803 — mark IMEM/DMEM DW+chksum OK in
    REG_MCUFW_CTRL (or raise on a checksum-status flag)."""
    fw_ctrl = t.read8(REG_MCUFW_CTRL)
    fail = bool(t.read32(REG_DDMA_CH0CTRL) & BIT_DDMACH0_CHKSUM_STS)
    if dest < OCPBASE_DMEM_88XX:
        dw_ok, chk_ok = BIT_IMEM_DW_OK, BIT_IMEM_CHKSUM_OK
    else:
        dw_ok, chk_ok = BIT_DMEM_DW_OK, BIT_DMEM_CHKSUM_OK
    if fail:
        t.write8(REG_MCUFW_CTRL, (fw_ctrl | dw_ok) & ~chk_ok)
        raise RuntimeError(f"RTL8822BU: FW checksum fail @0x{dest:x}")
    t.write8(REG_MCUFW_CTRL, fw_ctrl | dw_ok | chk_ok)


def _dlfw_to_mem(t, seg: bytes, dest: int, rsvd_boundary: int = RSVD_PG_BOUNDARY_FWDL) -> None:
    """dlfw_to_mem_88xx [SRC] halmac_fw_88xx.c:567 — stage each <=4096 B block to the rsvd
    page then DDMA it to ``dest``; one running checksum spans the whole segment."""
    t.write32(REG_DDMA_CH0CTRL, t.read32(REG_DDMA_CH0CTRL) | BIT_DDMACH0_RESET_CHKSUM_STS)
    src_txbuf = OCPBASE_TXBUF_88XX + TX_DESC_SIZE_88XX   # src offset is 0 throughout (pg 0)
    offset, first = 0, True
    while offset < len(seg):
        pkt = seg[offset:offset + DLFW_USB_PKT_SIZE]
        _send_fwpkt(t, 0, pkt, rsvd_boundary=rsvd_boundary)
        _iddma_dlfw(t, src_txbuf, dest + offset, len(pkt), first)
        first = False
        offset += len(pkt)
    _check_fw_chksum(t, dest)


def _start_dlfw(t, blob: bytes, hdr: FwHeader, rsvd_boundary: int = RSVD_PG_BOUNDARY_FWDL) -> None:
    """start_dlfw_88xx [SRC] halmac_fw_88xx.c:233 — enable FWDL, then download dmem + imem."""
    v16 = (t.read16(REG_MCUFW_CTRL) & 0x3800) | (1 << 0)    # keep boot-sel bits, set FWDL
    t.write16(REG_MCUFW_CTRL, v16)
    body = blob[WLAN_FW_HDR_SIZE:]
    _dlfw_to_mem(t, body[:hdr.dmem_size], hdr.dmem_addr, rsvd_boundary=rsvd_boundary)
    _dlfw_to_mem(t, body[hdr.dmem_size:hdr.dmem_size + hdr.imem_size], hdr.imem_addr,
                 rsvd_boundary=rsvd_boundary)


def _dlfw_end_flow(t) -> None:
    """dlfw_end_flow_88xx [SRC] halmac_fw_88xx.c:647-684 — finish DDMA, verify the IMEM/DMEM
    checksum bits, set FW-download-ready, enable the CPU, and poll FW-ready (0xC078); the 50 us
    retry delay is sub-ms."""
    t.write32(REG_TXDMA_STATUS, 1 << 2)
    fw_ctrl = t.read16(REG_MCUFW_CTRL)
    if (fw_ctrl & MCUFW_CTRL_IDMEM_CHKSUM) != MCUFW_CTRL_IDMEM_CHKSUM:
        raise RuntimeError("RTL8822BU: IMEM/DMEM checksum not OK after FW download")
    t.write16(REG_MCUFW_CTRL, (fw_ctrl | BIT_FW_DW_RDY) & ~(1 << 0))
    _wlan_cpu_en(t, enable=True)
    cnt = 5000
    while t.read16(REG_MCUFW_CTRL) != MCUFW_CTRL_FW_EXIST:
        if cnt == 0:
            if (t.read32(REG_FW_DBG7) & 0xFFFFFF00) == ILLEGAL_KEY_GROUP:
                raise RuntimeError("RTL8822BU: Key!! (HALMAC_RET_ILLEGAL_KEY_FAIL)")
            raise RuntimeError("RTL8822BU: Check 0x80 = 0xC078 fail (HALMAC_RET_FW_READY_CHK_FAIL)")
        cnt -= 1


def download(t, blob: bytes, rsvd_boundary: int = RSVD_PG_BOUNDARY_FWDL) -> None:
    """download_fw(re_dl=0) [SRC] hal_halmac.c:3350-3405 — wait the TX FIFO empty (2 s), then
    _download_firmware; on its failure, _debug_dlfw_fail; on success, reset LastHMEBoxNum."""
    if not _txfifo_wait_empty(t, 2000):
        raise RuntimeError("RTL8822BU: Fail to wait txfifo empty")
    try:
        _download_firmware(t, blob, rsvd_boundary=rsvd_boundary)
    except RuntimeError:
        _debug_dlfw_fail(t)
        raise
    t.LastHMEBoxNum = 0


def _download_firmware(t, blob: bytes, rsvd_boundary: int) -> None:
    """download_firmware_88xx [SRC] halmac_fw_88xx.c:115-231 — the full HALMAC iDDMA FW upload:
    back up + reconfigure the TXDMA/HIQ/beacon path, reset the platform, stream dmem+imem via the
    rsvd-page + DDMA loop, restore the saved registers, then run the FW-ready end flow. LTE-coex
    0x38 is saved/restored around the whole thing, on failure too (DLFW_FAIL)."""
    hdr = parse_fw_header(blob)
    lte_backup = _ltecoex_read(t, LTECOEX_REG_OFFSET_DL)
    _wlan_cpu_en(t, enable=False)

    # Save the registers the download perturbs, then set the FWDL TXDMA/HIQ/beacon config.
    # The vendor interleaves each save with its set (R, W, R, W, ...) — reproduce that exact
    # order, not all-reads-then-all-writes. [SRC] halmac_fw_88xx.c:146-187
    pq_map = t.read8(REG_TXDMA_PQ_MAP + 1)
    t.write8(REG_TXDMA_PQ_MAP + 1, HALMAC_DMA_MAPPING_HIGH << 6)
    cr = t.read8(REG_CR)                         # H2CQ_CSR is restored to BIT31 (no save read)
    t.write8(REG_CR, BIT_HCI_TXDMA_EN | BIT_TXDMA_EN)
    t.write32(REG_H2CQ_CSR, 1 << 31)
    fifopage = t.read16(REG_FIFOPAGE_INFO_1)
    rqpn = t.read32(REG_RQPN_CTRL_2) | (1 << 31)
    t.write16(REG_FIFOPAGE_INFO_1, 0x200)
    t.write32(REG_RQPN_CTRL_2, rqpn)
    bcn = t.read8(REG_BCN_CTRL)
    t.write8(REG_BCN_CTRL, (bcn & ~(1 << 3)) | (1 << 4))
    backups = [
        (REG_TXDMA_PQ_MAP + 1, 1, pq_map), (REG_CR, 1, cr), (REG_H2CQ_CSR, 4, 1 << 31),
        (REG_FIFOPAGE_INFO_1, 2, fifopage), (REG_RQPN_CTRL_2, 4, rqpn), (REG_BCN_CTRL, 1, bcn),
    ]
    assert len(backups) == DLFW_RESTORE_REG_NUM

    _pltfm_reset(t)
    status = None
    try:
        _start_dlfw(t, blob, hdr, rsvd_boundary=rsvd_boundary)
    except RuntimeError as e:
        status = e

    for reg, width, value in backups:           # restore_mac_reg_88xx [SRC] halmac_fw_88xx.c:620
        (t.write8 if width == 1 else t.write16 if width == 2 else t.write32)(reg, value)

    if status is None:
        try:
            _dlfw_end_flow(t)
        except RuntimeError as e:
            status = e

    if status is not None:
        # DLFW_FAIL: disable FWDL_EN, re-enable the CPU, restore ltecoex 0x38
        t.write8(REG_MCUFW_CTRL, t.read8(REG_MCUFW_CTRL) & ~(1 << 0))
        t.write8(REG_SYS_FUNC_EN + 1, t.read8(REG_SYS_FUNC_EN + 1) | (1 << 2))
        _ltecoex_write(t, LTECOEX_REG_OFFSET_DL, lte_backup)
        raise status

    _ltecoex_write(t, LTECOEX_REG_OFFSET_DL, lte_backup)


# --- _send_general_info: two FW-offload H2C packets (general + PHYDM info) ----
def _h2c_header(t, pkt: bytearray, sub_cmd_id: int, content_size: int) -> None:
    """set_h2c_pkt_hdr_88xx [SRC] halmac_common_88xx.c:613-638 — the 8-byte FW-offload H2C header; ack is 0."""
    _set_le32_bits(pkt, 0x04, 0, 16, H2C_PKT_HDR_SIZE + content_size)   # total_len
    _set_le32_bits(pkt, 0x00, 16, 16, sub_cmd_id)
    _set_le32_bits(pkt, 0x00, 0, 7, H2C_CATEGORY)
    _set_le32_bits(pkt, 0x00, 8, 8, H2C_CMD_ID)
    _set_le32_bits(pkt, 0x04, 16, 16, t.h2c_info.seq_num)
    t.h2c_info.seq_num = (t.h2c_info.seq_num + 1) & 0xFF          # u8 seq_num


def _send_h2c(t, pkt: bytes) -> None:
    """send_h2c_pkt_88xx [SRC] halmac_common_88xx.c:640-671 — re-read the ring's free space while it is
    <= one packet, then up to 100 PLTFM_SEND_H2C_PKT tries; the 5 us retry delay is sub-ms."""
    cnt = 100
    while t.h2c_info.buf_fs <= H2C_PKT_SIZE:
        get_h2c_buf_free_space(t)
        cnt -= 1
        if cnt == 0:
            raise RuntimeError("RTL8822BU: h2c free space!! (HALMAC_RET_H2C_SPACE_FULL)")

    cnt = 100
    while True:
        if _usb_write_data_h2c(t, pkt):
            break
        cnt -= 1
        if cnt == 0:
            raise RuntimeError("RTL8822BU: pltfm - sned h2c pkt (HALMAC_RET_SEND_H2C_FAIL)")

    t.h2c_info.buf_fs -= H2C_PKT_SIZE


def get_h2c_buf_free_space(t) -> None:
    """get_h2c_buf_free_space_88xx [SRC] halmac_common_88xx.c:673-690"""
    hw_wptr = t.read32(REG_H2C_PKT_WRITEADDR) & 0x3FFFF
    fw_rptr = t.read32(REG_H2C_PKT_READADDR) & 0x3FFFF
    if hw_wptr >= fw_rptr:
        t.h2c_info.buf_fs = t.h2c_info.buf_size - (hw_wptr - fw_rptr)
    else:
        t.h2c_info.buf_fs = fw_rptr - hw_wptr


def _dump_h2cq_fifo(t, rsvd_h2cq_addr: int) -> bytes:
    """dump_fifo_88xx(HAL_FIFO_SEL_TX, h2cq_addr, 4) [SRC] halmac_common_88xx.c:1994 — read 4
    bytes from the H2C ring via the packet-buffer debug window (gate RX clock first, restore
    after). Used to confirm the FW consumed the H2C packet."""
    h2cq_addr = rsvd_h2cq_addr << TX_PAGE_SIZE_SHIFT
    rcr2 = t.read8(REG_RCR + 2)
    t.write8(REG_RCR + 2, t.read8(REG_RCR + 2) | (1 << 3))     # rx_clk_gate(off)
    start_pg = (h2cq_addr >> 12) + FIFO_TX_START_PG
    residue = h2cq_addr & 0xFFF
    keep = t.read16(REG_PKTBUF_DBG_CTRL) & 0xF000
    t.write16(REG_PKTBUF_DBG_CTRL, start_pg | keep)
    ele = t.read32(FIFO_DUMP_DATA_BASE + residue).to_bytes(4, "little")
    t.write16(REG_PKTBUF_DBG_CTRL, keep)
    t.write8(REG_RCR + 2, rcr2)
    return ele


# [SRC] hal_halmac.c:2940-2977
_rf_type_drv2halmac = {
    RF_1T1R: HALMAC_RF_1T1R, RF_1T2R: HALMAC_RF_1T2R, RF_2T2R: HALMAC_RF_2T2R, RF_2T3R: HALMAC_RF_2T3R,
    RF_2T4R: HALMAC_RF_2T4R, RF_3T3R: HALMAC_RF_3T3R, RF_3T4R: HALMAC_RF_3T4R, RF_4T4R: HALMAC_RF_4T4R,
}
# [SRC] hal_halmac.c:2979-3017
_rf_type_halmac2drv = {
    HALMAC_RF_1T2R: RF_1T2R, HALMAC_RF_2T4R: RF_2T4R, HALMAC_RF_2T2R: RF_2T2R, HALMAC_RF_2T2R_GREEN: RF_2T2R,
    HALMAC_RF_2T3R: RF_2T3R, HALMAC_RF_1T1R: RF_1T1R, HALMAC_RF_3T3R: RF_3T3R, HALMAC_RF_3T4R: RF_3T4R,
    HALMAC_RF_4T4R: RF_4T4R,
}


def send_general_info(t, rfe_type: int, chip_ver: int, fw_tx_boundary: int, rsvd_h2cq_addr: int) -> None:
    """_send_general_info [SRC] hal_halmac.c:3073-3124 -> send_general_info_88xx (halmac_fw_88xx.c:1047-1173):
    the general and PHYDM info H2C packets, the H2CQ readback, then _send_general_info_by_reg.
    ``fw_tx_boundary`` = rsvd_fw_txbuf_addr - rsvd_boundary."""
    rf, txpath, rxpath = rtw_hal_get_trx_path(t)
    rf_type = _rf_type_drv2halmac.get(rf, HALMAC_RF_MAX_TYPE)
    tx_ant_status = txpath
    rx_ant_status = rxpath
    package_type = t.PackageType

    gen = bytearray(H2C_PKT_SIZE)                          # proc_send_general_info_88xx
    _set_le32_bits(gen, 0x08, 16, 8, fw_tx_boundary)
    _h2c_header(t, gen, SUB_CMD_ID_GENERAL_INFO, content_size=4)
    _send_h2c(t, bytes(gen))

    phy = bytearray(H2C_PKT_SIZE)                          # proc_send_phydm_info_88xx
    _set_le32_bits(phy, 0x08, 0, 8, rfe_type)              # REF_TYPE
    _set_le32_bits(phy, 0x08, 8, 8, rf_type)               # RF_TYPE
    _set_le32_bits(phy, 0x08, 16, 8, chip_ver)             # CUT_VER
    _set_le32_bits(phy, 0x08, 24, 4, rx_ant_status)
    _set_le32_bits(phy, 0x08, 28, 4, tx_ant_status)
    _set_le32_bits(phy, 0x0C, 0, 8, GENINFO_EXT_PA)
    _set_le32_bits(phy, 0x0C, 8, 8, package_type)
    _set_le32_bits(phy, 0x0C, 16, 1, GENINFO_MP_MODE)
    _h2c_header(t, phy, SUB_CMD_ID_PHYDM_INFO, content_size=8)
    _send_h2c(t, bytes(phy))

    for _ in range(100):
        ele = _dump_h2cq_fifo(t, rsvd_h2cq_addr)
        if (ele[0] & 0x7F) == H2C_CATEGORY and ele[1] == H2C_CMD_ID:
            break
    else:
        raise RuntimeError("RTL8822BU: H2CQ readback never matched the general-info header")

    _send_general_info_by_reg(t, rfe_type, rf_type, tx_ant_status, rx_ant_status)


def _is_fw_read_cmd_down(t, msgbox_num: int) -> bool:
    """_is_fw_read_cmd_down [SRC] hal_halmac.c:4070-4088 — up to 101 reads, 1 ms apart."""
    read_down = False
    retry_cnts = 100
    while True:
        valid = t.read8(REG_HMETFR) & (1 << msgbox_num)
        if valid == 0:
            read_down = True
        else:
            time.sleep(0.001)
        if read_down or retry_cnts == 0:
            break
        retry_cnts -= 1

    if not read_down:
        t.read8(REG_HMETFR)
    return read_down


def _send_general_info_by_reg(t, rfe_type: int, rf_type: int, tx_ant_status: int, rx_ant_status: int) -> None:
    """_send_general_info_by_reg [SRC] hal_halmac.c:3035-3071 — the same info as an 8-byte H2C through the HMEBOX."""
    rftype = _rf_type_halmac2drv.get(rf_type, RF_TYPE_MAX)
    cut_phydm = t.version_id.CUTVersion        # _cut_version_drv2phydm: ODM_CUT_A + (cut - A_CUT_VERSION), both 0
    h2c = bytearray(8)
    _set_le32_bits(h2c, 0, 0, 5, GENINFO_REG_CMD_ID)
    _set_le32_bits(h2c, 0, 5, 3, GENINFO_REG_CLASS)
    _set_le32_bits(h2c, 0, 8, 8, rfe_type)
    _set_le32_bits(h2c, 0, 16, 8, rftype)
    _set_le32_bits(h2c, 0, 24, 8, cut_phydm)
    h2c[4] = (h2c[4] & 0xF0) | (rx_ant_status & 0xF)
    h2c[4] = (h2c[4] & 0x0F) | ((tx_ant_status & 0xF) << 4)

    # rtw_halmac_send_h2c [SRC] hal_halmac.c:4103-4157
    if t.surprise_removed:
        raise RuntimeError("RTL8822BU: surprise removed")
    h2c_box_num = t.LastHMEBoxNum
    if not _is_fw_read_cmd_down(t, h2c_box_num):
        raise RuntimeError("RTL8822BU: fw read cmd failed")
    msgbox_ex_addr = REG_HMEBOX_E0 + (h2c_box_num * EX_MESSAGE_BOX_SIZE)
    t.write32(msgbox_ex_addr, int.from_bytes(h2c[4:8], "little"))
    msgbox_addr = REG_HMEBOX0 + (h2c_box_num * MESSAGE_BOX_SIZE)
    t.write32(msgbox_addr, int.from_bytes(h2c[0:4], "little"))
    t.LastHMEBoxNum = (h2c_box_num + 1) % MAX_H2C_BOX_NUMS


def read_mac_hidden_rpt(t) -> bytes:
    """The poll and read of hal_read_mac_hidden_rpt [SRC] hal_com.c:1558-1574: returns mac_hidden_rpt, zeros
    unless the FW posted C2H_MAC_HIDDEN_RPT."""
    mac_hidden_rpt = bytearray(MAC_HIDDEN_RPT_LEN + MAC_HIDDEN_RPT_2_LEN)
    cnt = 0
    timeout_ms = 800
    min_cnt = 10
    start = time.monotonic()
    while True:
        cnt += 1
        id = t.read8(REG_C2HEVT_MSG_NORMAL)
        if id == C2H_MAC_HIDDEN_RPT:
            break
        time.sleep(0.010)
        if not ((time.monotonic() - start) * 1000 < timeout_ms or cnt < min_cnt):
            break

    if id == C2H_MAC_HIDDEN_RPT:
        for i in range(MAC_HIDDEN_RPT_LEN + MAC_HIDDEN_RPT_2_LEN):
            mac_hidden_rpt[i] = t.read8(REG_C2HEVT_MSG_NORMAL + 2 + i)

    t.write8(REG_C2HEVT_MSG_NORMAL, C2H_DBG)
    return bytes(mac_hidden_rpt)
