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
    DLFW_RESTORE_REG_NUM,
    DLFW_USB_PKT_SIZE,
    FIFO_DUMP_DATA_BASE,
    FIFO_TX_START_PG,
    FW_BLOB_SIZE,
    GENINFO_EXT_PA,
    GENINFO_MP_MODE,
    GENINFO_PACKAGE_TYPE,
    GENINFO_REG_CLASS,
    GENINFO_REG_CMD_ID,
    GENINFO_RF_TYPE,
    GENINFO_RF_TYPE_DRV,
    GENINFO_RX_ANT_STATUS,
    GENINFO_TX_ANT_STATUS,
    H2C_CATEGORY,
    H2C_CMD_ID,
    H2C_PKT_HDR_SIZE,
    H2C_PKT_SIZE,
    HALMAC_DMA_MAPPING_HIGH,
    HALMC_DDMA_POLLING_COUNT,
    ILLEGAL_KEY_GROUP,
    LTECOEX_ACCESS_CTRL,
    LTECOEX_REG_OFFSET_DL,
    MAC_HIDDEN_RPT_TOTAL,
    MCUFW_CTRL_FW_EXIST,
    MCUFW_CTRL_IDMEM_CHKSUM,
    OCPBASE_DMEM_88XX,
    OCPBASE_TXBUF_88XX,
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
    RSVD_PG_BOUNDARY_FWDL,
    SUB_CMD_ID_GENERAL_INFO,
    SUB_CMD_ID_PHYDM_INFO,
    TX_DESC_SIZE_88XX,
    TX_PAGE_SIZE_SHIFT,
    TXDESC_QSEL_BEACON,
    TXDESC_QSEL_H2C_CMD,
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
from .transport import rtw_halmac_usb_get_bulkout_id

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


# --- TX descriptor for a FW (BEACON-qsel rsvd-page) packet -------------------
def _set_le32_bits(buf: bytearray, byte_off: int, shift: int, nbits: int, value: int) -> None:
    w = struct.unpack_from("<I", buf, byte_off)[0]
    mask = ((1 << nbits) - 1) << shift
    struct.pack_into("<I", buf, byte_off, (w & ~mask) | ((value << shift) & mask))


def build_fw_txdesc(pkt_size: int, qsel: int = TXDESC_QSEL_BEACON, offset: int = TX_DESC_SIZE_88XX) -> bytes:
    """The 48-byte TX descriptor usb_write_data_not_xmitframe builds for a not-xmitframe packet:
    TXPKTSIZE + QSEL (+ OFFSET for the BEACON/FW-DL path; the H2C path leaves OFFSET 0), then the
    XOR-16 checksum over the first 32 bytes.
    [SRC] rtl8822bu_halmac.c:127-184, halmac_common_8822b.c fill_txdesc_check_sum_8822b."""
    d = bytearray(TX_DESC_SIZE_88XX)
    _set_le32_bits(d, 0x00, 0, 16, pkt_size)            # TXPKTSIZE  word0[0:16]
    _set_le32_bits(d, 0x00, 16, 8, offset)              # OFFSET     word0[16:24] (0 for H2C)
    _set_le32_bits(d, 0x04, 8, 5, qsel)                 # QSEL       word1[8:13]
    _set_le32_bits(d, 0x1C, 0, 16, 0)                   # checksum field cleared for the XOR
    chksum = 0
    for i in range(16):
        chksum ^= struct.unpack_from("<H", d, 2 * i)[0]
    _set_le32_bits(d, 0x1C, 0, 16, chksum)
    return bytes(d)


def build_fwdl_beacon_txdesc(pkt_size: int, bmc: bool) -> bytes:
    """The full dump_mgntframe BEACON-class TX descriptor (the not_xmitframe_fw_dl=0 path used by
    the 2nd FW download). update_txdesc emits a fixed beacon descriptor (MACID=1, QSEL=BEACON,
    RATE_ID=8, last-seg/own 0x84, the HWSEQ/data-rate/own defaults) whose only content-dependent
    field is BMC — set when the FW chunk's first byte is odd (addr1[0]&1) — which also sets the
    broadcast MACID word (0x3F000000). Byte-identical across every FW packet; matches the sibling
    rtl8814au_dkms build. [SRC] rtl8822b_ops.c rtl8822b_update_txdesc / fill_default_txdesc."""
    d = bytearray(TX_DESC_SIZE_88XX)
    w0 = (pkt_size & 0xFFFF) | (TX_DESC_SIZE_88XX << 16) | (0x84 << 24)
    if bmc:
        w0 |= 1 << 24
    struct.pack_into("<I", d, 0x00, w0)
    struct.pack_into("<I", d, 0x04, 0x00081001)         # MACID=1, QSEL=BEACON(0x10), RATE_ID=8
    if bmc:
        struct.pack_into("<I", d, 0x08, 0x3F000000)     # broadcast MACID (EN_DESC_ID + bmc_camid)
    struct.pack_into("<I", d, 0x0C, 0x00000100)         # HWSEQ_EN
    struct.pack_into("<I", d, 0x10, 0x001A0000)         # data-rate field default
    struct.pack_into("<I", d, 0x18, 0x00000001)
    struct.pack_into("<I", d, 0x20, 0x00008000)
    chksum = 0
    for i in range(16):
        chksum ^= struct.unpack_from("<H", d, 2 * i)[0]
    struct.pack_into("<H", d, 0x1C, chksum)
    return bytes(d)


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


def _dl_rsvd_page(t, pg_addr: int, buf: bytes, beacon: bool = False,
                  rsvd_boundary: int = RSVD_PG_BOUNDARY_FWDL) -> None:
    """dl_rsvd_page_88xx [SRC] halmac_common_88xx.c:313-373 — bracket the bulk send with the
    FIFOPAGE/CR/TXQ save+set, then send (txdesc + buf) on bulk-OUT, then poll bcn-valid; the
    restore (DL_RSVD_PG_END) runs on failure too. ``beacon`` selects the full dump_mgntframe
    descriptor (2nd download) vs the simple not-xmitframe one (1st download)."""
    status = None
    pg_addr &= BIT_MASK_BCN_HEAD_1_V1
    t.write16(REG_FIFOPAGE_CTRL_2, pg_addr | (1 << 15))
    cr1 = t.read8(REG_CR + 1)
    t.write8(REG_CR + 1, cr1 | (1 << 0))
    txq2 = t.read8(REG_FWHW_TXQ_CTRL + 2)
    t.write8(REG_FWHW_TXQ_CTRL + 2, txq2 & ~(1 << 6))

    if beacon:
        # BMC = is-multicast of the "frame" RA (addr1[0]) — byte 4 of the chunk (past the
        # 2-byte frame-control + 2-byte duration the FW data is treated as).
        desc = build_fwdl_beacon_txdesc(len(buf), bmc=bool(buf[4] & 1))
    else:
        desc = build_fw_txdesc(len(buf))
    pkt = desc + buf
    try:
        t.bulk_out(rtw_halmac_usb_get_bulkout_id(t, pkt), pkt)
    except usb.core.USBError:                      # PLTFM_SEND_RSVD_PAGE == 0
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


def _send_fwpkt(t, pg_addr: int, chunk: bytes, beacon: bool = False,
                rsvd_boundary: int = RSVD_PG_BOUNDARY_FWDL) -> None:
    """send_fwpkt_88xx [SRC] halmac_fw_88xx.c:719 — for USB, pad one extra byte when
    (chunk + txdesc) is a 512-multiple, so the bulk transfer is never an exact USB packet."""
    if (len(chunk) + TX_DESC_SIZE_88XX) % 512 == 0:
        chunk = chunk + b"\x00"
    _dl_rsvd_page(t, pg_addr, chunk, beacon=beacon, rsvd_boundary=rsvd_boundary)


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


def _dlfw_to_mem(t, seg: bytes, dest: int, beacon: bool = False,
                 rsvd_boundary: int = RSVD_PG_BOUNDARY_FWDL) -> None:
    """dlfw_to_mem_88xx [SRC] halmac_fw_88xx.c:567 — stage each <=4096 B block to the rsvd
    page then DDMA it to ``dest``; one running checksum spans the whole segment."""
    t.write32(REG_DDMA_CH0CTRL, t.read32(REG_DDMA_CH0CTRL) | BIT_DDMACH0_RESET_CHKSUM_STS)
    src_txbuf = OCPBASE_TXBUF_88XX + TX_DESC_SIZE_88XX   # src offset is 0 throughout (pg 0)
    offset, first = 0, True
    while offset < len(seg):
        pkt = seg[offset:offset + DLFW_USB_PKT_SIZE]
        _send_fwpkt(t, 0, pkt, beacon=beacon, rsvd_boundary=rsvd_boundary)
        _iddma_dlfw(t, src_txbuf, dest + offset, len(pkt), first)
        first = False
        offset += len(pkt)
    _check_fw_chksum(t, dest)


def _start_dlfw(t, blob: bytes, hdr: FwHeader, beacon: bool = False,
                rsvd_boundary: int = RSVD_PG_BOUNDARY_FWDL) -> None:
    """start_dlfw_88xx [SRC] halmac_fw_88xx.c:233 — enable FWDL, then download dmem + imem."""
    v16 = (t.read16(REG_MCUFW_CTRL) & 0x3800) | (1 << 0)    # keep boot-sel bits, set FWDL
    t.write16(REG_MCUFW_CTRL, v16)
    body = blob[WLAN_FW_HDR_SIZE:]
    _dlfw_to_mem(t, body[:hdr.dmem_size], hdr.dmem_addr, beacon=beacon, rsvd_boundary=rsvd_boundary)
    _dlfw_to_mem(t, body[hdr.dmem_size:hdr.dmem_size + hdr.imem_size], hdr.imem_addr,
                 beacon=beacon, rsvd_boundary=rsvd_boundary)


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


def download(t, blob: bytes, beacon: bool = False,
             rsvd_boundary: int = RSVD_PG_BOUNDARY_FWDL) -> None:
    """download_fw(re_dl=0) [SRC] hal_halmac.c:3350-3402 — wait the TX FIFO empty (2 s), then
    _download_firmware; on its failure, _debug_dlfw_fail."""
    if not _txfifo_wait_empty(t, 2000):
        raise RuntimeError("RTL8822BU: Fail to wait txfifo empty")
    try:
        _download_firmware(t, blob, beacon=beacon, rsvd_boundary=rsvd_boundary)
    except RuntimeError:
        _debug_dlfw_fail(t)
        raise


def _download_firmware(t, blob: bytes, beacon: bool, rsvd_boundary: int) -> None:
    """download_firmware_88xx [SRC] halmac_fw_88xx.c:115-231 — the full HALMAC iDDMA FW upload:
    back up + reconfigure the TXDMA/HIQ/beacon path, reset the platform, stream dmem+imem via the
    rsvd-page + DDMA loop, restore the saved registers, then run the FW-ready end flow. LTE-coex
    0x38 is saved/restored around the whole thing, on failure too (DLFW_FAIL). ``beacon`` picks the
    full dump_mgntframe TX descriptor (2nd download, not_xmitframe_fw_dl=0) vs the simple one."""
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
        _start_dlfw(t, blob, hdr, beacon=beacon, rsvd_boundary=rsvd_boundary)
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
def _h2c_header(pkt: bytearray, sub_cmd_id: int, content_size: int, seq: int) -> None:
    """set_h2c_pkt_hdr_88xx [SRC] halmac_common_88xx.c:614 — the 8-byte FW-offload H2C header."""
    _set_le32_bits(pkt, 0x00, 0, 7, H2C_CATEGORY)
    _set_le32_bits(pkt, 0x00, 8, 8, H2C_CMD_ID)
    _set_le32_bits(pkt, 0x00, 16, 16, sub_cmd_id)
    _set_le32_bits(pkt, 0x04, 0, 16, H2C_PKT_HDR_SIZE + content_size)   # total_len
    _set_le32_bits(pkt, 0x04, 16, 16, seq)


def _send_h2c(t, pkt: bytes) -> None:
    """send_h2c_pkt_88xx [SRC] halmac_common_88xx.c:641 — over USB this is the bulk-OUT of a
    H2C-qsel not-xmitframe packet (txdesc + the 32-byte H2C buffer). The H2C ring has free space
    (set in init_h2c) so no register poll precedes it."""
    buf = build_fw_txdesc(H2C_PKT_SIZE, qsel=TXDESC_QSEL_H2C_CMD, offset=0) + pkt
    t.bulk_out(rtw_halmac_usb_get_bulkout_id(t, buf), buf)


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


def send_general_info(t, rfe_type: int, chip_ver: int, fw_tx_boundary: int,
                      rsvd_h2cq_addr: int, *,
                      rf_type: int = GENINFO_RF_TYPE, rf_type_drv: int = GENINFO_RF_TYPE_DRV,
                      tx_ant: int = GENINFO_TX_ANT_STATUS, rx_ant: int = GENINFO_RX_ANT_STATUS,
                      package_type: int = GENINFO_PACKAGE_TYPE) -> None:
    """_send_general_info [SRC] hal_halmac.c — after FW download, hand the FW its general info
    and PHYDM info via two H2C packets, then read the H2C ring back to confirm it landed.
    ``fw_tx_boundary`` = rsvd_fw_txbuf_addr - rsvd_boundary (48 on this card). rfe_type/chip_ver
    are decoded; the rf-type/antenna/package fields come from the driver's get_trx_path/PackageType
    — the read-chip-info cycle's defaults are incomplete (rf 4 / ant 1 / pkg 0), the real
    rtl8822b_hal_init cycle has the full 2T2R config (rf 2 / ant 3 / pkg 7) [WIRE]."""
    # packet 0: general info — only FW_TX_BOUNDARY (+0x08[16:24]). [SRC] proc_send_general_info_88xx
    gen = bytearray(H2C_PKT_SIZE)
    _h2c_header(gen, SUB_CMD_ID_GENERAL_INFO, content_size=4, seq=0)
    _set_le32_bits(gen, 0x08, 16, 8, fw_tx_boundary)
    _send_h2c(t, bytes(gen))

    # packet 1: PHYDM info — RF/antenna/package fields. [SRC] proc_send_phydm_info_88xx
    phy = bytearray(H2C_PKT_SIZE)
    _h2c_header(phy, SUB_CMD_ID_PHYDM_INFO, content_size=8, seq=1)
    _set_le32_bits(phy, 0x08, 0, 8, rfe_type)              # REF_TYPE
    _set_le32_bits(phy, 0x08, 8, 8, rf_type)               # RF_TYPE
    _set_le32_bits(phy, 0x08, 16, 8, chip_ver)            # CUT_VER
    _set_le32_bits(phy, 0x08, 24, 4, rx_ant)
    _set_le32_bits(phy, 0x08, 28, 4, tx_ant)
    _set_le32_bits(phy, 0x0C, 0, 8, GENINFO_EXT_PA)
    _set_le32_bits(phy, 0x0C, 8, 8, package_type)
    _set_le32_bits(phy, 0x0C, 16, 1, GENINFO_MP_MODE)
    _send_h2c(t, bytes(phy))

    # confirm the H2C landed: read the ring back until the general-info header reappears.
    for _ in range(100):
        ele = _dump_h2cq_fifo(t, rsvd_h2cq_addr)
        if (ele[0] & 0x7F) == H2C_CATEGORY and ele[1] == H2C_CMD_ID:
            break
    else:
        raise RuntimeError("RTL8822BU: H2CQ readback never matched the general-info header")

    _send_general_info_by_reg(t, rfe_type, chip_ver, rf_type_drv, tx_ant, rx_ant)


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


def _send_general_info_by_reg(t, rfe_type: int, chip_ver: int, rf_type_drv: int,
                              tx_ant: int, rx_ant: int) -> None:
    """_send_general_info_by_reg [SRC] hal_halmac.c — a companion 8-byte reg-H2C (class/cmd +
    rfe/rf/cut/ant) pushed through the HMEBOX, alongside the FW-offload H2C above."""
    h2c = bytearray(8)
    _set_le32_bits(h2c, 0, 0, 5, GENINFO_REG_CMD_ID)
    _set_le32_bits(h2c, 0, 5, 3, GENINFO_REG_CLASS)
    _set_le32_bits(h2c, 0, 8, 8, rfe_type)
    _set_le32_bits(h2c, 0, 16, 8, rf_type_drv)
    _set_le32_bits(h2c, 0, 24, 8, chip_ver)            # PHYDM cut (ODM_CUT_x == chip_ver)
    h2c[4] = (rx_ant & 0xF) | ((tx_ant & 0xF) << 4)

    # rtw_halmac_send_h2c, box 0: wait the box free (HMETFR BIT0), then ext then cmd.
    if not _is_fw_read_cmd_down(t, 0):
        raise RuntimeError("RTL8822BU: fw read cmd failed")
    t.write32(REG_HMEBOX_E0, int.from_bytes(h2c[4:8], "little"))
    t.write32(REG_HMEBOX0, int.from_bytes(h2c[0:4], "little"))


def read_mac_hidden_rpt(t) -> None:
    """The tail of hal_read_mac_hidden_rpt [SRC] hal_com.c:1558-1574 — after FW download + the
    general info, poll REG_C2HEVT_MSG_NORMAL until the FW posts C2H_MAC_HIDDEN_RPT, read the
    13-byte report, then acknowledge with C2H_DBG. The report decodes the MAC's wl-func/bw/proto
    caps into hal_spec, which wifit3 (monitor-focused) does not consume, so the bytes are read to
    match the wire and discarded. The request marker (C2H_DEFEATURE_RSVD) is written earlier,
    before FW download."""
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
        for i in range(MAC_HIDDEN_RPT_TOTAL):
            t.read8(REG_C2HEVT_MSG_NORMAL + 2 + i)

    t.write8(REG_C2HEVT_MSG_NORMAL, C2H_DBG)
