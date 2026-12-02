"""rtl8812au_hal_init up to FW ready (hw reset, power-on, LLT, FirmwareDownload8812) and
rtl8812au_hal_deinit."""
from __future__ import annotations

import logging
import time
from pathlib import Path

from . import constants as C
from .efuse import HAL_VERSION
from .pwrseq import (
    CARD_DISABLE_FLOW,
    CARD_ENABLE_FLOW,
    LPS_ENTER_FLOW,
    PWR_CUT_A_MSK,
    PWR_CUT_ALL_MSK,
    PWR_CUT_TESTCHIP_MSK,
    PWR_FAB_ALL_MSK,
    PWR_INTF_USB_MSK,
    hal_pwr_seq_cmd_parsing,
)

FW_BIN = Path(__file__).parent / "assets" / "rtl8821au_fw.bin"

logger = logging.getLogger(__name__)


def load_firmware_blob() -> bytes:
    """The 8821a NIC firmware (array_mp_8821a_fw_nic), header included."""
    return FW_BIN.read_bytes()


# --- power-on [SRC] _InitPowerOn_8812AU usb_halinit.c:304-353 ---
def power_on(t, version_id: HAL_VERSION, delay=time.sleep) -> None:
    # usb_halinit.c:315-324: IS_VENDOR_8821A_MP_CHIP, else IS_HARDWARE_TYPE_8821U (always true here).
    if version_id.ChipType == C.NORMAL_CHIP:
        cut = PWR_CUT_A_MSK
    else:
        cut = PWR_CUT_TESTCHIP_MSK  # TODO: verify, untested here, needs test-chip silicon
    if not hal_pwr_seq_cmd_parsing(t, cut, PWR_FAB_ALL_MSK, PWR_INTF_USB_MSK, CARD_ENABLE_FLOW, delay):
        raise IOError("_InitPowerOn_8812AU: run power on flow fail")  # usb_halinit.c:317-320, :1453-1456
    # Enable MAC DMA/WMAC/SCHEDULE/SEC + 32k cal timer.
    t.write16(C.REG_CR, 0x0000)
    cr = t.read16(C.REG_CR)
    t.write16(C.REG_CR, cr | C.CR_ENABLE)
    # 8821U LDO quirk: if 0xF0[24] (REG_SYS_CFG+3 bit0) -> set 0x7C[6].
    if t.read8(C.REG_SYS_CFG + 3) & C.BIT0:
        t.write8(0x7C, t.read8(0x7C) | C.BIT6)


# --- LLT [SRC] InitLLTTable8812A / _LLTWrite_8812A rtl8812a_hal_init.c:29-118 ---
def _llt_write(t, address: int, data: int) -> None:
    value = C._LLT_INIT_ADDR(address) | C._LLT_INIT_DATA(data) | C._LLT_OP(C._LLT_WRITE_ACCESS)
    t.write32(C.REG_LLT_INIT, value)
    for _ in range(C.POLLING_LLT_THRESHOLD + 2):
        if C._LLT_OP_VALUE(t.read32(C.REG_LLT_INIT)) == C._LLT_NO_ACTIVE:
            return
    raise IOError(f"LLT write timeout @entry {address}")


def init_llt(t, txpktbuf_bndy: int = C.TX_PAGE_BOUNDARY_8821) -> None:
    for i in range(txpktbuf_bndy - 1):
        _llt_write(t, i, i + 1)
    _llt_write(t, txpktbuf_bndy - 1, 0xFF)
    for i in range(txpktbuf_bndy, C.LAST_ENTRY_OF_TX_PKT_BUFFER_8812):
        _llt_write(t, i, i + 1)
    _llt_write(t, C.LAST_ENTRY_OF_TX_PKT_BUFFER_8812, txpktbuf_bndy)


def init_drop_incorrect_bulkout(t) -> None:
    # [SRC] _InitHardwareDropIncorrectBulkOut_8812A (ENABLE_USB_DROP_INCORRECT_OUT)
    v = t.read32(C.REG_TXDMA_OFFSET_CHK)
    t.write32(C.REG_TXDMA_OFFSET_CHK, v | C.DROP_DATA_EN)


# --- 8051 reset (8821 branch) [SRC] _8051Reset8812 rtl8812a_hal_init.c:374-410 ---
def _8051_reset(t) -> None:
    t.write8(C.REG_RSV_CTRL, t.read8(C.REG_RSV_CTRL) & ~C.BIT1)
    t.write8(C.REG_RSV_CTRL + 1, t.read8(C.REG_RSV_CTRL + 1) & ~C.BIT0)
    sysfn = t.read8(C.REG_SYS_FUNC_EN + 1)
    t.write8(C.REG_SYS_FUNC_EN + 1, sysfn & ~C.BIT2)
    t.write8(C.REG_RSV_CTRL, t.read8(C.REG_RSV_CTRL) & ~C.BIT1)
    t.write8(C.REG_RSV_CTRL + 1, t.read8(C.REG_RSV_CTRL + 1) | C.BIT0)
    t.write8(C.REG_SYS_FUNC_EN + 1, sysfn | C.BIT2)


# --- firmware download [SRC] FirmwareDownload8812 rtl8812a_hal_init.c:146-668 ---
def _fw_download_enable(t, enable: bool) -> None:
    if enable:
        t.write8(C.REG_MCUFWDL, t.read8(C.REG_MCUFWDL) | 0x01)           # MCUFWDL_EN
        t.write8(C.REG_MCUFWDL + 2, t.read8(C.REG_MCUFWDL + 2) & 0xF7)   # clear 8051-reset hold
    else:
        t.write8(C.REG_MCUFWDL, t.read8(C.REG_MCUFWDL) & 0xFE)


def _block_write(t, buf: bytes) -> bool:
    # USB phases: 196-byte, then 8-byte remainder, then 1-byte remainder.
    p1, p2 = 196, 8
    n1, rem1 = divmod(len(buf), p1)
    off = 0
    for i in range(n1):
        if not t.writeN(C.FW_START_ADDRESS + off, buf[off:off + p1]):
            logger.error("_BlockWrite_8812 phase 1 i:%d", i)  # [SRC] rtl8812a_hal_init.c:192
            return False
        off += p1
    if rem1:
        n2, rem2 = divmod(rem1, p2)
        for _ in range(n2):
            if not t.writeN(C.FW_START_ADDRESS + off, buf[off:off + p2]):
                return False
            off += p2
        for i in range(rem2):
            if not t.write8(C.FW_START_ADDRESS + off, buf[off]):
                logger.error("_BlockWrite_8812 phase 3 i:%d", i)  # :222
                return False
            off += 1
    return True


def _page_write(t, page: int, buf: bytes) -> bool:
    v = (t.read8(C.REG_MCUFWDL + 2) & 0xF8) | (page & 0x07)
    t.write8(C.REG_MCUFWDL + 2, v)
    return _block_write(t, buf)


def _write_fw(t, body: bytes) -> bool:
    page_nums, remain = divmod(len(body), C.MAX_DLFW_PAGE_SIZE)
    for page in range(page_nums):
        off = page * C.MAX_DLFW_PAGE_SIZE
        if not _page_write(t, page, body[off:off + C.MAX_DLFW_PAGE_SIZE]):
            return False
    if remain:
        off = page_nums * C.MAX_DLFW_PAGE_SIZE
        return _page_write(t, page_nums, body[off:off + remain])
    return True


def _polling_fwdl_chksum(t, min_cnt: int, timeout_ms: int, delay=time.sleep) -> bool:
    start = time.perf_counter()
    cnt = 0
    while True:
        cnt += 1
        value32 = t.read32(C.REG_MCUFWDL)
        if value32 & C.FWDL_ChkSum_rpt:
            break
        delay(0)
        if (time.perf_counter() - start) * 1000 >= timeout_ms and cnt >= min_cnt:
            break
    ok = bool(value32 & C.FWDL_ChkSum_rpt)
    logger.info("polling_fwdl_chksum: Checksum report %s! (%u, %dms), REG_MCUFWDL:0x%08x",
                "OK" if ok else "Fail", cnt, (time.perf_counter() - start) * 1000,
                value32)  # [SRC] rtl8812a_hal_init.c:437-438
    return ok


def _fw_free_to_go(t, min_cnt: int, timeout_ms: int, delay=time.sleep) -> bool:
    v = t.read32(C.REG_MCUFWDL)
    v = ((v | C.MCUFWDL_RDY) & ~C.WINTINI_RDY) & 0xFFFFFFFF
    t.write32(C.REG_MCUFWDL, v)
    _8051_reset(t)
    start = time.perf_counter()
    cnt = 0
    while True:
        cnt += 1
        value32 = t.read32(C.REG_MCUFWDL)
        if value32 & C.WINTINI_RDY:
            break
        delay(0)
        if (time.perf_counter() - start) * 1000 >= timeout_ms and cnt >= min_cnt:
            break
    ok = bool(value32 & C.WINTINI_RDY)
    logger.info("_FWFreeToGo8812: Polling FW ready %s! (%u, %dms), REG_MCUFWDL:0x%08x",
                "OK" if ok else "Fail", cnt, (time.perf_counter() - start) * 1000,
                value32)  # [SRC] rtl8812a_hal_init.c:475-476
    return ok


def download_firmware(t, fw_blob: bytes, delay=time.sleep) -> bool:
    """FW-source-header path: strip 32-byte header, page-write the body, ack."""
    body = fw_blob[C.FW_HEADER_SIZE:]   # IS_FW_HEADER_EXIST_8821 -> shift 32
    # If 8051 is already running RAM code, tell it to reset first.
    if t.read8(C.REG_MCUFWDL) & C.RAM_DL_SEL:
        t.write8(C.REG_MCUFWDL, 0x00)
        _8051_reset(t)
    _fw_download_enable(t, True)
    ok = False
    write_fw = 0
    start = time.perf_counter()
    # write_fw++ < 3 || ... [SRC] rtl8812a_hal_init.c:633-645
    while (write_fw := write_fw + 1) <= 3 or (time.perf_counter() - start) * 1000 < 500:
        t.write8(C.REG_MCUFWDL, t.read8(C.REG_MCUFWDL) | C.FWDL_ChkSum_rpt)
        if not _write_fw(t, body):
            continue
        if _polling_fwdl_chksum(t, 5, 50, delay):
            ok = True
            break
    _fw_download_enable(t, False)
    ready = _fw_free_to_go(t, 10, 200, delay) if ok else False
    logger.info("FWDL %s. write_fw:%u, %dms", "success" if ready else "fail", write_fw,
                (time.perf_counter() - start) * 1000)  # [SRC] rtl8812a_hal_init.c:655-659
    # InitializeFirmwareVars8812 runs at FirmwareDownload8812 exit; its only chip
    # write is the H2C-mailbox trigger. [SRC] rtl8812a_hal_init.c:680
    t.write8(C.REG_HMETFR, 0x0F)
    return ready


# usb_halinit.c:1271-1310
def rtl8812au_hw_reset(t) -> None:
    if t.read8(C.REG_MCUFWDL) & C.BIT7:
        _8051_reset(t)
        t.write8(C.REG_MCUFWDL, 0x00)
        t.write32(C.rFPGA0_XCD_RFPara, t.read32(C.rFPGA0_XCD_RFPara) | C.BIT6)
        reg_val = t.read8(C.REG_SYS_FUNC_EN)
        reg_val &= ~(C.BIT(0) | C.BIT(1))
        t.write8(C.REG_SYS_FUNC_EN, reg_val)
        t.write8(C.REG_RF_CTRL, 0)
        t.write16(C.REG_CR, 0)
        reg_val = t.read8(C.REG_APS_FSMCO + 1)
        reg_val |= C.BIT(1)
        t.write8(C.REG_APS_FSMCO + 1, reg_val)
        reg_val = t.read8(C.REG_APS_FSMCO + 1)
        while reg_val & C.BIT(1):
            reg_val = t.read8(C.REG_APS_FSMCO + 1)
        reg_val |= C.BIT(0)
        t.write8(C.REG_APS_FSMCO + 1, reg_val)
        reg_val = t.read8(C.REG_SYS_FUNC_EN + 1)
        reg_val &= ~(C.BIT(4) | C.BIT(7))
        t.write8(C.REG_SYS_FUNC_EN + 1, reg_val)
        reg_val = t.read8(C.REG_SYS_FUNC_EN + 1)
        reg_val |= C.BIT(4) | C.BIT(7)
        t.write8(C.REG_SYS_FUNC_EN + 1, reg_val)


def bring_up(t, fw_blob: bytes, version_id: HAL_VERSION, delay=time.sleep) -> bool:
    """True once WINTINI_RDY is set."""
    # usb_halinit.c:1416-1427
    value8 = t.read8(C.REG_SYS_CLKR + 1)
    u1bRegCR = t.read8(C.REG_CR)
    logger.info(" power-on :REG_SYS_CLKR 0x09=0x%02x. REG_CR 0x100=0x%02x.", value8, u1bRegCR)
    if (value8 & C.BIT(3)) and u1bRegCR not in (0, 0xEA):
        logger.info(" MAC has already power on.")
    else:
        logger.info(" MAC has not been powered on yet.")
    rtl8812au_hw_reset(t)
    power_on(t, version_id, delay)
    init_llt(t)
    init_drop_incorrect_bulkout(t)
    return download_firmware(t, fw_blob, delay)


# usb_halinit.c:1739-1797. bMacPwrCtrlOn holds: the caller runs it only after hal_init. Both flows'
# results are ignored (:1767, :1784).
def hal_poweroff_8812au(t, bFWReady: bool) -> None:
    ori_fsmc0 = utemp = t.read16(C.REG_APS_FSMCO)
    t.write16(C.REG_APS_FSMCO, utemp & ~0x8000)
    u1bTmp = t.read8(C.REG_TX_RPT_CTRL)
    t.write8(C.REG_TX_RPT_CTRL, u1bTmp & ~C.BIT1)
    t.write8(C.REG_CR, 0x0)
    hal_pwr_seq_cmd_parsing(t, PWR_CUT_ALL_MSK, PWR_FAB_ALL_MSK, PWR_INTF_USB_MSK, LPS_ENTER_FLOW)
    if (t.read8(C.REG_MCUFWDL) & C.RAM_DL_SEL) and bFWReady:
        _8051_reset(t)
    u1bTmp = t.read8(C.REG_SYS_FUNC_EN + 1)
    t.write8(C.REG_SYS_FUNC_EN + 1, u1bTmp & ~C.BIT2)
    t.write8(C.REG_MCUFWDL, 0x00)
    hal_pwr_seq_cmd_parsing(t, PWR_CUT_ALL_MSK, PWR_FAB_ALL_MSK, PWR_INTF_USB_MSK, CARD_DISABLE_FLOW)
    if ori_fsmc0 & 0x8000:
        utemp = t.read16(C.REG_APS_FSMCO)
        t.write16(C.REG_APS_FSMCO, utemp | 0x8000)


# usb_halinit.c:1809-1856. bSupportUSB3 is FALSE on 8821U (:230-247); hwpwrp_detect defaults to 0
# (os_intfs.c:444), so rtl8812au_hw_power_down never runs.
def rtl8812au_hal_deinit(t, bBtExist: bool, bFWReady: bool) -> None:
    if not bBtExist:  # TODO: verify, untested here, needs a BT combo card
        t.write16(C.REG_GPIO_MUXCFG, t.read16(C.REG_GPIO_MUXCFG) & ~C.BIT(12))
    t.write32(C.REG_HISR0_8812, 0xFFFFFFFF)
    t.write32(C.REG_HISR1_8812, 0xFFFFFFFF)
    t.write32(C.REG_HIMR0_8812, C.IMR_DISABLED_8812)
    t.write32(C.REG_HIMR1_8812, C.IMR_DISABLED_8812)
    hal_poweroff_8812au(t, bFWReady)
