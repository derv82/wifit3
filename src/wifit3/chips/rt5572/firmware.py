"""rt2870.bin firmware loader: rt2x00lib_load_firmware (rt2x00firmware.c:20-111) over
rt2800_check_firmware, rt2800_load_firmware (rt2800lib.c:660-793) and rt2800usb_write_firmware
(rt2800usb.c:210-265). The CRC is the kernel's crc_ccitt (reflected poly 0x8408, init 0xFFFF).
"""
from __future__ import annotations

import logging
import time

from .constants import (
    AUTOWAKEUP_CFG,
    FIRMWARE_IMAGE_BASE,
    H2M_BBP_AGENT,
    H2M_INT_SRC,
    H2M_MAILBOX_CID,
    H2M_MAILBOX_CSR,
    H2M_MAILBOX_STATUS,
    MCU_BOOT_SIGNAL,
    PBF_SYS_CTRL,
    PBF_SYS_CTRL_READY,
    REGISTER_BUSY_COUNT,
    REGISTER_BUSY_DELAY,
    REGISTER_TIMEOUT_FIRMWARE_MS,
    REGISTER_USB_BUSY_COUNT,
    RT_RT2860,
    RT_RT2872,
    RT_RT3070,
    USB_MODE_FIRMWARE,
)
from .transport import RT5572Transport

logger = logging.getLogger(__name__)


# ----------------------------------------------------------------------
# CRC-CCITT (Linux ``crc_ccitt`` from lib/crc-ccitt.c — LSB-first,
# reflected polynomial 0x8408, init 0xFFFF).  NOT the MSB-first
# "CCITT-FALSE / XModem" variant — they look similar but produce
# different results.  Matches the kernel
# ``crc_ccitt(~0, data, len-2)`` + ``swab16(crc)`` pattern in
# rt2800_check_firmware_crc.
# ----------------------------------------------------------------------
def _crc_ccitt(data: bytes) -> int:
    """Compute Linux-style CRC-CCITT (init 0xFFFF, reversed poly
    0x8408) over ``data``."""
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0x8408
            else:
                crc >>= 1
    return crc


def check_firmware_crc(blob_chunk: bytes) -> bool:
    """Verify the trailing 2-byte CRC of a 4096-byte FW chunk.

    Mirrors ``rt2800_check_firmware_crc`` (rt2800lib.c:628-658).  Kernel
    uses kernel-internal crc_ccitt + swab16 — we compute CRC-CCITT then
    compare against the byte-swapped trailer ``(data[-2] << 8 | data[-1])``.
    """
    expected = (blob_chunk[-2] << 8) | blob_chunk[-1]
    crc = _crc_ccitt(blob_chunk[:-2])
    # kernel does: crc = swab16(crc); return fw_crc == crc;
    # swab16(x) = ((x & 0xff) << 8) | (x >> 8)
    crc_swapped = ((crc & 0xFF) << 8) | (crc >> 8)
    return expected == crc_swapped


# ----------------------------------------------------------------------
# WPDMA disable — mirrors rt2800_disable_wpdma (rt2800lib.c:589-601)
# ----------------------------------------------------------------------
def disable_wpdma(t: RT5572Transport) -> None:
    from .constants import (
        WPDMA_GLO_CFG,
        WPDMA_GLO_CFG_ENABLE_RX_DMA,
        WPDMA_GLO_CFG_ENABLE_TX_DMA,
        WPDMA_GLO_CFG_RX_DMA_BUSY,
        WPDMA_GLO_CFG_TX_DMA_BUSY,
        WPDMA_GLO_CFG_TX_WRITEBACK_DONE,
    )
    reg = t.read32(WPDMA_GLO_CFG)
    reg &= ~(
        WPDMA_GLO_CFG_ENABLE_TX_DMA
        | WPDMA_GLO_CFG_TX_DMA_BUSY
        | WPDMA_GLO_CFG_ENABLE_RX_DMA
        | WPDMA_GLO_CFG_RX_DMA_BUSY
    )
    reg |= WPDMA_GLO_CFG_TX_WRITEBACK_DONE
    t.write32(WPDMA_GLO_CFG, reg & 0xFFFFFFFF)


# ----------------------------------------------------------------------
# wait_csr_ready — poll MAC_CSR0 until non-zero (rt2800lib.c:549-563)
# ----------------------------------------------------------------------
def wait_csr_ready(t: RT5572Transport) -> bool:
    from .constants import MAC_CSR0
    for _ in range(REGISTER_BUSY_COUNT):
        reg = t.read32(MAC_CSR0)
        if reg and reg != 0xFFFFFFFF:
            return True
        time.sleep(0.001)
    return False


# ----------------------------------------------------------------------
# MCU request — port of rt2800_mcu_request (rt2800lib.c:515-547) +
# WAIT_FOR_MCU (rt2800lib.c:62-65) which polls H2M_MAILBOX_CSR_OWNER.
# ----------------------------------------------------------------------
def _wait_for_mcu(t: RT5572Transport) -> bool:
    """Poll H2M_MAILBOX_CSR until the OWNER byte (top 8 bits) is 0
    (i.e. the MCU has consumed the previous request).  Returns True on
    success, False if the MCU never released (rt2x00usb.c:154-163)."""
    from .constants import H2M_MAILBOX_CSR_OWNER
    for _ in range(REGISTER_USB_BUSY_COUNT):
        reg = t.read32(H2M_MAILBOX_CSR)
        if not (reg & H2M_MAILBOX_CSR_OWNER):
            return True
        time.sleep(REGISTER_BUSY_DELAY / 1_000_000)   # udelay(us)
    logger.error("Indirect register access failed: offset=0x%.08x, value=0x%.08x", H2M_MAILBOX_CSR, reg)
    return False


def mcu_request(
    t: RT5572Transport,
    command: int,
    token: int = 0,
    arg0: int = 0,
    arg1: int = 0,
) -> None:
    """Send a single MCU command via the H2M_MAILBOX_CSR doorbell.
    A busy MCU drops the command; no caller sees it (rt2800lib.c:533-544)."""
    from .constants import HOST_CMD_CSR
    if not _wait_for_mcu(t):
        return

    reg = (
        (1 << 24)                            # OWNER = host
        | ((token & 0xFF) << 16)
        | ((arg1 & 0xFF) << 8)
        | (arg0 & 0xFF)
    )
    t.write32(H2M_MAILBOX_CSR, reg)
    t.write32(HOST_CMD_CSR, command & 0xFF)


def check_firmware(data: bytes, silicon_id: int) -> None:
    """rt2800_check_firmware (rt2800lib.c:660-712), USB path; raises with
    rt2x00lib_request_firmware's message for each FW_BAD_* (rt2x00firmware.c:57-71)."""
    fw_len = 4096
    if len(data) != fw_len and (len(data) % fw_len) != 0:
        raise IOError(f"Invalid firmware file length (len={len(data)})")
    if (silicon_id not in (RT_RT2860, RT_RT2872, RT_RT3070)
            and (len(data) // fw_len) == 1):
        raise IOError("Current firmware does not support detected chipset")
    offset = 0
    while offset < len(data):
        if not check_firmware_crc(data[offset:offset + fw_len]):
            raise IOError("Firmware checksum error")
        offset += fw_len


def write_firmware(t: RT5572Transport, data: bytes, silicon_id: int) -> None:
    """rt2800usb_write_firmware (rt2800usb.c:210-265). Its error returns are bare returns:
    rt2800_load_firmware ignores them and goes on to the PBF poll (rt2800lib.c:757)."""
    if silicon_id in (RT_RT2860, RT_RT2872, RT_RT3070):
        offset = 0
        length = 4096
    else:
        offset = 4096
        length = 4096

    retval = t.autorun_detect()
    if retval is None:
        return
    if retval:
        logger.info("Firmware loading not required - NIC in AutoRun mode")
    else:
        t.write_multi(FIRMWARE_IMAGE_BASE, data[offset:offset + length])

    t.write32(H2M_MAILBOX_CID, 0xFFFFFFFF)
    t.write32(H2M_MAILBOX_STATUS, 0xFFFFFFFF)

    status = t.set_device_mode(0, USB_MODE_FIRMWARE, REGISTER_TIMEOUT_FIRMWARE_MS)
    if status is None:
        logger.error("Failed to write Firmware to device")
        return

    time.sleep(0.010)
    t.write32(H2M_MAILBOX_CSR, 0)


def load_firmware(
    t: RT5572Transport,
    fw_bytes: bytes,
    *,
    silicon_id: int,
    progress_cb=None,
) -> None:
    """Check and upload rt2870.bin, then boot the MCU. Raises IOError on a bad file or a
    wait-loop timeout."""
    if progress_cb:
        progress_cb(0.00, "Verifying firmware CRC")

    logger.info("Firmware detected - version: %d.%d", fw_bytes[-4], fw_bytes[-3])
    check_firmware(fw_bytes, silicon_id)

    if progress_cb:
        progress_cb(0.10, "Resetting chip pre-FW")

    # Unconditional in the kernel — issued above the is_pci block (which guards only
    # AUX_CTRL/PWR_PIN_CFG), so it is NOT PCI-only. [SRC] rt2800lib.c:731
    t.write32(AUTOWAKEUP_CFG, 0)
    if not wait_csr_ready(t):
        raise IOError("wait_csr_ready timeout — chip never returned a valid MAC_CSR0")
    disable_wpdma(t)

    if progress_cb:
        progress_cb(0.20, "Uploading firmware")

    write_firmware(t, fw_bytes, silicon_id)

    if progress_cb:
        progress_cb(0.75, "Waiting for PBF_SYS_CTRL.READY")

    # Poll for PBF.READY — kernel uses REGISTER_BUSY_COUNT (100) with
    # 1 ms sleeps.
    for _ in range(REGISTER_BUSY_COUNT):
        reg = t.read32(PBF_SYS_CTRL)
        if reg & PBF_SYS_CTRL_READY:
            break
        time.sleep(0.001)
    else:
        raise IOError(
            "PBF_SYS_CTRL.READY never set — FW did not boot. "
            "Possible causes: wrong firmware for this chip family, "
            "or chip needs a replug."
        )

    if progress_cb:
        progress_cb(0.90, "Sending MCU_BOOT_SIGNAL")

    # Final init shim per rt2800_load_firmware tail.
    disable_wpdma(t)
    t.write32(H2M_BBP_AGENT, 0)
    t.write32(H2M_MAILBOX_CSR, 0)
    t.write32(H2M_INT_SRC, 0)
    mcu_request(t, MCU_BOOT_SIGNAL, token=0, arg0=0, arg1=0)
    time.sleep(0.001)

    if progress_cb:
        progress_cb(1.00, "Firmware booted")


def load_firmware_blob() -> bytes:
    """FIRMWARE_RT2870 (rt2800usb.h:24), shipped unmodified."""
    from pathlib import Path
    fw_path = Path(__file__).parent / "assets" / "rt2870.bin"
    return fw_path.read_bytes()
