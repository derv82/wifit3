"""rt2870.bin: rt2x00lib_request_firmware (rt2x00firmware.c:20-82), rt2800_check_firmware and
rt2800_load_firmware (rt2800lib.c:628-792) driving rt2800usb_write_firmware (rt2800usb.c:210-265).
"""
from __future__ import annotations

import logging
from pathlib import Path

from . import constants as C
from .transport import RT5370Transport

logger = logging.getLogger(__name__)

FIRMWARE_RT2870 = "rt2870.bin"   # rt2800usb.h:24


def crc_ccitt(crc: int, buffer: bytes) -> int:
    """lib/crc-ccitt.c: LSB first, polynomial 0x8408."""
    for c in buffer:
        crc ^= c
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0x8408
            else:
                crc >>= 1
    return crc


def check_firmware_crc(data: bytes) -> bool:
    """[SRC rt2800lib.c:628-658 rt2800_check_firmware_crc]"""
    fw_crc = (data[-2] << 8) | data[-1]
    crc = crc_ccitt(0xFFFF, data[:-2])
    crc = ((crc & 0xFF) << 8) | (crc >> 8)   # swab16
    return fw_crc == crc


def check_firmware(rt: int, data: bytes) -> int:
    """[SRC rt2800lib.c:660-711 rt2800_check_firmware], USB path."""
    fw_len = 4096

    if len(data) != fw_len and (len(data) % fw_len) != 0:
        return C.FW_BAD_LENGTH

    if rt != C.RT2860 and rt != C.RT2872 and rt != C.RT3070 and (len(data) // fw_len) == 1:
        return C.FW_BAD_VERSION

    offset = 0
    while offset < len(data):
        if not check_firmware_crc(data[offset:offset + fw_len]):
            return C.FW_BAD_CRC
        offset += fw_len

    return C.FW_OK


def request_firmware(rt: int) -> bytes:
    """[SRC rt2x00firmware.c:20-82 rt2x00lib_request_firmware]; a bad file fails the start."""
    logger.info("Loading firmware file '%s'", FIRMWARE_RT2870)

    data = (Path(__file__).parent / "assets" / FIRMWARE_RT2870).read_bytes()
    if not data:
        raise IOError("Failed to read Firmware")

    logger.info("Firmware detected - version: %d.%d", data[-4], data[-3])

    retval = check_firmware(rt, data)
    if retval == C.FW_BAD_CRC:
        raise IOError("Firmware checksum error")
    if retval == C.FW_BAD_LENGTH:
        raise IOError(f"Invalid firmware file length (len={len(data)})")
    if retval == C.FW_BAD_VERSION:
        raise IOError("Current firmware does not support detected chipset")

    return data


def _write_firmware(t: RT5370Transport, rt: int, data: bytes) -> None:
    """[SRC rt2800usb.c:210-265 rt2800usb_write_firmware]. Its error returns are ignored by
    rt2800_load_firmware (rt2800lib.c:757), which goes on to the PBF poll."""
    if rt == C.RT2860 or rt == C.RT2872 or rt == C.RT3070:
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
        t.register_multiwrite(C.FIRMWARE_IMAGE_BASE, data[offset:offset + length])

    t.register_write(C.H2M_MAILBOX_CID, 0xFFFFFFFF)
    t.register_write(C.H2M_MAILBOX_STATUS, 0xFFFFFFFF)

    # Tell the device to load the firmware (long-timeout vendor request).
    if t.device_mode_sw(C.USB_MODE_FIRMWARE, timeout_ms=C.REGISTER_TIMEOUT_FIRMWARE) is None:
        logger.error("Failed to write Firmware to device")
        return
    # kernel msleep(10) here — replay/HW needs no settle.
    t.register_write(C.H2M_MAILBOX_CSR, 0)


def load_firmware(t: RT5370Transport, rt: int, data: bytes) -> None:
    """[SRC rt2800lib.c:714-792 rt2800_load_firmware]"""
    # If driver doesn't wake firmware here, uploading it again would hang forever.
    t.register_write(C.AUTOWAKEUP_CFG, 0x00000000)

    if not t.wait_csr_ready():
        raise IOError("rt5370: unstable hardware (MAC_CSR0 not ready before FW load)")

    # (PCI clock/power-pin setup is PCI-only; not taken on USB.)
    t.disable_wpdma()

    _write_firmware(t, rt, data)

    # Wait for the device to stabilize: PBF system register ready.
    for _ in range(C.REGISTER_BUSY_COUNT):
        reg = t.register_read(C.PBF_SYS_CTRL)
        if C.get_field(reg, C.PBF_SYS_CTRL_READY):
            break
    else:
        raise IOError("rt5370: PBF system register not ready after FW load")

    # Disable DMA; re-enabled later when the radio is enabled.
    t.disable_wpdma()

    # Initialize firmware: clear mailbox/agent, fire the boot signal (USB path).
    t.register_write(C.H2M_BBP_AGENT, 0)
    t.register_write(C.H2M_MAILBOX_CSR, 0)
    t.register_write(C.H2M_INT_SRC, 0)
    t.mcu_request(C.MCU_BOOT_SIGNAL, 0, 0, 0)
    # kernel msleep(1) here.
