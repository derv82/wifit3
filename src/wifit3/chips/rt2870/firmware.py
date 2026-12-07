"""Firmware load for the RT2870 family.

``rt2800usb_write_firmware`` takes the first 4 KB section of ``rt2870.bin`` on RT2860/RT2872
[SRC rt2800usb.c:221-229], shipped as ``assets/rt2870_fw.bin``. ``upload`` is
``rt2800_load_firmware`` [SRC rt2800lib.c:714-792] driving ``rt2800usb_write_firmware``.
"""
from __future__ import annotations

from pathlib import Path

from . import constants as C
from .transport import RT2870Transport

_FW_FIRST_SECTION = Path(__file__).parent / "assets" / "rt2870_fw.bin"


def load_firmware_blob(chip: C.ChipInfo) -> bytes:
    """[SRC rt2800usb.c:221-229] RT2860/RT2872 (and RT3070) use the offset-0 section."""
    if not (chip.is_rt(C.RT2860) or chip.is_rt(C.RT2872) or chip.is_rt(C.RT3070)):
        raise IOError(f"rt2870: chip 0x{chip.rt:04x} needs the second rt2870.bin section")
    return _FW_FIRST_SECTION.read_bytes()


def _write_firmware(t: RT2870Transport, blob: bytes) -> None:
    """[SRC rt2800usb.c:210-265 rt2800usb_write_firmware]"""
    if t.autorun_detect():
        pass   # AutoRun NIC: firmware already resident, skip the upload  # TODO: verify, untested here
    else:
        t.register_multiwrite(C.FIRMWARE_IMAGE_BASE, blob)

    t.register_write(C.H2M_MAILBOX_CID, 0xFFFFFFFF)
    t.register_write(C.H2M_MAILBOX_STATUS, 0xFFFFFFFF)

    # Tell the device to load the firmware (long-timeout vendor request).
    if t.device_mode_sw(C.USB_MODE_FIRMWARE, timeout_ms=C.REGISTER_TIMEOUT_FIRMWARE) is None:
        raise IOError("Failed to write Firmware to device")   # rt2800usb.c:253-258
    # kernel msleep(10) here — replay/HW needs no settle.
    t.register_write(C.H2M_MAILBOX_CSR, 0)


def upload(t: RT2870Transport, blob: bytes) -> None:
    """Full firmware load orchestration [SRC rt2800lib.c:714-792 rt2800_load_firmware]."""
    # If driver doesn't wake firmware here, a re-up would hang forever.
    t.register_write(C.AUTOWAKEUP_CFG, 0x00000000)

    if not t.wait_csr_ready():
        raise IOError("rt2870: unstable hardware (MAC_CSR0 not ready before FW load)")

    # (PCI clock/power-pin setup is PCI-only; not taken on USB.)
    t.disable_wpdma()

    _write_firmware(t, blob)

    # Wait for the device to stabilize: PBF system register ready.
    for _ in range(C.REGISTER_BUSY_COUNT):
        reg = t.register_read(C.PBF_SYS_CTRL)
        if C.get_field(reg, C.PBF_SYS_CTRL_READY):
            break
    else:
        raise IOError("rt2870: PBF system register not ready after FW load")

    # Disable DMA; re-enabled later when the radio is enabled.
    t.disable_wpdma()

    # Initialize firmware: clear mailbox/agent, fire the boot signal (USB path).
    t.register_write(C.H2M_BBP_AGENT, 0)
    t.register_write(C.H2M_MAILBOX_CSR, 0)
    t.register_write(C.H2M_INT_SRC, 0)
    t.mcu_request(C.MCU_BOOT_SIGNAL, 0, 0, 0)
    # kernel msleep(1) here.
