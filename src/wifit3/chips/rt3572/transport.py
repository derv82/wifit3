"""Vendor control-transfer transport for rt3572.

Mirrors the rt2x00usb register-access helpers (rt2x00usb.c:45-80,
``rt2x00usb_vendor_request``).

Wire format for a 4-byte register read/write:

    bmRequestType = 0xC0 IN / 0x40 OUT
    bRequest      = 7 (USB_MULTI_READ) / 6 (USB_MULTI_WRITE)
    wValue        = 0
    wIndex        = register address    ← address goes HERE, not in wValue
    wLength       = 4 (or longer for multi-byte writes)
    data          = u32 LE register value

**Subtle gotcha**: the kernel `rt2x00usb_vendor_request` takes
``(const u16 offset, const u16 value)`` as the 4th/5th args, but its
internal ``usb_control_msg`` call passes ``value`` to ``wValue`` and
``offset`` to ``wIndex`` — i.e. the addresses goes in **wIndex** even
though the wrapper parameter is named ``offset``. For register access,
``value`` is always 0. Verified empirically: any other ordering returns
the same stale word (e.g. 0x00020208) for every address.

EEPROM (USB_EEPROM_READ = 9) is one-shot — the kernel reads the whole
EEPROM in a single transfer with wValue=wIndex=0; the chip just
streams bytes from offset 0.

USB_DEVICE_MODE = 1 carries the "MCU boot" + "reset" signals where
the *value* goes in wValue and *mode* in wIndex (no data payload).
"""
from __future__ import annotations

import errno
import logging
import threading
import time
from typing import Sequence, Union

import usb.core

from wifit3.errors import is_device_gone

from .constants import (
    EEPROM_TIMEOUT_MS,
    QID_AC_BK,
    REGISTER_TIMEOUT_FIRMWARE_MS,
    REGISTER_TIMEOUT_MS,
    USB_DEVICE_MODE,
    USB_EEPROM_READ,
    USB_MULTI_READ,
    USB_MULTI_WRITE,
    USB_SINGLE_READ,
    USB_SINGLE_WRITE,
    USB_VENDOR_REQUEST_IN,
    USB_VENDOR_REQUEST_OUT,
)

logger = logging.getLogger(__name__)

# Kernel CSR_CACHE_SIZE (rt2x00usb.h:37). Every multi-byte register
# access (incl. the 4-KB firmware blob upload) must be chunked into
# transfers no larger than this — the chip's USB controller silently
# fails or stalls on larger control transfers. Verified empirically:
# a single 4096-byte FW upload caused USB_MODE_FIRMWARE to either time
# out or pipe-stall depending on the chip's prior state.
CSR_CACHE_SIZE = 64


def rt2x00usb_find_endpoints(dev: usb.core.Device) -> tuple[int, list[int]]:
    """rx->usb_endpoint and the TX queues' usb_endpoint by qid (QID_AC_VO..QID_AC_BK), as endpoint
    addresses."""
    rx_usb_endpoint = 0
    tx_usb_endpoint = [0] * (QID_AC_BK + 1)
    queue = 0
    tx_ep_desc = 0
    for ep_desc in dev.get_active_configuration()[(0, 0)]:
        if ep_desc.bmAttributes & 0x03 != 0x02:
            continue
        if ep_desc.bEndpointAddress & 0x80:
            rx_usb_endpoint = ep_desc.bEndpointAddress
        elif queue != len(tx_usb_endpoint):
            # The walk's 5th bulk-OUT goes to the beacon queue (rt2x00queue.c:1245), which has no port.
            tx_usb_endpoint[queue] = ep_desc.bEndpointAddress
            queue += 1
            tx_ep_desc = ep_desc.bEndpointAddress

    if not rx_usb_endpoint or not tx_usb_endpoint[0]:
        raise IOError(errno.EPIPE, "Bulk-in/Bulk-out endpoints not found")

    for queue in range(len(tx_usb_endpoint)):
        if not tx_usb_endpoint[queue]:
            tx_usb_endpoint[queue] = tx_ep_desc
    return rx_usb_endpoint, tx_usb_endpoint


class RT3572Transport:
    """Vendor control-transfer transport. Bulk endpoints are claimed by
    the rx/tx modules, not here."""

    def __init__(self, dev: usb.core.Device):
        self.dev = dev
        self.device_present = True   # DEVICE_STATE_PRESENT
        self.device_started = False  # DEVICE_STATE_STARTED, set once bring-up is done
        self.num_proto_errs = 0
        self.csr_mutex = threading.Lock()  # rt2x00dev.c:1396

    def rt2x00usb_check_usb_error(self, error: usb.core.USBError) -> bool:
        """[SRC] rt2x00usb.c:23-40. libusb has no kernel -ENOENT (its NOT_FOUND is a transient
        Windows stale handle) and reports -EPROTO as EIO."""
        if is_device_gone(error):
            return True
        if not self.device_started:
            return False
        if getattr(error, "errno", None) in (errno.EIO, errno.ETIMEDOUT):
            self.num_proto_errs += 1
        else:
            self.num_proto_errs = 0
        return self.num_proto_errs > 3

    def _vendor_request(self, requesttype, request, value, index, data_or_length,
                        timeout_ms: int = REGISTER_TIMEOUT_MS):
        """rt2x00usb_vendor_request: retries until ``timeout_ms`` passes; a failure is logged and
        returns None, or raises ENODEV once the device is gone. [SRC] rt2x00usb.c:45-80."""
        if not self.device_present:
            raise usb.core.USBError("device not present", errno=errno.ENODEV)
        expire = time.monotonic() + timeout_ms / 1000
        while True:
            try:
                return self.dev.ctrl_transfer(requesttype, request, value, index,
                                              data_or_length, timeout_ms // 2)
            except usb.core.USBError as e:
                error = e
                if self.rt2x00usb_check_usb_error(e):
                    self.device_present = False
                    break
            if time.monotonic() >= expire:
                break
        logger.error("Vendor Request 0x%02x failed for offset 0x%04x with error %d",
                     request, index, -(error.errno or errno.EIO))
        if not self.device_present:
            raise usb.core.USBError("device not present", errno=errno.ENODEV) from error
        return None

    # ---- 4-byte (32-bit) register access --------------------------------
    # wValue=0, wIndex=addr — see module docstring for the wValue/wIndex
    # gotcha. Verified empirically (any other ordering returns the same
    # 0x00020208 stale word for every address).
    def read32(self, addr: int) -> int:
        """rt2x00usb_register_read: takes csr_mutex (rt2x00usb.h:186-193, rt2x00usb.c:123)."""
        with self.csr_mutex:
            return self.read32_lock(addr)

    def read32_lock(self, addr: int) -> int:
        """rt2x00usb_register_read_lock: the caller holds csr_mutex (rt2x00usb.h:204-211)."""
        data = self._vendor_request(USB_VENDOR_REQUEST_IN, USB_MULTI_READ, 0, addr, 4)
        if data is None:
            return 0                  # rt2x00usb_register_read: reg = 0
        return int.from_bytes(bytes(data), "little")

    def write32(self, addr: int, val: int) -> None:
        """rt2x00usb_register_write: takes csr_mutex (rt2x00usb.h:242-249, rt2x00usb.c:123)."""
        with self.csr_mutex:
            self.write32_lock(addr, val)

    def write32_lock(self, addr: int, val: int) -> None:
        """rt2x00usb_register_write_lock: the caller holds csr_mutex (rt2x00usb.h:261-268)."""
        payload = bytes((
            val & 0xFF,
            (val >> 8) & 0xFF,
            (val >> 16) & 0xFF,
            (val >> 24) & 0xFF,
        ))
        self._vendor_request(USB_VENDOR_REQUEST_OUT, USB_MULTI_WRITE, 0, addr, payload)

    # ---- multi-byte write (kernel rt2x00usb_register_multiwrite) ----
    # Chunked to CSR_CACHE_SIZE (64 B) per transfer — see the
    # CSR_CACHE_SIZE comment above. Kernel does the same in
    # rt2x00usb_vendor_request_buff (rt2x00usb.c:114-143).
    def write_multi(self, addr: int, payload: Union[bytes, Sequence[int]]) -> None:
        payload = bytes(payload)
        remaining = len(payload)
        off = addr
        pos = 0
        with self.csr_mutex:
            while remaining > 0:
                bsize = min(CSR_CACHE_SIZE, remaining)
                if self._vendor_request(USB_VENDOR_REQUEST_OUT, USB_MULTI_WRITE,
                                        0, off, payload[pos:pos + bsize]) is None:
                    break
                off += bsize
                pos += bsize
                remaining -= bsize

    # ---- 1-byte register access (USB_SINGLE_*) --------------------------
    def read8(self, addr: int) -> int:
        data = self._vendor_request(USB_VENDOR_REQUEST_IN, USB_SINGLE_READ, 0, addr, 1)
        if data is None:
            return 0
        return int.from_bytes(bytes(data), "little")

    def write8(self, addr: int, val: int) -> None:
        self._vendor_request(USB_VENDOR_REQUEST_OUT, USB_SINGLE_WRITE, 0, addr, [val & 0xFF])

    # ---- EEPROM (93C66 on older chips, EFUSE-shadowed on RT5390/5592) --
    def read_eeprom(self, length: int) -> bytes:
        """rt2x00usb_eeprom_read (rt2x00usb.h:170-176): one transfer from byte 0. A short read leaves the
        kzalloc'd tail zero (rt2x00usb.c:779); a failure fails the probe (rt2800lib.c:11037-11039)."""
        data = self._vendor_request(USB_VENDOR_REQUEST_IN, USB_EEPROM_READ,
                                    0, 0, length, EEPROM_TIMEOUT_MS)
        if data is None:
            raise IOError("rt3572: USB_EEPROM_READ failed")
        return bytes(data).ljust(length, b"\x00")

    # ---- USB_DEVICE_MODE (FW boot signal + USB resets) ------------------
    def autorun_detect(self) -> int | None:
        """1 if the NIC is in AutoRun mode, 0 if not, None where the C returns ret < 0.
        [SRC] rt2800usb.c:176-203 rt2800usb_autorun_detect."""
        from .constants import USB_MODE_AUTORUN
        data = self._vendor_request(USB_VENDOR_REQUEST_IN, USB_DEVICE_MODE, USB_MODE_AUTORUN, 0, 4,
                                    REGISTER_TIMEOUT_FIRMWARE_MS)
        if data is None:
            return None
        fw_mode = int.from_bytes(bytes(data), "little")
        return 1 if (fw_mode & 0x00000003) == 2 else 0

    def set_device_mode(self, offset: int, value: int,
                        timeout_ms: int = REGISTER_TIMEOUT_MS) -> int | None:
        """USB_DEVICE_MODE vendor request with no data phase.

        Kernel uses this for:
          * USB_MODE_RESET  (req=1, val=1)
          * MCU boot signal (req=1, val=0x08)
          * USB_MODE_FIRMWARE (val=USB_MODE_FIRMWARE)
        """
        return self._vendor_request(USB_VENDOR_REQUEST_OUT, USB_DEVICE_MODE,
                                    value, offset, b"", timeout_ms)

    # ---- read/modify/write convenience ----------------------------------
    def write32_set(self, addr: int, mask: int) -> None:
        self.write32(addr, self.read32(addr) | mask)

    def write32_clr(self, addr: int, mask: int) -> None:
        self.write32(addr, self.read32(addr) & (~mask & 0xFFFFFFFF))

    def write32_mask(self, addr: int, mask: int, value: int) -> None:
        """Set the bits in ``mask`` of ``addr`` to the corresponding
        bits of ``value`` (shifted to land in ``mask``).  Mirrors the
        kernel ``rt2x00_set_field32`` helper."""
        cur = self.read32(addr)
        shift = (mask & -mask).bit_length() - 1
        new = (cur & ~mask) | ((value << shift) & mask)
        self.write32(addr, new & 0xFFFFFFFF)
