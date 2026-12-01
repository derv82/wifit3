"""Synchronous USB transport for MT76x0U.

Ported from Linux mt76 (kernel v6.18) for wifit3, 2026.
Mirrors the mt76u USB-bus helpers in `driver_sources/mt76-source-v6.18/usb.c`
(mt76u_rr / mt76u_wr / mt76u_single_wr / mt76u_bulk_msg).

For M1 (FW upload → FW_READY ack) we need only:
- `read32(addr)`  — vendor IN  bReq=0x07 MULTI_READ
- `write32(addr, val)` — vendor OUT bReq=0x06 MULTI_WRITE
- `single_wr(reg, val)` — vendor OUT bReq=0x42 WRITE_FCE, 16-bit halves into wValue
- `bulk_out(ep, data)` — bulk OUT on an out_ep
- `vendor_request_out(bReq, wValue, payload)` — generic for FW_RESET + IVB_TRIGGER
- interface claim / release / dispose

Register encoding (default bus): `wValue = addr >> 16, wIndex = addr & 0xFFFF,
payload = 4 bytes little-endian`. The MT_VEND_WRITE_FCE single_wr is different —
the 32-bit value is split into TWO control transfers, low-half into wValue
with wIndex = reg, then high-half with wIndex = reg + 2. No payload either.

Per [[feedback_prefer_fork_over_base]] this is INTENTIONALLY a sibling of
chips/mt76x2u/transport.py — same protocol, fresh port. Don't `from
..mt76x2u import ...`. If we ever validate that a helper is genuinely shared
across 2+ feature-complete drivers, that's a different conversation.
"""
from __future__ import annotations

import errno
import logging
import struct
import threading
import time
from typing import Optional

import usb.core
import usb.util

from wifit3.errors import is_device_gone

from .constants import (
    MT_EP_IN_CMD_RESP,
    MT_EP_IN_MAX,
    MT_EP_OUT_INBAND_CMD,
    MT_EP_OUT_MAX,
    MT_VEND_DEV_MODE,
    MT_VEND_MULTI_READ,
    MT_VEND_MULTI_WRITE,
    MT_VEND_WRITE_FCE,
)
from .wire_format import fmt_mcu_in, fmt_mcu_out, fmt_vendor
from .wire_log import WIRE_LOG

logger = logging.getLogger(__name__)

# Match kernel __mt76u_vendor_request — [SRC] driver_sources/mt76-source-v6.18/usb.c:11-12.
# Without retry, the first vendor xfer after mt76x02u_mcu_fw_reset stalls
# because the chip is temporarily unresponsive (~10-50ms typical) while the
# MCU resets. The kernel retries through it transparently.
_DEFAULT_TIMEOUT_MS = 300       # MT_VEND_REQ_TOUT_MS
_VEND_REQ_MAX_RETRY = 10        # MT_VEND_REQ_MAX_RETRY
_VEND_RETRY_SLEEP_MS = 7.5      # midpoint of kernel usleep_range(5000, 10000)
_BULK_TIMEOUT_MS = 2000


class MT76x0UTransport:
    """Synchronous USB transport for MT76x0U.

    Owns the PyUSB Device handle, vendor-control encoding, and bulk
    write primitives. Bring-up code (firmware.py) layers on top of this.
    """

    def __init__(self, dev: usb.core.Device, timeout_ms: int = _DEFAULT_TIMEOUT_MS):
        self.dev = dev
        self.timeout_ms = timeout_ms
        self._interface_claimed = False
        self.removed = False   # MT76_REMOVED
        self.data_len = 0      # usb->data_len, filled by claim
        self.in_ep: list[int] = []    # usb->in_ep, filled by set_endpoints
        self.out_ep: list[int] = []
        self.usb_ctrl_mtx = threading.RLock()   # reentrant so rmw32 holds it across read32 + write32

    def _vendor_request(self, bmRequestType: int, bRequest: int, wValue: int, wIndex: int,
                        data_or_wLength):
        """__mt76u_vendor_request [SRC] usb.c:18-46; libusb reports -EPROTO as EIO."""
        last_error = None
        for _ in range(_VEND_REQ_MAX_RETRY):
            if self.removed:
                raise usb.core.USBError("device removed", errno=errno.ENODEV)
            try:
                return self.dev.ctrl_transfer(bmRequestType=bmRequestType, bRequest=bRequest,
                                              wValue=wValue, wIndex=wIndex,
                                              data_or_wLength=data_or_wLength,
                                              timeout=self.timeout_ms)
            except usb.core.USBError as e:
                if is_device_gone(e) or e.errno == errno.EIO:
                    self.removed = True
                    raise
                last_error = e
            time.sleep(_VEND_RETRY_SLEEP_MS / 1000)
        logger.error("vendor request req:%02x off:%04x failed:%d",
                     bRequest, wIndex, -(last_error.errno or errno.EIO))
        return None

    # ------------------------------------------------------------------
    # Interface lifecycle.
    # ------------------------------------------------------------------
    def claim(self) -> None:
        """Detach the kernel driver (Linux), then claim interface 0. Idempotent."""
        if self._interface_claimed:
            return
        maxpacket = self.dev.bMaxPacketSize0   # usb->data_len [SRC] usb.c:1083-1085
        if self.dev.speed >= usb.util.SPEED_SUPER:   # USB 3 ep0: bMaxPacketSize0 is the exponent
            maxpacket = 1 << maxpacket
        self.data_len = max(maxpacket, 32)
        # On Windows + WinUSB the configuration is already set by Zadig.
        # Skipping set_configuration here matches the mt76x2u sibling and
        # avoids a known PyUSB pitfall on WinUSB ("device or resource busy"
        # when the bound config matches the requested one).
        try:
            cfg = self.dev.get_active_configuration()
            intf = cfg[(0, 0)]
            try:
                if self.dev.is_kernel_driver_active(intf.bInterfaceNumber):
                    self.dev.detach_kernel_driver(intf.bInterfaceNumber)
                    logger.info("Detached kernel driver from interface %d",
                                intf.bInterfaceNumber)
            except (NotImplementedError, usb.core.USBError) as e:
                logger.debug("kernel-driver detach skipped: %s", e)
            usb.util.claim_interface(self.dev, intf.bInterfaceNumber)
            self._interface_claimed = True
            logger.debug("Claimed interface %d.%d",
                         intf.bInterfaceNumber, intf.bAlternateSetting)
        except usb.core.USBError as e:
            raise RuntimeError(f"Failed to claim interface: {e}") from e

    def set_endpoints(self) -> None:
        """mt76u_set_endpoints [SRC] usb.c:293: bulk endpoints in descriptor order."""
        intf = self.dev.get_active_configuration()[(0, 0)]
        in_ep: list[int] = []
        out_ep: list[int] = []
        for ep_desc in intf:
            if usb.util.endpoint_type(ep_desc.bmAttributes) != usb.util.ENDPOINT_TYPE_BULK:
                continue
            if usb.util.endpoint_direction(ep_desc.bEndpointAddress) == usb.util.ENDPOINT_IN:
                if len(in_ep) < MT_EP_IN_MAX:
                    in_ep.append(ep_desc.bEndpointAddress)
            elif len(out_ep) < MT_EP_OUT_MAX:
                out_ep.append(ep_desc.bEndpointAddress)
        if len(in_ep) != MT_EP_IN_MAX or len(out_ep) != MT_EP_OUT_MAX:
            raise RuntimeError(
                f"MT7610U: {len(in_ep)} bulk-IN / {len(out_ep)} bulk-OUT endpoints, need "
                f"{MT_EP_IN_MAX} / {MT_EP_OUT_MAX}"
            )
        self.in_ep = in_ep
        self.out_ep = out_ep

    def release(self) -> None:
        if not self._interface_claimed:
            return
        try:
            usb.util.release_interface(self.dev, 0)
        except usb.core.USBError as e:
            logger.warning("release_interface failed (ignored): %s", e)
        self._interface_claimed = False

    def dispose(self) -> None:
        self.release()
        try:
            usb.util.dispose_resources(self.dev)
        except Exception as e:
            logger.warning("dispose_resources failed (ignored): %s", e)

    # ------------------------------------------------------------------
    # Register read/write — default bus only (mt76x0u doesn't use the
    # virtual-address CFG / EEPROM buses in M1; add when M2+ needs them).
    # ------------------------------------------------------------------
    def read32(self, addr: int) -> int:
        """Read a 32-bit register via MT_VEND_MULTI_READ (bReq=0x07)."""
        wValue = (addr >> 16) & 0xFFFF
        wIndex = addr & 0xFFFF
        with self.usb_ctrl_mtx:   # mt76u_rr [SRC] usb.c:105-107
            data = self._vendor_request(0xC0, MT_VEND_MULTI_READ, wValue, wIndex, 4)   # vendor IN
            if data is None or len(data) != 4:
                return 0xFFFFFFFF          # ___mt76u_rr: data = ~0 unless ret == sizeof(__le32)
            if WIRE_LOG.enabled:
                WIRE_LOG.emit(fmt_vendor(MT_VEND_MULTI_READ, is_in=True,
                                         wValue=wValue, wIndex=wIndex,
                                         wLength=4, data=bytes(data)))
        return struct.unpack("<I", bytes(data))[0]

    def write32(self, addr: int, val: int) -> None:
        """Write a 32-bit register via MT_VEND_MULTI_WRITE (bReq=0x06)."""
        wValue = (addr >> 16) & 0xFFFF
        wIndex = addr & 0xFFFF
        payload = struct.pack("<I", val & 0xFFFFFFFF)
        with self.usb_ctrl_mtx:   # mt76u_wr [SRC] usb.c:142-144
            self._vendor_request(0x40, MT_VEND_MULTI_WRITE, wValue, wIndex, payload)   # vendor OUT
            if WIRE_LOG.enabled:
                WIRE_LOG.emit(fmt_vendor(MT_VEND_MULTI_WRITE, is_in=False,
                                         wValue=wValue, wIndex=wIndex,
                                         wLength=4, data=payload))

    def rmw32(self, addr: int, mask: int, val: int) -> int:
        """mt76u_rmw [SRC] usb.c:147-156."""
        with self.usb_ctrl_mtx:
            val |= self.read32(addr) & ~mask
            self.write32(addr, val)
        return val

    def set_bits(self, addr: int, mask: int) -> int:
        """mt76_set [SRC] mt76.h:1200."""
        return self.rmw32(addr, 0, mask)

    def clear_bits(self, addr: int, mask: int) -> int:
        """mt76_clear [SRC] mt76.h:1201."""
        return self.rmw32(addr, mask, 0)

    def mt76u_copy(self, offset: int, data: bytes) -> None:
        """mt76u_copy [SRC] usb.c:158-188: MT_VEND_MULTI_WRITE in usb->data_len batches."""
        length = (len(data) + 3) & ~3   # round_up(len, 4)
        data = data.ljust(length, b"\x00")
        i = 0
        with self.usb_ctrl_mtx:
            while i < length:
                current_batch_size = min(self.data_len, length - i)
                batch = data[i:i + current_batch_size]
                ret = self._vendor_request(0x40, MT_VEND_MULTI_WRITE, 0, (offset + i) & 0xFFFF, batch)
                if ret is None:
                    break
                if WIRE_LOG.enabled:
                    WIRE_LOG.emit(fmt_vendor(MT_VEND_MULTI_WRITE, is_in=False, wValue=0,
                                             wIndex=(offset + i) & 0xFFFF,
                                             wLength=current_batch_size, data=batch))
                i += current_batch_size

    # ------------------------------------------------------------------
    # MT_VEND_WRITE_FCE single_wr — 32-bit value split into two control
    # transfers, NO payload either time.
    # [SRC] driver_sources/mt76-source-v6.18/usb.c:215 (mt76u_single_wr).
    # ------------------------------------------------------------------
    def single_wr(self, reg: int, val: int) -> None:
        """Encode a 32-bit value via 2 control transfers (low half, then high)."""
        with self.usb_ctrl_mtx:   # [SRC] usb.c:218-225
            for offset, half in ((0, val & 0xFFFF), (2, (val >> 16) & 0xFFFF)):
                self._vendor_request(0x40, MT_VEND_WRITE_FCE, half, reg + offset, None)   # no payload
                if WIRE_LOG.enabled:
                    WIRE_LOG.emit(fmt_vendor(MT_VEND_WRITE_FCE, is_in=False,
                                             wValue=half, wIndex=reg + offset,
                                             wLength=0, data=b""))

    # ------------------------------------------------------------------
    # MT_VEND_DEV_MODE generic — FW reset and IVB trigger share this
    # bRequest; difference is wValue + payload size.
    # ------------------------------------------------------------------
    def vendor_dev_mode(self, wValue: int, payload: Optional[bytes] = None) -> None:
        data = payload if payload is not None else b""
        wLen = len(data)
        with self.usb_ctrl_mtx:   # mt76u_vendor_request [SRC] usb.c:55-59
            n = self._vendor_request(0x40, MT_VEND_DEV_MODE, wValue, 0, data if wLen else None)
        # When payload supplied, n is bytes written; when None it's 0.
        expected = wLen
        if n != expected:
            raise RuntimeError(
                f"vendor_dev_mode(wVal=0x{wValue:04x}, wLen=0x{wLen:04x}) "
                f"transferred {n} bytes, expected {expected}"
            )
        if WIRE_LOG.enabled:
            WIRE_LOG.emit(fmt_vendor(MT_VEND_DEV_MODE, is_in=False,
                                     wValue=wValue, wIndex=0,
                                     wLength=wLen, data=data))

    def bulk_out(self, ep: int, data: bytes, timeout_ms: int = _BULK_TIMEOUT_MS) -> int:
        if self.removed:
            raise usb.core.USBError("device removed", errno=errno.ENODEV)
        try:
            n = self.dev.write(ep, data, timeout=timeout_ms)
        except usb.core.USBError as e:
            if is_device_gone(e):
                self.removed = True
            raise
        if WIRE_LOG.enabled and ep == self.out_ep[MT_EP_OUT_INBAND_CMD]:
            WIRE_LOG.emit(fmt_mcu_out(data))   # fmt_mcu_out auto-detects FW chunks
        return n

    def bulk_in(self, ep: int, max_len: int, timeout_ms: int = _BULK_TIMEOUT_MS) -> bytes:
        """Read up to `max_len` bytes from a bulk-IN endpoint.

        On a timeout this raises usb.core.USBError (errno 10060 / Win, 110 / Lin).
        Callers handle that case explicitly — MCU `wait_resp` retries on timeout
        per kernel mt76x02u_mcu_wait_resp (5 attempts).
        """
        data = self.dev.read(ep, max_len, timeout=timeout_ms)
        out = bytes(data)
        if WIRE_LOG.enabled and ep == self.in_ep[MT_EP_IN_CMD_RESP]:
            WIRE_LOG.emit(fmt_mcu_in(out))
        return out

    # ------------------------------------------------------------------
    # Async wrappers for the asyncio RX drainer / TX inject from async
    # contexts. PyUSB itself is sync; run on the default executor.
    # ------------------------------------------------------------------
    async def async_bulk_in(self, ep: int, max_len: int,
                            timeout_ms: int = _BULK_TIMEOUT_MS) -> bytes:
        import asyncio
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None, lambda: self.bulk_in(ep, max_len, timeout_ms),
        )

    async def async_bulk_out(self, ep: int, data: bytes,
                             timeout_ms: int = _BULK_TIMEOUT_MS) -> int:
        import asyncio
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None, lambda: self.bulk_out(ep, data, timeout_ms),
        )
