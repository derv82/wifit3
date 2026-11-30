"""Synchronous USB transport for MT76x2U.

SPDX-License-Identifier: GPL-2.0-or-later
Ported from Linux mt76 (kernel v6.18) by wifit3, 2026.

Mirrors the mt76u USB-bus helpers in
``driver_sources/mt76-source-v6.18/usb.c`` (mt76u_rr / mt76u_wr / mt76u_single_wr).

Register access is virtual-addressed: the top 2 bits select a bus
(`MT_VEND_TYPE_EEPROM` / `MT_VEND_TYPE_CFG` / default), which in turn picks
the vendor bRequest:

    default    -> bReq = 0x07 read / 0x06 write   (MT_VEND_MULTI_*)
    CFG bus    -> bReq = 0x47 read / 0x46 write   (MT_VEND_*_CFG)
    EEPROM bus -> bReq = 0x09 read only           (MT_VEND_READ_EEPROM)

After stripping the bus marker, the 32-bit address is encoded as
wValue = addr >> 16, wIndex = addr & 0xFFFF. Read/write payload is 4 bytes
little-endian.

The FW upload uses ``single_wr`` — a 2-control-transfer split where val
itself is encoded into wValue (low 16 bits, then high 16 bits) and there is
NO data payload. See ``mt76u_single_wr`` in usb.c:215.
"""
from __future__ import annotations

import asyncio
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
    MT_EP_IN_MAX,
    MT_EP_OUT_MAX,
    MT_VEND_MULTI_READ,
    MT_VEND_MULTI_WRITE,
    MT_VEND_READ_CFG,
    MT_VEND_READ_EEPROM,
    MT_VEND_TYPE_CFG,
    MT_VEND_TYPE_EEPROM,
    MT_VEND_TYPE_MASK,
    MT_VEND_WRITE_CFG,
    MT_VEND_WRITE_FCE,
)

logger = logging.getLogger(__name__)

_DEFAULT_TIMEOUT_MS = 300       # MT_VEND_REQ_TOUT_MS [SRC] usb.c:12
_VEND_REQ_MAX_RETRY = 10        # MT_VEND_REQ_MAX_RETRY [SRC] usb.c:11
_VEND_RETRY_SLEEP_MS = 7.5      # usleep_range(5000, 10000)
_BULK_TIMEOUT_MS = 2000


class MT76x2UTransport:
    """USB transport for MT76x2U.

    Owns the PyUSB Device handle, vendor-control encoding, and bulk
    read/write primitives. Bring-up code (firmware.py, mac.py, ...)
    layers on top of this.
    """

    def __init__(self, dev: usb.core.Device, timeout_ms: int = _DEFAULT_TIMEOUT_MS):
        self.dev = dev
        self.timeout_ms = timeout_ms
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self.removed = False   # MT76_REMOVED
        self.in_ep: list[int] = []    # usb->in_ep, filled by set_endpoints
        self.out_ep: list[int] = []
        self.data_len = 0      # usb->data_len, filled by set_endpoints
        self.usb_ctrl_mtx = threading.RLock()   # reentrant so rmw32 holds it across read32 + write32

    # ------------------------------------------------------------------
    # Register read/write — virtual-address-aware routing.
    # ------------------------------------------------------------------
    def read32(self, addr: int) -> int:
        """Read a 32-bit register. Top 2 bits of `addr` select the bus."""
        bus = addr & MT_VEND_TYPE_MASK
        plain_addr = addr & ~MT_VEND_TYPE_MASK
        if bus == MT_VEND_TYPE_EEPROM:
            req = MT_VEND_READ_EEPROM
        elif bus == MT_VEND_TYPE_CFG:
            req = MT_VEND_READ_CFG
        else:
            req = MT_VEND_MULTI_READ
        with self.usb_ctrl_mtx:   # mt76u_rr [SRC] usb.c:105-107
            data = self._ctrl_in(req, plain_addr >> 16, plain_addr & 0xFFFF, 4)
        if data is None or len(data) < 4:
            return 0xFFFFFFFF          # ___mt76u_rr: data = ~0 unless ret == sizeof(__le32)
        return struct.unpack("<I", bytes(data))[0]

    def write32(self, addr: int, val: int) -> None:
        """Write a 32-bit register. Top 2 bits of `addr` select the bus."""
        bus = addr & MT_VEND_TYPE_MASK
        plain_addr = addr & ~MT_VEND_TYPE_MASK
        if bus == MT_VEND_TYPE_CFG:
            req = MT_VEND_WRITE_CFG
        else:
            req = MT_VEND_MULTI_WRITE
        payload = struct.pack("<I", val & 0xFFFFFFFF)
        with self.usb_ctrl_mtx:   # mt76u_wr [SRC] usb.c:142-144
            self._ctrl_out(req, plain_addr >> 16, plain_addr & 0xFFFF, payload)

    def rmw32(self, addr: int, mask: int, val: int) -> int:
        with self.usb_ctrl_mtx:   # mt76u_rmw [SRC] usb.c:150-153
            cur = self.read32(addr)
            new = (cur & ~mask) | (val & mask)
            self.write32(addr, new)
        return new

    def mt76u_copy(self, offset: int, data: bytes) -> None:
        """mt76u_copy [SRC] usb.c:158-188: MT_VEND_MULTI_WRITE in usb->data_len batches."""
        length = (len(data) + 3) & ~3   # round_up(len, 4)
        data = data.ljust(length, b"\x00")
        i = 0
        with self.usb_ctrl_mtx:
            while i < length:
                current_batch_size = min(self.data_len, length - i)
                ret = self._vendor_request(0x40, MT_VEND_MULTI_WRITE, 0, (offset + i) & 0xFFFF,
                                           data[i:i + current_batch_size])
                if ret is None:
                    break
                i += current_batch_size

    # ------------------------------------------------------------------
    # FW upload helpers.
    # ------------------------------------------------------------------
    def single_wr_fce(self, addr: int, val: int) -> None:
        """Write a 32-bit value to an FCE register as TWO control transfers.

        Per ``mt76u_single_wr`` (driver_sources/mt76-source-v6.18/usb.c:215),
        FCE register programming during FW upload uses a peculiar encoding:
        the 32-bit value is split across two control transfers, each with
        the value-half in wValue and NO data payload.

            xfer 1: wValue = val & 0xFFFF,  wIndex = addr+0
            xfer 2: wValue = val >> 16,     wIndex = addr+2

        This is the ONLY caller of MT_VEND_WRITE_FCE — used solely to
        program MT_FCE_DMA_ADDR (0x0230) and MT_FCE_DMA_LEN (0x0234) for
        each ROM-patch / ILM / DLM chunk.
        """
        with self.usb_ctrl_mtx:   # mt76u_single_wr [SRC] usb.c:218-225
            self._ctrl_out_no_payload(MT_VEND_WRITE_FCE, val & 0xFFFF, addr)
            self._ctrl_out_no_payload(MT_VEND_WRITE_FCE, (val >> 16) & 0xFFFF, addr + 2)

    def vendor_dev_mode(self, wvalue: int) -> None:
        """Issue a vendor MT_VEND_DEV_MODE (bReq=0x01) with no payload.

        Used for FW reset (wValue=0x0001) and IVB trigger (wValue=0x0012).
        """
        with self.usb_ctrl_mtx:   # mt76u_vendor_request [SRC] usb.c:55-59
            ret = self._ctrl_out_no_payload(0x01, wvalue, 0)
        if ret is None:
            raise RuntimeError(f"vendor_dev_mode(0x{wvalue:04x}) failed")

    # ------------------------------------------------------------------
    # Bulk OUT / IN.
    # ------------------------------------------------------------------
    def write_bulk(self, ep: int, data: bytes,
                   timeout_ms: int = _BULK_TIMEOUT_MS) -> int:
        if self.removed:
            raise usb.core.USBError("device removed", errno=errno.ENODEV)
        try:
            return self.dev.write(ep, data, timeout=timeout_ms)
        except usb.core.USBError as e:
            if is_device_gone(e):
                self.removed = True
            raise

    def read_bulk(self, ep: int, length: int,
                  timeout_ms: int = _BULK_TIMEOUT_MS) -> bytes:
        return bytes(self.dev.read(ep, length, timeout=timeout_ms))

    # ------------------------------------------------------------------
    # Async wrappers (for use from asyncio code paths).
    # ------------------------------------------------------------------
    def _ensure_loop(self) -> asyncio.AbstractEventLoop:
        if self._loop is None:
            self._loop = asyncio.get_running_loop()
        return self._loop

    async def async_write_bulk(self, ep: int, data: bytes,
                               timeout_ms: int = _BULK_TIMEOUT_MS) -> int:
        loop = self._ensure_loop()
        return await loop.run_in_executor(
            None, lambda: self.write_bulk(ep, data, timeout_ms)
        )

    async def async_read_bulk(self, ep: int, length: int,
                              timeout_ms: int = _BULK_TIMEOUT_MS) -> bytes:
        loop = self._ensure_loop()
        return await loop.run_in_executor(
            None, lambda: self.read_bulk(ep, length, timeout_ms)
        )

    # ------------------------------------------------------------------
    # Internal control-transfer helpers.
    # ------------------------------------------------------------------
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
        logger.error("vendor request req:%02x off:%04x failed: %s", bRequest, wIndex, last_error)
        return None

    def _ctrl_in(self, bReq: int, wValue: int, wIndex: int, wLength: int) -> Optional[bytes]:
        data = self._vendor_request(0xC0, bReq, wValue, wIndex, wLength)   # vendor IN
        return None if data is None else bytes(data)

    def _ctrl_out(self, bReq: int, wValue: int, wIndex: int, payload: bytes) -> None:
        self._vendor_request(0x40, bReq, wValue, wIndex, payload)          # vendor OUT

    def _ctrl_out_no_payload(self, bReq: int, wValue: int, wIndex: int) -> Optional[int]:
        return self._vendor_request(0x40, bReq, wValue, wIndex, b"")

    def set_endpoints(self) -> None:
        """mt76u_init's data_len [SRC] usb.c:1083-1085, then mt76u_set_endpoints [SRC] usb.c:293."""
        maxpacket = self.dev.bMaxPacketSize0
        if self.dev.speed >= usb.util.SPEED_SUPER:   # USB 3 ep0: bMaxPacketSize0 is the exponent
            maxpacket = 1 << maxpacket
        self.data_len = max(maxpacket, 32)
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
                f"MT7612U: {len(in_ep)} bulk-IN / {len(out_ep)} bulk-OUT endpoints, need "
                f"{MT_EP_IN_MAX} / {MT_EP_OUT_MAX} (not in wireless mode? replug)"
            )
        self.in_ep = in_ep
        self.out_ep = out_ep
