"""Chip-access transport for the Ralink RT5372 (RT5392).

Two layers, both ported line-by-line from the mainline kernel and confirmed
against this card's cold-boot capture by ``scripts/porting/verify_pcap.py rt5372``:

* the **rt2x00usb USB layer** [SRC rt2x00usb.c / rt2x00usb.h] — the vendor
  control-transfer register access (``register_read``/``register_write`` and
  their multi-byte / busy-poll / device-mode siblings); and
* the **rt2800 indirect-register layer** [SRC rt2800lib.c] — BBP/RFCSR/MCU
  access and the small wait/disable helpers built on top of the USB layer.

The kernel keeps these in two files (rt2x00usb.c is the bus, rt2800lib.c the
chip). We co-locate them on one object because every bring-up module is handed
this one ``t`` and talks to the chip only through it — a thin shared base for a
future rt2x00 family extraction. The object is transport-agnostic: ``dev`` is a
real ``usb.core.Device`` at runtime and a replay shim under the pcap gate, and
the same code drives both.

Wire format (rt2x00usb, NOT Realtek's bRequest 0x05): the register *address*
rides in ``wIndex`` and ``wValue`` is 0; ``bRequest`` 6/7 = MULTI write/read,
1 = DEVICE_MODE. A 4-byte register access is a single MULTI transfer; anything
longer (the 4 KB firmware blob) is chunked to ``CSR_CACHE_SIZE`` bytes, exactly
as ``rt2x00usb_vendor_request_buff`` does.
"""
from __future__ import annotations

import errno
import logging
import os
import sys
import threading
import time

import usb.core

from wifit3.errors import is_device_gone

from ..log_trace import TRACE
from . import constants as C
from .constants import get_field, set_field

logger = logging.getLogger(__name__)

_TRANSPORT_FILE = os.path.normcase(__file__)


def _trace_caller() -> str:
    """First stack frame outside this transport module — the meaningful caller
    (``enable_radio_finish`` / ``config_channel`` / …) instead of an internal helper."""
    f = sys._getframe(1)
    while f is not None and os.path.normcase(f.f_code.co_filename) == _TRANSPORT_FILE:
        f = f.f_back
    return f.f_code.co_name if f is not None else "?"


def _trace_xfer(request, requesttype, value, index, data, result) -> None:
    """One TRACE line per USB control transfer: caller, op (R/W/DEV/EE), address, value.
    ``WIFIT3_LOG=trace`` only — the per-transfer preamble for diagnosing a wedge."""
    def _u32(b: bytes) -> str:
        b = bytes(b)
        return (f"=0x{int.from_bytes(b, 'little'):0{max(len(b) * 2, 2)}x}"
                if 0 < len(b) <= 4 else f"<{len(b)}B>")

    caller = _trace_caller()
    if request in (C.USB_MULTI_READ, C.USB_SINGLE_READ):
        logger.trace("[%-20s] R   0x%04x %s", caller, index, _u32(result))
    elif request in (C.USB_MULTI_WRITE, C.USB_SINGLE_WRITE):
        logger.trace("[%-20s] W   0x%04x %s", caller, index,
                     _u32(data) if not isinstance(data, int) else "")
    elif request == C.USB_DEVICE_MODE:
        logger.trace("[%-20s] DEV val=0x%04x idx=0x%04x %s", caller, value, index,
                     "(in)" if requesttype & 0x80 else "(out)")
    elif request == C.USB_EEPROM_READ:
        logger.trace("[%-20s] EEPROM <%dB>", caller, len(bytes(result)))


def rt2x00usb_find_endpoints(dev: usb.core.Device) -> tuple[int, list[int]]:
    """rx->usb_endpoint and the TX queues' usb_endpoint by qid (QID_AC_VO..QID_AC_BK), as endpoint
    addresses [SRC rt2x00usb.c:599-647]."""
    rx_usb_endpoint = 0
    tx_usb_endpoint = [0] * (C.QID_AC_BK + 1)
    queue = 0
    tx_ep_desc = 0
    for ep_desc in dev.get_active_configuration()[(0, 0)]:
        if ep_desc.bmAttributes & 0x03 != 0x02:
            continue
        if ep_desc.bEndpointAddress & 0x80:
            rx_usb_endpoint = ep_desc.bEndpointAddress
        elif queue != len(tx_usb_endpoint):
            # The 5th bulk-OUT goes to the beacon queue (rt2x00queue.c:1245, 1256); the port has none.
            tx_usb_endpoint[queue] = ep_desc.bEndpointAddress
            queue += 1
            tx_ep_desc = ep_desc.bEndpointAddress

    if not rx_usb_endpoint or not tx_usb_endpoint[0]:
        logger.error("Bulk-in/Bulk-out endpoints not found")
        raise IOError(errno.EPIPE, os.strerror(errno.EPIPE))

    for queue in range(len(tx_usb_endpoint)):
        if not tx_usb_endpoint[queue]:
            tx_usb_endpoint[queue] = tx_ep_desc
    return rx_usb_endpoint, tx_usb_endpoint


class RT5372Transport:
    def __init__(self, dev: usb.core.Device):
        self.dev = dev
        self.device_present = True   # DEVICE_STATE_PRESENT
        self.device_enabled_radio = False  # DEVICE_STATE_ENABLED_RADIO
        self.device_started = False  # DEVICE_STATE_STARTED, set once bring-up is done
        self.lna_gain = 0            # rt2x00dev->lna_gain, set by rt2800_config_lna_gain
        self.num_proto_errs = 0
        self.csr_cache = bytearray(C.CSR_CACHE_SIZE)   # csr.cache, kzalloc'd (rt2x00usb.c:775)
        self.csr_mutex = threading.Lock()               # rt2x00dev.c:1396
        self.conf_mutex = threading.Lock()              # rt2x00dev.c:1397

    # =====================================================================
    # rt2x00usb USB layer  [SRC rt2x00usb.c, rt2x00usb.h]
    # =====================================================================
    def rt2x00usb_check_usb_error(self, error: usb.core.USBError) -> bool:
        """[SRC rt2x00usb.c:23-40]. libusb reports -EPROTO as EIO."""
        if is_device_gone(error) or error.errno == errno.ENOENT:
            return True
        if not self.device_started:
            return False
        if error.errno in (errno.EIO, errno.ETIMEDOUT):
            self.num_proto_errs += 1
        else:
            self.num_proto_errs = 0
        return self.num_proto_errs > 3

    def _vendor_request(self, requesttype, request, value, index, data_or_length,
                        timeout_ms: int = C.REGISTER_TIMEOUT):
        """rt2x00usb_vendor_request: retries until ``timeout_ms`` passes; a failure is logged and
        returns None, or raises ENODEV once the device is gone. [SRC rt2x00usb.c:45-80]"""
        if not self.device_present:
            raise usb.core.USBError("device not present", errno=errno.ENODEV)
        expire = time.monotonic() + timeout_ms / 1000
        while True:
            try:
                result = self.dev.ctrl_transfer(requesttype, request, value, index,
                                                data_or_length, timeout_ms // 2)
            except usb.core.USBError as e:
                error = e
                if self.rt2x00usb_check_usb_error(e):
                    self.device_present = False
                    break
            else:
                if logger.isEnabledFor(TRACE):
                    _trace_xfer(request, requesttype, value, index, data_or_length, result)
                return result
            if time.monotonic() >= expire:
                break
        logger.error("Vendor Request 0x%02x failed for offset 0x%04x with error %d",
                     request, index, -(error.errno or errno.EIO))
        if not self.device_present:
            raise usb.core.USBError("device not present", errno=errno.ENODEV) from error
        return None

    def rt2x00usb_vendor_req_buff_lock(self, request: int, requesttype: int, offset: int,
                                       buffer: memoryview, timeout: int) -> bool:
        """[SRC rt2x00usb.c:84-112] Caller holds csr_mutex. An IN copies buffer_length bytes out of
        csr.cache, so a short completion keeps the cache's stale tail. False where the C returns < 0."""
        buffer_length = len(buffer)
        if requesttype == C.USB_VENDOR_REQUEST_OUT:
            self.csr_cache[:buffer_length] = buffer
            data_or_length = bytes(self.csr_cache[:buffer_length])
        else:
            data_or_length = buffer_length
        result = self._vendor_request(requesttype, request, 0, offset, data_or_length, timeout)
        if result is None:
            return False
        if requesttype == C.USB_VENDOR_REQUEST_IN:
            received = bytes(result)
            self.csr_cache[:len(received)] = received
            buffer[:] = self.csr_cache[:buffer_length]
        return True

    def rt2x00usb_vendor_request_buff(self, request: int, requesttype: int, offset: int,
                                      buffer: memoryview) -> bool:
        """[SRC rt2x00usb.c:114-143]"""
        ok = True
        with self.csr_mutex:
            tb = 0
            off = offset
            length = len(buffer)
            while length and ok:
                bsize = min(C.CSR_CACHE_SIZE, length)
                ok = self.rt2x00usb_vendor_req_buff_lock(request, requesttype, off,
                                                         buffer[tb:tb + bsize], C.REGISTER_TIMEOUT)
                tb += bsize
                length -= bsize
                off += bsize
        return ok

    def register_read(self, offset: int) -> int:
        """[SRC rt2x00usb.h:186-194 rt2x00usb_register_read]"""
        reg = bytearray(4)
        self.rt2x00usb_vendor_request_buff(C.USB_MULTI_READ, C.USB_VENDOR_REQUEST_IN, offset,
                                           memoryview(reg))
        return int.from_bytes(reg, "little")

    def register_read_lock(self, offset: int) -> int:
        """[SRC rt2x00usb.h:204-212 rt2x00usb_register_read_lock]"""
        reg = bytearray(4)
        self.rt2x00usb_vendor_req_buff_lock(C.USB_MULTI_READ, C.USB_VENDOR_REQUEST_IN, offset,
                                            memoryview(reg), C.REGISTER_TIMEOUT)
        return int.from_bytes(reg, "little")

    def register_write(self, offset: int, value: int) -> None:
        """[SRC rt2x00usb.h:242-250 rt2x00usb_register_write]"""
        reg = (value & 0xFFFFFFFF).to_bytes(4, "little")
        self.rt2x00usb_vendor_request_buff(C.USB_MULTI_WRITE, C.USB_VENDOR_REQUEST_OUT, offset,
                                           memoryview(reg))

    def register_write_lock(self, offset: int, value: int) -> None:
        """[SRC rt2x00usb.h:261-269 rt2x00usb_register_write_lock]"""
        reg = (value & 0xFFFFFFFF).to_bytes(4, "little")
        self.rt2x00usb_vendor_req_buff_lock(C.USB_MULTI_WRITE, C.USB_VENDOR_REQUEST_OUT, offset,
                                            memoryview(reg), C.REGISTER_TIMEOUT)

    def register_multiwrite(self, offset: int, value: bytes) -> None:
        """[SRC rt2x00usb.h:281-289 rt2x00usb_register_multiwrite]"""
        self.rt2x00usb_vendor_request_buff(C.USB_MULTI_WRITE, C.USB_VENDOR_REQUEST_OUT, offset,
                                           memoryview(bytes(value)))

    def regbusy_read(self, offset: int, field_mask: int,
                     count: int = C.REGISTER_USB_BUSY_COUNT) -> tuple[bool, int]:
        """Caller holds csr_mutex [SRC rt2x00usb.c:145-168 rt2x00usb_regbusy_read].
        Returns (not_busy, last_value)."""
        reg = 0
        for _ in range(count):
            reg = self.register_read_lock(offset)
            if not get_field(reg, field_mask):
                return True, reg
            # udelay(REGISTER_BUSY_DELAY): sub-ms, re-read with no sleep
        logger.error("Indirect register access failed: offset=0x%.08x, value=0x%.08x", offset, reg)
        return False, 0xFFFFFFFF

    def eeprom_read(self, length: int) -> bytes:
        """rt2x00usb_eeprom_read (rt2x00usb.h:170-176): one transfer from byte 0. A failure fails the
        probe (rt2800usb.c:604-607); a short read leaves the kzalloc'd tail zero (rt2x00usb.c:779)."""
        data = self._vendor_request(C.USB_VENDOR_REQUEST_IN, C.USB_EEPROM_READ,
                                    0, 0, length, C.EEPROM_TIMEOUT)
        if data is None:
            raise IOError("rt5372: EEPROM read failed")
        return bytes(data).ljust(length, b"\x00")

    def autorun_detect(self) -> int | None:
        """rt2800usb_autorun_detect (rt2800usb.c:176-203): 1 in AutoRun mode, 0 if not, None where
        the C returns ret < 0."""
        data = self._vendor_request(C.USB_VENDOR_REQUEST_IN, C.USB_DEVICE_MODE,
                                    C.USB_MODE_AUTORUN, 0, 4, C.REGISTER_TIMEOUT_FIRMWARE)
        if data is None:
            return None
        fw_mode = int.from_bytes(bytes(data), "little")
        return 1 if (fw_mode & 0x00000003) == 2 else 0

    def device_mode_sw(self, value: int, offset: int = 0,
                       timeout_ms: int = C.REGISTER_TIMEOUT) -> int | None:
        """USB_DEVICE_MODE write with no data phase — the FW-load and reset
        signals [SRC rt2x00usb.h:149-158 rt2x00usb_vendor_request_sw]."""
        return self._vendor_request(C.USB_VENDOR_REQUEST_OUT, C.USB_DEVICE_MODE,
                                    value, offset, b"", timeout_ms)

    # =====================================================================
    # rt2800 indirect-register layer  [SRC rt2800lib.c]
    # =====================================================================
    def bbp_write(self, word: int, value: int) -> None:
        """[SRC rt2800lib.c:83-106 rt2800_bbp_write]"""
        with self.csr_mutex:
            ok, reg = self.regbusy_read(C.BBP_CSR_CFG, C.BBP_CSR_CFG_BUSY)
            if ok:
                reg = 0
                reg = set_field(reg, C.BBP_CSR_CFG_VALUE, value)
                reg = set_field(reg, C.BBP_CSR_CFG_REGNUM, word)
                reg = set_field(reg, C.BBP_CSR_CFG_BUSY, 1)
                reg = set_field(reg, C.BBP_CSR_CFG_READ_CONTROL, 0)
                reg = set_field(reg, C.BBP_CSR_CFG_BBP_RW_MODE, 1)
                self.register_write_lock(C.BBP_CSR_CFG, reg)

    def bbp_read(self, word: int) -> int:
        """[SRC rt2800lib.c:108-140 rt2800_bbp_read]"""
        with self.csr_mutex:
            ok, reg = self.regbusy_read(C.BBP_CSR_CFG, C.BBP_CSR_CFG_BUSY)
            if ok:
                reg = 0
                reg = set_field(reg, C.BBP_CSR_CFG_REGNUM, word)
                reg = set_field(reg, C.BBP_CSR_CFG_BUSY, 1)
                reg = set_field(reg, C.BBP_CSR_CFG_READ_CONTROL, 1)
                reg = set_field(reg, C.BBP_CSR_CFG_BBP_RW_MODE, 1)
                self.register_write_lock(C.BBP_CSR_CFG, reg)
                ok, reg = self.regbusy_read(C.BBP_CSR_CFG, C.BBP_CSR_CFG_BUSY)
            value = get_field(reg, C.BBP_CSR_CFG_VALUE)
        return value

    def rfcsr_write(self, word: int, value: int) -> None:
        """RFCSR write, default (non-MT7620) path [SRC rt2800lib.c:142-181
        rt2800_rfcsr_write]."""
        with self.csr_mutex:
            ok, reg = self.regbusy_read(C.RF_CSR_CFG, C.RF_CSR_CFG_BUSY)
            if ok:
                reg = 0
                reg = set_field(reg, C.RF_CSR_CFG_DATA, value)
                reg = set_field(reg, C.RF_CSR_CFG_REGNUM, word)
                reg = set_field(reg, C.RF_CSR_CFG_WRITE, 1)
                reg = set_field(reg, C.RF_CSR_CFG_BUSY, 1)
                self.register_write_lock(C.RF_CSR_CFG, reg)

    def rfcsr_read(self, word: int) -> int:
        """RFCSR read, default (non-MT7620) path [SRC rt2800lib.c:223-273
        rt2800_rfcsr_read]."""
        with self.csr_mutex:
            ok, reg = self.regbusy_read(C.RF_CSR_CFG, C.RF_CSR_CFG_BUSY)
            if ok:
                reg = 0
                reg = set_field(reg, C.RF_CSR_CFG_REGNUM, word)
                reg = set_field(reg, C.RF_CSR_CFG_WRITE, 0)
                reg = set_field(reg, C.RF_CSR_CFG_BUSY, 1)
                self.register_write_lock(C.RF_CSR_CFG, reg)
                ok, reg = self.regbusy_read(C.RF_CSR_CFG, C.RF_CSR_CFG_BUSY)
            value = get_field(reg, C.RF_CSR_CFG_DATA)
        return value

    def rfcsr_write_bank(self, bank: int, reg: int, value: int) -> None:
        """[SRC rt2800lib.c:183-187 rt2800_rfcsr_write_bank]"""
        self.rfcsr_write(reg | (bank << 6), value)

    def mcu_request(self, command: int, token: int, arg0: int, arg1: int) -> None:
        """Host->MCU mailbox command [SRC rt2800lib.c:515-546 rt2800_mcu_request].

        Note the OWNER-clear poll's last value is carried into the mailbox
        write (the kernel does not zero ``reg`` before setting the fields).
        """
        with self.csr_mutex:
            ok, reg = self.regbusy_read(C.H2M_MAILBOX_CSR, C.H2M_MAILBOX_CSR_OWNER)
            if ok:
                reg = set_field(reg, C.H2M_MAILBOX_CSR_OWNER, 1)
                reg = set_field(reg, C.H2M_MAILBOX_CSR_CMD_TOKEN, token)
                reg = set_field(reg, C.H2M_MAILBOX_CSR_ARG0, arg0)
                reg = set_field(reg, C.H2M_MAILBOX_CSR_ARG1, arg1)
                self.register_write_lock(C.H2M_MAILBOX_CSR, reg)

                reg = 0
                reg = set_field(reg, C.HOST_CMD_CSR_HOST_COMMAND, command)
                self.register_write_lock(C.HOST_CMD_CSR, reg)

    def wait_csr_ready(self) -> bool:
        """Wait for stable MAC_CSR0 [SRC rt2800lib.c:549-563 rt2800_wait_csr_ready].
        Returns True on ready (kernel returns 0)."""
        for _ in range(C.REGISTER_BUSY_COUNT):
            reg = self.register_read(C.MAC_CSR0)
            if reg and reg != 0xFFFFFFFF:
                return True
            time.sleep(0.001)
        logger.error("Unstable hardware")
        return False

    def wait_wpdma_ready(self) -> bool:
        """Wait for WPDMA TX/RX idle [SRC rt2800lib.c:566-587
        rt2800_wait_wpdma_ready]. Returns True on ready."""
        for _ in range(C.REGISTER_BUSY_COUNT):
            reg = self.register_read(C.WPDMA_GLO_CFG)
            if (not get_field(reg, C.WPDMA_GLO_CFG_TX_DMA_BUSY)
                    and not get_field(reg, C.WPDMA_GLO_CFG_RX_DMA_BUSY)):
                return True
            time.sleep(0.010)
        logger.error("WPDMA TX/RX busy [0x%08x]", reg)
        return False

    def wait_bbp_rf_ready(self) -> bool:
        """Wait for BBP/RF not-busy in MAC_STATUS_CFG [SRC rt2800lib.c:2225-2241
        rt2800_wait_bbp_rf_ready]. Returns True on ready."""
        for _ in range(C.REGISTER_BUSY_COUNT):
            reg = self.register_read(C.MAC_STATUS_CFG)
            if not get_field(reg, C.MAC_STATUS_CFG_BBP_RF_BUSY):
                return True
        logger.error("BBP/RF register access failed, aborting")
        return False

    def wait_bbp_ready(self) -> bool:
        """Reactivate + wait for the BBP after FW load [SRC rt2800lib.c:2243-2265
        rt2800_wait_bbp_ready]. Returns True once BBP0 reads a sane value."""
        self.register_write(C.H2M_BBP_AGENT, 0)
        self.register_write(C.H2M_MAILBOX_CSR, 0)
        time.sleep(0.001)
        for _ in range(C.REGISTER_BUSY_COUNT):
            value = self.bbp_read(0)
            if value != 0xFF and value != 0x00:
                return True
        logger.error("BBP register access failed, aborting")
        return False

    def disable_wpdma(self) -> None:
        """[SRC rt2800lib.c:589-600 rt2800_disable_wpdma]"""
        reg = self.register_read(C.WPDMA_GLO_CFG)
        reg = set_field(reg, C.WPDMA_GLO_CFG_ENABLE_TX_DMA, 0)
        reg = set_field(reg, C.WPDMA_GLO_CFG_TX_DMA_BUSY, 0)
        reg = set_field(reg, C.WPDMA_GLO_CFG_ENABLE_RX_DMA, 0)
        reg = set_field(reg, C.WPDMA_GLO_CFG_RX_DMA_BUSY, 0)
        reg = set_field(reg, C.WPDMA_GLO_CFG_TX_WRITEBACK_DONE, 1)
        self.register_write(C.WPDMA_GLO_CFG, reg)
