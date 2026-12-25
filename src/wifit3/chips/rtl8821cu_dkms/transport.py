"""RTL8821CU USB transport — Realtek vendor control transfers + the 8821c
register-page-switch mirror.

Every register access is a bRequest 0x05 vendor control transfer, tried up to
MAX_USBCTRL_VENDORREQ_TIMES times (usbctrl_vendorreq): read uses
bmRequestType 0xC0, write 0x40, the 16-bit register address in wValue, wIndex 0.
[SRC] include/usb_ops.h:19-22, os_dep/linux/usb_ops_linux.c:26-260.

8821c quirk reproduced here: usbctrl_vendorreq() follows every access to an
ON-section register (addr <= 0xFF or 0x1000..0x10FF) with an extra 1-byte write
to 0x4E0 carrying the low byte of the IO buffer — the read-back value for a read,
the written value for a write. [SRC] os_dep/linux/usb_ops_linux.c:171-201. This
lives at the transport layer (below the HAL), so it is dev-centric: it calls
``dev.ctrl_transfer`` directly, which lets ``scripts/rtw88_pcap_replay.ReplayDevice``
drive the real transport unchanged and byte-check the mirror against the capture.

Shares no code with the other Realtek transports by design (anti-DRY); the
mechanism is identical but the copy is independent so a change here can't regress
a sibling card.
"""
from __future__ import annotations

import errno
import logging

import usb.core
import usb.util

from wifit3.errors import BringUpError, is_device_gone

from .dm import TrxStop, dm_rf_calibration_struct
from .rx import RXDESC_SIZE
from .watchdog import rtw_traffic_statistics
from .constants import (
    HALMAC_DMA_MAPPING_EXTRA,
    HALMAC_DMA_MAPPING_HIGH,
    HALMAC_DMA_MAPPING_LOW,
    HALMAC_DMA_MAPPING_NORMAL,
    HALMAC_PQ_MAP_BE,
    HALMAC_PQ_MAP_BK,
    HALMAC_PQ_MAP_MG,
    HALMAC_PQ_MAP_NUM,
    HALMAC_PQ_MAP_VI,
    HALMAC_PQ_MAP_VO,
    MAX_VENDOR_REQ_CMD_SIZE,
    ON_SEC_RANGES,
    REALTEK_USB_VENQT_CMD_IDX,
    REALTEK_USB_VENQT_CMD_REQ,
    REALTEK_USB_VENQT_READ,
    REALTEK_USB_VENQT_WRITE,
    REG_PAGE_SWITCH_CONFIRM,
)

logger = logging.getLogger(__name__)

CTRL_TIMEOUT_MS = 500  # [SRC] include/usb_ops_linux.h:22
MAX_USBCTRL_VENDORREQ_TIMES = 10  # [SRC] include/usb_ops_linux.h:29-31, autoconf.h:233-234
MAX_CONTINUAL_IO_ERR = 4          # [SRC] include/rtw_io.h:265-266
FW_START_ADDRESS = 0x1000         # [SRC] include/usb_ops_linux.h:19
RX_BUF_SIZE = 0x8000
RX_TIMEOUT_MS = 200
_BULK_TIMEOUT_MS = 1000
_WIFI_INTF_CLASS = 0xFF         # vendor-specific = the WiFi interface (intf 2); 0xE0 = the BT side
USB_ENDPOINT_NUMBER_MASK = 0x0F   # include/uapi/linux/usb/ch9.h
ECOMM = 70  # Linux include/uapi/asm-generic/errno.h; Python's errno lacks ECOMM on Windows

# enum RTW_USB_SPEED [SRC] include/usb_ops.h:124-129
RTW_USB_SPEED_UNKNOWN = 0
RTW_USB_SPEED_1_1 = 1
RTW_USB_SPEED_2 = 2
RTW_USB_SPEED_3 = 3
USB_SUPER_SPEED_BULK_SIZE = 1024  # [SRC] include/usb_ops.h:135-137
USB_HIGH_SPEED_BULK_SIZE = 512
USB_FULL_SPEED_BULK_SIZE = 64

# enum halmac_qsel [SRC] hal/halmac/halmac_type.h:647-668 (HALMAC_TXDESC_QSEL_* :610-630)
HALMAC_QSEL_VO = 6
HALMAC_QSEL_VI = 4
HALMAC_QSEL_BE = 0
HALMAC_QSEL_BK = 1
HALMAC_QSEL_VO_V2 = 7
HALMAC_QSEL_VI_V2 = 5
HALMAC_QSEL_BE_V2 = 3
HALMAC_QSEL_BK_V2 = 2
HALMAC_QSEL_BCN = 0x10
HALMAC_QSEL_HIGH = 0x11
HALMAC_QSEL_MGNT = 0x12
HALMAC_QSEL_CMD = 0x13


def _is_on_sec(addr: int) -> bool:
    """ON-section register: the page-switch confirm fires only for these.
    [SRC] os_dep/linux/usb_ops_linux.c:172-178 (value<0xFE00: <=0xFF or 0x1000..0x10FF)."""
    return any(lo <= addr <= hi for lo, hi in ON_SEC_RANGES)


class Rtl8821cuTransport:
    def __init__(self, dev: usb.core.Device):
        self.dev = dev
        self._in_ep = None  # bulk-IN (RX) endpoint, probed lazily
        self.RtOutPipe: list[int] = []
        self.usb_speed = RTW_USB_SPEED_UNKNOWN
        self.UsbBulkOutSize = 0
        self.pq_map = [HALMAC_DMA_MAPPING_EXTRA] * HALMAC_PQ_MAP_NUM   # halmac adapter, zeroed
        # hal->LastHMEBoxNum: the HMEBOX index rtw_halmac_send_h2c rotates through (mod 4),
        # reset to 0 after each FW download. [SRC] hal_halmac.c:4128.
        self.last_hme_box = 0
        # hal->current_band_type: the band the last channel tune left the RF in (None until the
        # first tune switches it). need_switch_band keys the band-switch sub-step off it.
        self.current_band = None
        # *dm->channel: the channel of the last tune (None until the first). The halrf thermal
        # callback reads it to pick the per-band delta-swing table.
        self.current_channel = None
        # hal->bChnlBWInitialized / CurrentCenterFrequencyIndex1: rtl8821c_handle_sw_chnl_and_set_bw
        # runs the BW set on the first set or a center-channel change.
        self.bChnlBWInitialized = False
        self.CurrentCenterFrequencyIndex1 = 0
        # hal->bSwChnl / bSetChnlBW: set by rtl8821c_handle_sw_chnl_and_set_bw, cleared once applied.
        self.bSwChnl = False
        self.bSetChnlBW = False
        # hal->bScanInProcess (*dm->is_scan_in_process, hal_dm.c:486): the real-time LCK gate.
        self.bScanInProcess = False
        # dm->api_table: what phydm_stop_ic_trx(SET) saves and REVERT restores.
        self.api_table = TrxStop()
        # dm->rf_calibrate_info: the TX power-tracking state init, band switch and watchdog share.
        self.rf_calibrate_info = dm_rf_calibration_struct()
        # dm->cck_new_agc: the CCK-AGC report-format latch (0xa9c[17]) phydm reads once at
        # odm_dm_init; the RX RSSI decode picks the CCK formula on it. Set by dm.py at init.
        self.cck_new_agc = False
        # dm->cck_agc_report_type: old-AGC CCK LNA-gain table selector (1 = 16-entry BTG table,
        # 0 = 8-entry table); phydm_cck_lna_bit_num_chk sets 1 iff default_rf_set==BTG. Set by
        # dm.py at init; defaults to 1 (the reference/BTG table). [SRC] phydm.c:180
        self.cck_agc_report_type = 1
        self.continual_io_error = 0
        self.traffic_stat = rtw_traffic_statistics()
        self.surprise_removed = False
        self.drv_stopped = False

    def usb_dvobj_init(self) -> None:
        """usb_dvobj_init [SRC] os_dep/linux/usb_intf.c:562-637: the WiFi interface's bulk-OUT pipes and
        the link speed; an unknown speed fails the probe."""
        self.RtOutPipe = []
        phost_iface = usb.util.find_descriptor(self.dev.get_active_configuration(),
                                               bInterfaceClass=_WIFI_INTF_CLASS)
        for pendp_desc in phost_iface.endpoints():
            if (usb.util.endpoint_type(pendp_desc.bmAttributes) == usb.util.ENDPOINT_TYPE_BULK
                    and usb.util.endpoint_direction(pendp_desc.bEndpointAddress) == usb.util.ENDPOINT_OUT):
                self.RtOutPipe.append(pendp_desc.bEndpointAddress & USB_ENDPOINT_NUMBER_MASK)
        speed = self.dev.speed
        if speed in (usb.util.SPEED_LOW, usb.util.SPEED_FULL):
            self.usb_speed = RTW_USB_SPEED_1_1
        elif speed == usb.util.SPEED_HIGH:
            self.usb_speed = RTW_USB_SPEED_2
        elif speed == usb.util.SPEED_SUPER:
            self.usb_speed = RTW_USB_SPEED_3
        else:
            logger.info("USB_SPEED_UNKNOWN(%x)", speed)
            self.usb_speed = RTW_USB_SPEED_UNKNOWN
            raise BringUpError("usb_dvobj_init", "UNKNOWN USB SPEED MODE, ERROR !!!")

    # --- vendor control transfers (with the ON-section page-switch mirror) ---
    def usbctrl_vendorreq(self, reqtype: int, addr: int, pdata: bytearray) -> None:
        """[SRC] os_dep/linux/usb_ops_linux.c:26-205: up to 10 tries (one from 0x1000 up), each failure
        logged, then the 0x4E0 mirror. ENODEV or 5 failures in a row mark the device removed and raise."""
        if self.surprise_removed:  # RTW_CANNOT_IO, :58-61
            raise usb.core.USBError("surprise removed", errno=errno.ENODEV)
        value = addr & 0xFFFF
        is_read = reqtype == REALTEK_USB_VENQT_READ
        length = len(pdata)
        for vendorreq_times in range(1, MAX_USBCTRL_VENDORREQ_TIMES + 1):
            io_buf = bytearray(length) if is_read else bytearray(pdata)
            try:
                result = self.dev.ctrl_transfer(reqtype, REALTEK_USB_VENQT_CMD_REQ, value,
                                                REALTEK_USB_VENQT_CMD_IDX,
                                                length if is_read else pdata, CTRL_TIMEOUT_MS)
            except usb.core.USBError as e:
                status = -(e.errno or errno.EIO)
                if is_device_gone(e):
                    self.surprise_removed = True
            else:
                status = len(result) if is_read else result
                if is_read and status > 0:
                    io_buf[:status] = bytes(result)
                if status == length:
                    if is_read:
                        pdata[:] = io_buf
                    self.continual_io_error = 0
                    break
            if length in (1, 2, 4):
                logger.info("reg 0x%x, usb %s %u fail, status:%d value=0x%x, vendorreq_times:%d",
                            value, "read" if is_read else "write", length, status,
                            int.from_bytes(pdata, "little"), vendorreq_times)
            else:
                logger.info("reg 0x%x, usb %s %u fail, status:%d, vendorreq_times:%d", value,
                            "read" if is_read else "write", length, status, vendorreq_times)
            if is_read and status > 0:
                pdata[:] = io_buf
            self.continual_io_error += 1
            if self.continual_io_error > MAX_CONTINUAL_IO_ERR:
                logger.info("[ERROR] continual_io_error:%d > %d", self.continual_io_error,
                            MAX_CONTINUAL_IO_ERR)  # core/rtw_io.c:470
                self.surprise_removed = True
                break
            if value >= FW_START_ADDRESS:
                break
        if _is_on_sec(value):
            self._mirror(io_buf[0])
        if self.surprise_removed and status != length:
            raise usb.core.USBError("surprise removed", errno=errno.ENODEV)

    def _mirror(self, low_byte: int) -> None:
        """The post-access 1-byte write to 0x4E0. 0x4E0 is not itself ON-section,
        so it does not recurse. [SRC] os_dep/linux/usb_ops_linux.c:183-200."""
        try:
            status = self.dev.ctrl_transfer(REALTEK_USB_VENQT_WRITE, REALTEK_USB_VENQT_CMD_REQ,
                                            REG_PAGE_SWITCH_CONFIRM, REALTEK_USB_VENQT_CMD_IDX,
                                            bytes([low_byte & 0xFF]), CTRL_TIMEOUT_MS)
        except usb.core.USBError as e:
            status = -(e.errno or errno.EIO)
        if status == 1:
            self.continual_io_error = 0
        else:
            logger.info("reg 0x%x, usb write 1 fail, status:%d", REG_PAGE_SWITCH_CONFIRM, status)

    def _read(self, addr: int, length: int) -> bytes:
        pdata = bytearray(length)
        self.usbctrl_vendorreq(REALTEK_USB_VENQT_READ, addr, pdata)
        return bytes(pdata)

    def read8(self, addr: int) -> int:
        return int.from_bytes(self._read(addr, 1), "little")

    def read16(self, addr: int) -> int:
        return int.from_bytes(self._read(addr, 2), "little")

    def read32(self, addr: int) -> int:
        return int.from_bytes(self._read(addr, 4), "little")

    def writeN(self, addr: int, data: bytes) -> None:
        data = bytes(data)
        if len(data) > MAX_VENDOR_REQ_CMD_SIZE:
            raise ValueError(f"vendor write {len(data)} > {MAX_VENDOR_REQ_CMD_SIZE} B")
        self.usbctrl_vendorreq(REALTEK_USB_VENQT_WRITE, addr, bytearray(data))

    def write8(self, addr: int, val: int) -> None:
        self.writeN(addr, (val & 0xFF).to_bytes(1, "little"))

    def write16(self, addr: int, val: int) -> None:
        self.writeN(addr, (val & 0xFFFF).to_bytes(2, "little"))

    def write32(self, addr: int, val: int) -> None:
        self.writeN(addr, (val & 0xFFFFFFFF).to_bytes(4, "little"))

    # --- bulk OUT (FW/TX) / bulk IN (RX) -------------------------------------
    def bulk_out(self, addr: int, data: bytes) -> None:
        """usb_write_port_not_xmitframe (FW download, H2C) on RtOutPipe[addr]. [SRC]
        hal/rtl8821c/usb/rtl8821cu_halmac.c:57-128, ffaddr2pipehdl usb_ops_linux.c:285-311."""
        self.dev.write(self.RtOutPipe[addr], data, _BULK_TIMEOUT_MS)

    def usb_write_port(self, bulkout_id: int, data: bytes) -> None:
        """TX on RtOutPipe[bulkout_id] and usb_write_port_complete's status handling; a failed write drops the
        frame. [SRC] os_dep/linux/usb_ops_linux.c:432-565,567-700."""
        if self.surprise_removed or self.drv_stopped:  # RTW_CANNOT_TX, :581-589
            raise usb.core.USBError("surprise removed or driver stopped", errno=errno.ENODEV)
        try:
            self.dev.write(self.RtOutPipe[bulkout_id], data, _BULK_TIMEOUT_MS)
        except usb.core.USBError as e:
            status = -(e.errno or errno.EIO)
            if is_device_gone(e):
                logger.info("usb_write_port, status=%d", status)  # :673
                self.surprise_removed = True
                raise
            if -status == errno.ETIMEDOUT:  # the C's URB has no timeout
                logger.info("usb_write_port, status=%d", status)
                return
            logger.info("###=> urb_write_port_complete status(%d)", status)
            if -status in (errno.EPIPE, errno.EPROTO, errno.EIO):  # libusb reports EPROTO as EIO
                pass  # sreset_set_wifi_error_status(USB_WRITE_PORT_FAIL): DBG_CONFIG_ERROR_DETECT only
            elif -status == errno.EINPROGRESS:
                pass
            elif -status == errno.ENOENT:
                logger.info("usb_write_port_complete: -ENOENT")
            elif -status == errno.ECONNRESET:
                logger.info("usb_write_port_complete: -ECONNRESET")
            elif -status == errno.ESHUTDOWN:
                self.drv_stopped = True
            else:
                self.surprise_removed = True
                logger.info("bSurpriseRemoved=TRUE")

    def _bulk_in_ep(self) -> int:
        if self._in_ep is not None:
            return self._in_ep
        cfg = self.dev.get_active_configuration()
        # This is a combo BT+WiFi card: the WiFi data path is the vendor-specific interface
        # (bInterfaceClass 0xFF); interfaces 0/1 are Bluetooth (0xE0) with their own bulk-IN
        # (0x82). Pick the WiFi interface's bulk-IN (0x84), never the BT one.
        for intf in cfg:
            if intf.bInterfaceClass != _WIFI_INTF_CLASS:
                continue
            for ep in intf:
                if (usb.util.endpoint_direction(ep.bEndpointAddress) == usb.util.ENDPOINT_IN
                        and usb.util.endpoint_type(ep.bmAttributes)
                        == usb.util.ENDPOINT_TYPE_BULK):
                    self._in_ep = ep.bEndpointAddress
                    return self._in_ep
        raise RuntimeError("RTL8821CU: no bulk-IN endpoint on the WiFi (vendor) interface")

    def bulk_in(self, size: int = RX_BUF_SIZE, timeout: int = RX_TIMEOUT_MS):
        """One blocking bulk-IN read and usb_read_port_complete's status handling [SRC] usb_ops_linux.c:964-1035.
        None on a timeout (quiet channel) or where the C resubmits; raises where it does not."""
        if self.surprise_removed or self.drv_stopped:  # RTW_CANNOT_RX. usb_ops_linux.c:1054
            raise usb.core.USBError("surprise removed or driver stopped", errno=errno.ENODEV)
        try:
            data = bytes(self.dev.read(self._bulk_in_ep(), size, timeout))
        except usb.core.USBTimeoutError:
            return None
        except usb.core.USBError as e:
            if (getattr(e, "errno", None) in (110, 10060)
                    or "timed out" in str(e).lower() or "timeout" in str(e).lower()):
                return None
            status = -(e.errno or errno.EIO)
            logger.info("###=> usb_read_port_complete => urb.status(%d)", status)
            self.continual_io_error += 1  # rtw_inc_and_chk_continual_io_error, core/rtw_io.c:463-476
            if self.continual_io_error > MAX_CONTINUAL_IO_ERR:
                logger.info("[ERROR] continual_io_error:%d > %d", self.continual_io_error,
                            MAX_CONTINUAL_IO_ERR)
                self.surprise_removed = True
            if -status in (errno.EINVAL, errno.EPIPE, errno.ENODEV, errno.ESHUTDOWN, errno.ENOENT):
                self.drv_stopped = True
                raise
            # libusb reports EPROTO/EILSEQ/ETIME/ECOMM as EIO
            if -status in (errno.EPROTO, errno.EILSEQ, errno.ETIME, ECOMM, errno.EOVERFLOW, errno.EIO):
                return None  # rtw_read_port resubmits
            if -status == errno.EINPROGRESS:
                logger.info("ERROR: URB IS IN PROGRESS!/n")
            raise
        if len(data) >= RXDESC_SIZE:  # usb_read_port_complete. usb_ops_linux.c:987
            self.continual_io_error = 0
        return data

    def close(self) -> None:
        usb.util.dispose_resources(self.dev)


def rtl8821cu_interface_configure(t) -> None:
    """UsbBulkOutSize by link speed. [SRC] hal/rtl8821c/usb/rtl8821cu_halinit.c:257-267"""
    if t.usb_speed == RTW_USB_SPEED_3:
        t.UsbBulkOutSize = USB_SUPER_SPEED_BULK_SIZE
    elif t.usb_speed == RTW_USB_SPEED_2:
        t.UsbBulkOutSize = USB_HIGH_SPEED_BULK_SIZE
    else:
        t.UsbBulkOutSize = USB_FULL_SPEED_BULK_SIZE


def rtw_halmac_usb_get_bulkout_id(t, buf: bytes) -> int:
    """rtw_halmac_usb_get_bulkout_id [SRC] hal/hal_halmac.c:5677-5693 -> get_usb_bulkout_id_88xx
    halmac_usb_88xx.c:273-345: TX-desc QSEL -> DMA mapping -> bulk-OUT id, 0 when halmac fails."""
    queue_sel = (int.from_bytes(buf[4:8], "little") >> 8) & 0x1F    # GET_TX_DESC_QSEL
    if queue_sel in (HALMAC_QSEL_VO, HALMAC_QSEL_VO_V2):
        dma_mapping = t.pq_map[HALMAC_PQ_MAP_VO]
    elif queue_sel in (HALMAC_QSEL_VI, HALMAC_QSEL_VI_V2):
        dma_mapping = t.pq_map[HALMAC_PQ_MAP_VI]
    elif queue_sel in (HALMAC_QSEL_BE, HALMAC_QSEL_BE_V2):
        dma_mapping = t.pq_map[HALMAC_PQ_MAP_BE]
    elif queue_sel in (HALMAC_QSEL_BK, HALMAC_QSEL_BK_V2):
        dma_mapping = t.pq_map[HALMAC_PQ_MAP_BK]
    elif queue_sel == HALMAC_QSEL_MGNT:
        dma_mapping = t.pq_map[HALMAC_PQ_MAP_MG]
    elif queue_sel in (HALMAC_QSEL_HIGH, HALMAC_QSEL_BCN, HALMAC_QSEL_CMD):
        dma_mapping = HALMAC_DMA_MAPPING_HIGH
    else:
        logger.error("[ERR]Qsel is out of range")
        return 0
    if dma_mapping == HALMAC_DMA_MAPPING_HIGH:
        return 0
    if dma_mapping == HALMAC_DMA_MAPPING_NORMAL:
        return 1
    if dma_mapping == HALMAC_DMA_MAPPING_LOW:
        return 2
    if dma_mapping == HALMAC_DMA_MAPPING_EXTRA:
        return 3
    logger.error("[ERR]out of range")
    return 0
