"""RTL8822BU USB transport — Realtek rtw88-family vendor control transfers, with
the 8822b/8821c/8822c register-page-switch mirror.

Every register access is a bRequest 0x05 vendor control transfer, tried up to
MAX_USBCTRL_VENDORREQ_TIMES times (usbctrl_vendorreq): read uses
bmRequestType 0xC0, write 0x40, the 16-bit register address in wValue, wIndex 0.
[SRC] include/usb_ops.h:19-31, os_dep/linux/usb_ops_linux.c:26-215.

8822b quirk reproduced here: usbctrl_vendorreq() follows every access to an
"ON-section" register (addr <= 0xFF or 0x1000..0x10FF) with an extra 1-byte
write to 0x4E0 carrying the low byte of the IO buffer — the read-back value for
a read, the written value for a write. [SRC] os_dep/linux/usb_ops_linux.c:171-201.
This lives at the transport layer (below the HAL), so it is dev-centric: it calls
``dev.ctrl_transfer`` directly, which lets ``scripts/porting/rtw88_pcap_replay.ReplayDevice``
drive the real transport unchanged and byte-check the mirror against the capture.
"""
from __future__ import annotations

import errno
import logging
from dataclasses import dataclass
from typing import Callable, Optional

import usb.core
import usb.util

from wifit3.errors import is_device_gone

from .chipid import ChipVersion, HalSpec
from .dm_watchdog import DBGPORT_RELEASE, CcxInfo, DigState, DmRfCalibrationStruct, FaCnt, HalRf
from .efuse import OdmPowerTrimData
from .rx import RXDESC_SIZE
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
    HALMAC_QSEL_BE,
    HALMAC_QSEL_BE_V2,
    HALMAC_QSEL_BK,
    HALMAC_QSEL_BK_V2,
    HALMAC_QSEL_HIGH,
    HALMAC_QSEL_VI,
    HALMAC_QSEL_VI_V2,
    HALMAC_QSEL_VO,
    HALMAC_QSEL_VO_V2,
    MAX_VENDOR_REQ_CMD_SIZE,
    ON_SEC_RANGES,
    REALTEK_USB_VENQT_CMD_IDX,
    REALTEK_USB_VENQT_CMD_REQ,
    REALTEK_USB_VENQT_READ,
    REALTEK_USB_VENQT_WRITE,
    REG_PAGE_SWITCH_CONFIRM,
    RTW_USB_SPEED_1_1,
    RTW_USB_SPEED_2,
    RTW_USB_SPEED_3,
    RTW_USB_SPEED_UNKNOWN,
    RF_1T1R,
    RF_TYPE_1T1R,
    TXDESC_QSEL_BEACON,
    TXDESC_QSEL_H2C_CMD,
    TXDESC_QSEL_MGNT,
    USB_ENDPOINT_NUMBER_MASK,
    USB_FULL_SPEED_BULK_SIZE,
    USB_HIGH_SPEED_BULK_SIZE,
    USB_INTERFACE_CLASS_VENDOR,
    USB_SUPER_SPEED_BULK_SIZE,
)

logger = logging.getLogger(__name__)

CTRL_TIMEOUT_MS = 500  # [SRC] include/usb_ops_linux.h:22
MAX_USBCTRL_VENDORREQ_TIMES = 10  # [SRC] include/usb_ops_linux.h:29-31, autoconf.h:237-238
MAX_CONTINUAL_IO_ERR = 4          # [SRC] include/rtw_io.h:265-266
FW_START_ADDRESS = 0x1000         # [SRC] include/usb_ops_linux.h:19
MAX_RECVBUF_SZ = 32768       # [SRC] include/rtl8822bu_hal.h:44
RX_TIMEOUT_MS = 200
_BULK_TIMEOUT_MS = 1000


def _is_on_sec(addr: int) -> bool:
    """ON-section register: the page-switch confirm fires only for these.
    [SRC] os_dep/linux/usb_ops_linux.c:172-181 (value<0xFE00: <=0xFF or 0x1000..0x10FF)."""
    return any(lo <= addr <= hi for lo, hi in ON_SEC_RANGES)


@dataclass
class HalmacH2cInfo:
    """struct halmac_h2c_info [SRC] halmac_type.h:2135-2139"""
    buf_fs: int = 0
    buf_size: int = 0
    seq_num: int = 0


class Rtl8822buTransport:
    def __init__(self, dev: usb.core.Device):
        self.dev = dev
        self.RtInPipe: list[int] = []
        self.RtOutPipe: list[int] = []
        self.usb_speed = RTW_USB_SPEED_UNKNOWN
        self.UsbBulkOutSize = 0
        self.pq_map = [HALMAC_DMA_MAPPING_EXTRA] * HALMAC_PQ_MAP_NUM   # halmac adapter, zeroed (halmac_api.c:147-155)
        self.h2c_info = HalmacH2cInfo()  # halmac adapter, init_adapter_dynamic_param_88xx
        self.hal_spec = HalSpec()        # rtl8822b_init_hal_spec
        self.not_xmitframe_fw_dl = 0    # pHalData, zeroed
        self.LastHMEBoxNum = 0          # pHalData, zeroed
        self.version_id = ChipVersion(CUTVersion=0, RFType=RF_TYPE_1T1R)   # pHalData, zeroed
        self.PackageType = 0            # pHalData, zeroed; Hal_EfuseParsePackageType is empty (rtl8822b_ops.c:549-551)
        self.rf_type = RF_1T1R          # pHalData, zeroed
        self.trx_path_bmp = 0           # pHalData, zeroed
        self.max_tx_cnt = 0             # pHalData, zeroed
        self.txpath = 0                 # pHalData, zeroed
        self.rxpath = 0                 # pHalData, zeroed
        self.current_channel = 0        # pHalData, zeroed
        self.txpwr_pg = None            # pHalData TX power PG fields, hal_load_txpwr_info
        self.txpath_nss = [0, 0, 0, 0]  # pHalData, zeroed
        self.txpath_num_nss = [0, 0, 0, 0]   # pHalData, zeroed
        self.rfe_hwsetting_band = 0     # pHalData->odmpriv, zeroed
        self.dm_dig_table = DigState()  # pHalData->odmpriv
        self.false_alm_cnt = FaCnt()    # pHalData->odmpriv, zeroed
        self.dm_ccx_info = CcxInfo()    # pHalData->odmpriv, zeroed
        self.pre_dbg_priority = DBGPORT_RELEASE   # pHalData->odmpriv, zeroed
        self.power_trim_data = OdmPowerTrimData()  # pHalData->odmpriv, zeroed
        self.rf_table = HalRf()          # pHalData->odmpriv, zeroed
        self.rf_calibrate_info = DmRfCalibrationStruct()   # pHalData->odmpriv, zeroed
        self.phydm_sys_up_time = 0      # pHalData->odmpriv, zeroed
        self.rrsr_val_init = 0          # pHalData->odmpriv.dm_ra_table, zeroed
        self.rrsr_val_curr = 0          # pHalData->odmpriv.dm_ra_table, zeroed
        self.dynamic_rrsr_en = False    # pHalData->odmpriv.dm_ra_table, zeroed
        self.rxagg_usb_size = 0         # pHalData, zeroed (rtl8822bu_halinit.c:424-434 sets none outside NOVATEK/HISILICON)
        self.rxagg_usb_timeout = 0      # pHalData, zeroed
        self.continual_io_error = 0
        self.surprise_removed = False
        self.drv_stopped = False
        self.intf_start: Optional[Callable[[], None]] = None    # padapter->intf_start (usb_intf.c:1148)

    def usb_dvobj_init(self) -> None:
        """usb_dvobj_init [SRC] os_dep/linux/usb_intf.c:562-662: the in/out pipes of the bound interface's
        altsetting[0] and the link speed; an unknown speed fails the probe."""
        self.RtInPipe = []
        self.RtOutPipe = []
        phost_iface = usb.util.find_descriptor(self.dev.get_active_configuration(),
                                               bInterfaceClass=USB_INTERFACE_CLASS_VENDOR)
        for pendp_desc in phost_iface.endpoints():
            direction = usb.util.endpoint_direction(pendp_desc.bEndpointAddress)
            xfer_type = usb.util.endpoint_type(pendp_desc.bmAttributes)
            ep_num = pendp_desc.bEndpointAddress & USB_ENDPOINT_NUMBER_MASK
            if xfer_type == usb.util.ENDPOINT_TYPE_BULK and direction == usb.util.ENDPOINT_IN:
                self.RtInPipe.append(ep_num)
            elif xfer_type == usb.util.ENDPOINT_TYPE_INTR and direction == usb.util.ENDPOINT_IN:
                self.RtInPipe.append(ep_num)
            elif xfer_type == usb.util.ENDPOINT_TYPE_BULK and direction == usb.util.ENDPOINT_OUT:
                self.RtOutPipe.append(ep_num)
        speed = self.dev.speed
        if speed in (usb.util.SPEED_LOW, usb.util.SPEED_FULL):
            self.usb_speed = RTW_USB_SPEED_1_1
        elif speed == usb.util.SPEED_HIGH:
            self.usb_speed = RTW_USB_SPEED_2
        elif speed == usb.util.SPEED_SUPER:
            self.usb_speed = RTW_USB_SPEED_3
        else:
            logger.info("USB_SPEED_UNKNOWN(%s)", speed)
            self.usb_speed = RTW_USB_SPEED_UNKNOWN
        if self.usb_speed == RTW_USB_SPEED_UNKNOWN:
            logger.info("UNKNOWN USB SPEED MODE, ERROR !!!")
            raise RuntimeError("RTL8822BU: UNKNOWN USB SPEED MODE")

    # --- vendor control transfers (with the ON-section page-switch mirror) ---
    def usbctrl_vendorreq(self, reqtype: int, addr: int, pdata: bytearray) -> None:
        """[SRC] os_dep/linux/usb_ops_linux.c:26-215: up to 10 tries (one from 0x1000 up), each failure
        logged, then the 0x4E0 mirror. ESHUTDOWN/ENODEV or 5 failures in a row mark the device removed and raise;
        a request over MAX_VENDOR_REQ_CMD_SIZE is logged and not sent."""
        if self.surprise_removed:  # RTW_CANNOT_IO, :58-61
            raise usb.core.USBError("surprise removed", errno=errno.ENODEV)
        value = addr & 0xFFFF
        is_read = reqtype == REALTEK_USB_VENQT_READ
        length = len(pdata)
        if length > MAX_VENDOR_REQ_CMD_SIZE:
            logger.info("[usbctrl_vendorreq] Buffer len error ,vendor request failed")
            return
        for vendorreq_times in range(1, MAX_USBCTRL_VENDORREQ_TIMES + 1):
            io_buf = bytearray(length) if is_read else bytearray(pdata)
            try:
                result = self.dev.ctrl_transfer(reqtype, REALTEK_USB_VENQT_CMD_REQ, value,
                                                REALTEK_USB_VENQT_CMD_IDX,
                                                length if is_read else pdata, CTRL_TIMEOUT_MS)
            except usb.core.USBError as e:
                status = -(e.errno or errno.EIO)
                if status == -errno.ESHUTDOWN or is_device_gone(e):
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
        """The post-access write to 0x4E0. 0x4E0 is not itself ON-section, so it
        does not recurse. [SRC] os_dep/linux/usb_ops_linux.c:183-200."""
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
        hal/rtl8822b/usb/rtl8822bu_halmac.c:57-125, ffaddr2pipehdl usb_ops_linux.c:285-311."""
        if self.surprise_removed:  # not in the C, which has no RTW_CANNOT check here
            raise usb.core.USBError("surprise removed", errno=errno.ENODEV)
        self.dev.write(self.RtOutPipe[addr], data, _BULK_TIMEOUT_MS)

    def usb_write_port(self, bulkout_id: int, data: bytes) -> None:
        """TX on RtOutPipe[bulkout_id] and usb_write_port_complete's status handling; a failed write drops the
        frame. [SRC] os_dep/linux/usb_ops_linux.c:432-565,567-702, ffaddr2pipehdl :285-311."""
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
            # libusb submit-only failures, and its timeout (the C's URB has none): :671-682
            if -status in (errno.ETIMEDOUT, errno.ENOMEM, errno.EBUSY, errno.ENOSYS, errno.EINVAL):
                logger.info("usb_write_port, status=%d", status)
                return
            logger.info("###=> urb_write_port_complete status(%d)", status)
            if -status in (errno.EPIPE, errno.EPROTO, errno.EIO):  # libusb reports EPROTO as EIO
                pass  # sreset_set_wifi_error_status: DBG_CONFIG_ERROR_DETECT only (rtw_sreset.c:78-84)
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

    def bulk_in(self, size: int = MAX_RECVBUF_SZ, timeout: int = RX_TIMEOUT_MS):
        """One blocking bulk-IN read on RtInPipe[0] (ffaddr2pipehdl RECV_BULK_IN_ADDR, usb_ops_linux.c:290-291).
        None on a benign timeout (quiet channel; WinUSB reports errno 10060 with no 'timeout' substring) or a
        transfer usb_read_port_complete drops (usb_ops_linux.c:940-943)."""
        if self.surprise_removed or self.drv_stopped:  # RTW_CANNOT_RX. usb_ops_linux.c:1012
            raise usb.core.USBError("surprise removed or driver stopped", errno=errno.ENODEV)
        try:
            data = bytes(self.dev.read(self.RtInPipe[0] | usb.util.ENDPOINT_IN, size, timeout))
        except usb.core.USBTimeoutError:
            return None
        except usb.core.USBError as e:
            if (getattr(e, "errno", None) in (110, 10060)
                    or "timed out" in str(e).lower() or "timeout" in str(e).lower()):
                return None
            raise
        if len(data) > MAX_RECVBUF_SZ or len(data) < RXDESC_SIZE:
            return None
        self.continual_io_error = 0
        return data

    def close(self) -> None:
        usb.util.dispose_resources(self.dev)


def rtl8822bu_interface_configure(t) -> None:
    """UsbBulkOutSize by link speed. [SRC] hal/rtl8822b/usb/rtl8822bu_halinit.c:405-415"""
    if t.usb_speed == RTW_USB_SPEED_3:
        t.UsbBulkOutSize = USB_SUPER_SPEED_BULK_SIZE
    elif t.usb_speed == RTW_USB_SPEED_2:
        t.UsbBulkOutSize = USB_HIGH_SPEED_BULK_SIZE
    else:
        t.UsbBulkOutSize = USB_FULL_SPEED_BULK_SIZE


def rtw_usb_bulk_size_boundary(t, buf_len: int) -> bool:
    """[SRC] include/usb_ops.h:139-150"""
    if t.usb_speed == RTW_USB_SPEED_3:
        rst = buf_len % USB_SUPER_SPEED_BULK_SIZE == 0
    elif t.usb_speed == RTW_USB_SPEED_2:
        rst = buf_len % USB_HIGH_SPEED_BULK_SIZE == 0
    else:
        rst = buf_len % USB_FULL_SPEED_BULK_SIZE == 0
    return rst


def rtw_halmac_usb_get_bulkout_id(t, buf: bytes) -> int:
    """rtw_halmac_usb_get_bulkout_id [SRC] hal/hal_halmac.c:5677-5693 -> get_usb_bulkout_id_88xx
    halmac_usb_88xx.c:273-344: TX-desc QSEL -> DMA mapping -> bulk-OUT id, 0 when halmac fails."""
    queue_sel = (int.from_bytes(buf[4:8], "little") >> 8) & 0x1F    # GET_TX_DESC_QSEL
    if queue_sel in (HALMAC_QSEL_VO, HALMAC_QSEL_VO_V2):
        dma_mapping = t.pq_map[HALMAC_PQ_MAP_VO]
    elif queue_sel in (HALMAC_QSEL_VI, HALMAC_QSEL_VI_V2):
        dma_mapping = t.pq_map[HALMAC_PQ_MAP_VI]
    elif queue_sel in (HALMAC_QSEL_BE, HALMAC_QSEL_BE_V2):
        dma_mapping = t.pq_map[HALMAC_PQ_MAP_BE]
    elif queue_sel in (HALMAC_QSEL_BK, HALMAC_QSEL_BK_V2):
        dma_mapping = t.pq_map[HALMAC_PQ_MAP_BK]
    elif queue_sel == TXDESC_QSEL_MGNT:
        dma_mapping = t.pq_map[HALMAC_PQ_MAP_MG]
    elif queue_sel in (HALMAC_QSEL_HIGH, TXDESC_QSEL_BEACON, TXDESC_QSEL_H2C_CMD):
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
