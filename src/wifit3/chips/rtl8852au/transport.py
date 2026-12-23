"""USB register I/O and setup of the rtw89 driver (usb.c), with the rtw89_raw_io helpers on top (core.h)."""
import errno
import logging
from collections import deque
from typing import Optional

import usb.core
import usb.util

from wifit3.errors import is_device_gone

from .bitfield import u32_encode_bits, u32_get_bits, u32_replace_bits
from .constants import (
    B_AX_CMAC_ALLCKEN, B_AX_EP_IDX, B_AX_FORCE_U3_CK, B_AX_HCI_RXDMA_EN, B_AX_HCI_TXDMA_EN, B_AX_MATCH_CNT,
    B_AX_NO_PDN_CHIPOFF_V1, B_AX_RSM_EN_V1, B_AX_RXAGG_0_BUF_SZ_4K, B_AX_RXAGG_0_EN, B_AX_RXAGG_0_NUM_TH,
    B_AX_RXAGG_0_TIME_32US_TH, B_AX_R_USBIO_MODE, B_AX_SSPHY_LFPS_FILTER, B_AX_USB23_SW_MODE_V1, B_AX_USB2_FORCE,
    B_AX_USB3_FORCE, B_AX_USB3_USB2_TRANSITION, B_AX_USBRX_RST, B_AX_USBTX_RST, MAC_REG_POOL_COUNT, NUMP,
    RTW89_MAX_BULKIN_NUM, RTW89_MAX_BULKOUT_NUM, RTW89_MAX_ENDPOINT_NUM, RTW89_R32_DEAD, RTW89_TXCH_NUM,
    RTW89_USB_RECVBUF_SZ, RTW89_USB_VENQT, RTW89_USB_VENQT_READ, RTW89_USB_VENQT_WRITE, R_AX_CK_EN, R_AX_CMAC_REG_END,
    R_AX_CMAC_REG_START, R_AX_PAD_CTRL2, R_AX_RXAGG_0, R_AX_RXDMA_SETTING, USB11_BULKSIZE, USB2_BULKSIZE, USB3_BULKSIZE,
    USB_MODE_U3, USB_SWITCH_DELAY, sizeof_rtw89_rxdesc_short,
)
from .tables import rtw89_usb_info

logger = logging.getLogger(__name__)


def ACCESS_CMAC(addr: int) -> bool:
    return R_AX_CMAC_REG_START <= addr <= R_AX_CMAC_REG_END


class RTL8852AUTransport:
    """struct rtw89_usb. Methods are the C functions without their rtw89_ / rtw89_usb_ prefix."""

    def __init__(self, udev: usb.core.Device, info: rtw89_usb_info) -> None:
        self.udev = udev
        self.info = info
        self.unplugged = False          # RTW89_FLAG_UNPLUGGED
        self.continual_io_error = 0
        self.in_pipe: list[int] = []    # endpoint addresses; the C keeps the endpoint numbers
        # ms. A timeout in the middle of a transfer cuts it in two and loses packets: a longer one rarely hits.
        self.rx_timeout = 1000
        self.out_pipe: list[int] = []
        self.out_maxpacket: dict[int, int] = {}     # wMaxPacketSize per out_pipe endpoint
        self.tx_queue: list[deque[bytes]] = [deque() for _ in range(RTW89_TXCH_NUM)]

    def parse(self, intf: usb.core.Interface) -> None:
        """Raises ValueError where the C returns -EINVAL."""
        if intf.bNumEndpoints > RTW89_MAX_ENDPOINT_NUM:
            raise ValueError(f"found {intf.bNumEndpoints} endpoints, expected {RTW89_MAX_ENDPOINT_NUM} max")
        in_pipe: list[int] = []
        out_pipe: list[int] = []
        out_maxpacket: dict[int, int] = {}
        for endpoint in intf:
            if usb.util.endpoint_type(endpoint.bmAttributes) != usb.util.ENDPOINT_TYPE_BULK:
                continue
            address = endpoint.bEndpointAddress
            if usb.util.endpoint_direction(address) == usb.util.ENDPOINT_IN:
                if len(in_pipe) >= RTW89_MAX_BULKIN_NUM:
                    raise ValueError(f"found more than {RTW89_MAX_BULKIN_NUM} bulk in endpoint")
                in_pipe.append(address)
            else:
                if len(out_pipe) >= RTW89_MAX_BULKOUT_NUM:
                    raise ValueError(f"found more than {RTW89_MAX_BULKOUT_NUM} bulk out endpoints")
                out_pipe.append(address)
                out_maxpacket[address] = endpoint.wMaxPacketSize
        if not in_pipe:
            raise ValueError("no bulk in endpoints found")
        if not out_pipe:
            raise ValueError("no bulk out endpoints found")
        if len(out_pipe) <= max(self.info.bulkout_id):
            # The C sends to endpoint 0 instead (usb.c:282), where every transfer fails.
            raise ValueError(f"found {len(out_pipe)} bulk out endpoints, expected {max(self.info.bulkout_id) + 1}")
        self.in_pipe = in_pipe
        self.out_pipe = out_pipe
        self.out_maxpacket = out_maxpacket

    def vendorreq(self, addr: int, data: bytes, length: int, reqtype: int, warn: bool = True) -> bytes:
        """__rtw89_usb_vendorreq. Raises ENODEV once the device is unplugged, where the C returns."""
        if self.unplugged:
            raise usb.core.USBError("device unplugged", errno=errno.ENODEV)
        value = addr & 0xFFFF
        index = (addr >> 16) & 0xFF
        is_read = reqtype == RTW89_USB_VENQT_READ
        result = bytes(length)
        for attempt in range(10):
            try:
                transferred = self.udev.ctrl_transfer(reqtype, RTW89_USB_VENQT, value, index,
                                                      length if is_read else data, 500)
            except usb.core.USBError as e:
                if is_device_gone(e):
                    self.unplugged = True
                    raise
                if warn:
                    logger.warning("usb %s%u 0x%x fail ret=%d value=0x%x attempt=%d",
                                   "read" if is_read else "write", length * 8, addr,
                                   -(e.errno or errno.EIO), int.from_bytes(data, "little"), attempt)
            else:
                ret = len(transferred) if is_read else transferred
                if is_read and ret > 0:
                    result = bytes(transferred).ljust(length, b"\0")
                if ret == length:
                    self.continual_io_error = 0
                    break
            self.continual_io_error += 1
            if self.continual_io_error > 4:
                self.unplugged = True
                raise usb.core.USBError("device unplugged", errno=errno.ENODEV)
        return result

    def read_cmac(self, addr: int) -> int:
        addr32 = addr & ~0x3
        shift = (addr & 0x3) * 8
        count = 0
        while True:
            val32 = int.from_bytes(self.vendorreq(addr32, b"", 4, RTW89_USB_VENQT_READ), "little")
            if val32 != RTW89_R32_DEAD:
                break
            if count >= MAC_REG_POOL_COUNT:
                logger.warning("read_cmac: addr %#x = %#x", addr32, val32)
                break
            self.write32(R_AX_CK_EN, B_AX_CMAC_ALLCKEN)
            count += 1
        return val32 >> shift

    def read8(self, addr: int) -> int:
        if ACCESS_CMAC(addr):
            return self.read_cmac(addr) & 0xFF
        return self.vendorreq(addr, b"", 1, RTW89_USB_VENQT_READ)[0]

    def read16(self, addr: int) -> int:
        if ACCESS_CMAC(addr):
            return self.read_cmac(addr) & 0xFFFF
        return int.from_bytes(self.vendorreq(addr, b"", 2, RTW89_USB_VENQT_READ), "little")

    def read32(self, addr: int) -> int:
        if ACCESS_CMAC(addr):
            return self.read_cmac(addr)
        return int.from_bytes(self.vendorreq(addr, b"", 4, RTW89_USB_VENQT_READ), "little")

    def write8(self, addr: int, val: int) -> None:
        self.vendorreq(addr, (val & 0xFF).to_bytes(1, "little"), 1, RTW89_USB_VENQT_WRITE)

    def write16(self, addr: int, val: int) -> None:
        self.vendorreq(addr, (val & 0xFFFF).to_bytes(2, "little"), 2, RTW89_USB_VENQT_WRITE)

    def write32(self, addr: int, val: int) -> None:
        self.vendorreq(addr, (val & 0xFFFFFFFF).to_bytes(4, "little"), 4, RTW89_USB_VENQT_WRITE)

    def write32_quiet(self, addr: int, val: int) -> None:
        self.vendorreq(addr, (val & 0xFFFFFFFF).to_bytes(4, "little"), 4, RTW89_USB_VENQT_WRITE,
                       warn=False)

    # core.h:8457-8646. rtw89_write* resolve to rtw89_raw_io: support_fw_cmd_ofld is false (fw.c:13642).

    def write8_set(self, addr: int, bit: int) -> None:
        self.write8(addr, self.read8(addr) | bit)

    def write16_set(self, addr: int, bit: int) -> None:
        self.write16(addr, self.read16(addr) | bit)

    def write32_set(self, addr: int, bit: int) -> None:
        self.write32(addr, self.read32(addr) | bit)

    def write8_clr(self, addr: int, bit: int) -> None:
        self.write8(addr, self.read8(addr) & ~bit)

    def write16_clr(self, addr: int, bit: int) -> None:
        self.write16(addr, self.read16(addr) & ~bit)

    def write32_clr(self, addr: int, bit: int) -> None:
        self.write32(addr, self.read32(addr) & ~bit)

    def read8_mask(self, addr: int, mask: int) -> int:
        return u32_get_bits(self.read8(addr), mask)

    def read32_mask(self, addr: int, mask: int) -> int:
        return u32_get_bits(self.read32(addr), mask)

    def write8_mask(self, addr: int, mask: int, data: int) -> None:
        self.write8(addr, u32_replace_bits(self.read8(addr), data, mask & 0xFF))

    def write16_mask(self, addr: int, mask: int, data: int) -> None:
        self.write16(addr, u32_replace_bits(self.read16(addr), data, mask & 0xFFFF))

    def write32_mask(self, addr: int, mask: int, data: int) -> None:
        if addr & 0x3:
            logger.warning("should be 4-byte aligned, addr = 0x%08x", addr)
        self.write32(addr, u32_replace_bits(self.read32(addr), data, mask))

    def switch_mode_ax(self) -> bool:
        """True if the switch was written: the card then re-enumerates."""
        pad_ctrl2 = self.read32(R_AX_PAD_CTRL2)
        logger.debug("switch_mode_ax: pad_ctrl2: %#x", pad_ctrl2)

        # Already tried to switch but it's a USB 2 port.
        if u32_get_bits(pad_ctrl2, B_AX_MATCH_CNT) == USB_SWITCH_DELAY:
            return False

        # Add delay to prevent some platforms would not detect USB switch
        pad_ctrl2 = u32_replace_bits(pad_ctrl2, USB_SWITCH_DELAY, B_AX_MATCH_CNT)
        pad_ctrl2 &= ~(B_AX_FORCE_U3_CK | B_AX_USB2_FORCE | B_AX_USB3_FORCE | B_AX_USB3_USB2_TRANSITION)
        pad_ctrl2 = u32_replace_bits(pad_ctrl2, USB_MODE_U3, B_AX_USB23_SW_MODE_V1)
        pad_ctrl2 |= B_AX_NO_PDN_CHIPOFF_V1 | B_AX_RSM_EN_V1
        try:
            self.write32_quiet(R_AX_PAD_CTRL2, pad_ctrl2)
        except usb.core.USBError:
            pass    # usb.c:1145 ignores the result: the card may drop off before it completes the write
        return True

    def ops_mac_pre_init(self) -> None:
        self.write32_set(self.info.usb_host_request_2, B_AX_R_USBIO_MODE)

        # fix USB IO hang suggest by chihhanli@realtek.com
        self.write32_clr(self.info.usb_wlan0_1, B_AX_USBRX_RST | B_AX_USBTX_RST)

        val32 = self.read32(self.info.hci_func_en)
        val32 &= ~(B_AX_HCI_RXDMA_EN | B_AX_HCI_TXDMA_EN)
        self.write32(self.info.hci_func_en, val32)

        val32 |= B_AX_HCI_RXDMA_EN | B_AX_HCI_TXDMA_EN
        self.write32(self.info.hci_func_en, val32)
        # fix USB TRX hang suggest by chihhanli@realtek.com

    def rx_agg_cfg_v1(self) -> None:
        self.write32(R_AX_RXAGG_0, u32_encode_bits(1, B_AX_RXAGG_0_EN) | u32_encode_bits(0, B_AX_RXAGG_0_NUM_TH)
                     | u32_encode_bits(32, B_AX_RXAGG_0_TIME_32US_TH) | u32_encode_bits(5, B_AX_RXAGG_0_BUF_SZ_4K))

    def ops_mac_post_init(self) -> None:
        self.write32_clr(self.info.usb3_mac_npi_config_intf_0, B_AX_SSPHY_LFPS_FILTER)

        if self.udev.speed == usb.util.SPEED_SUPER:
            self.write8(R_AX_RXDMA_SETTING, USB3_BULKSIZE)
        elif self.udev.speed == usb.util.SPEED_HIGH:
            self.write8(R_AX_RXDMA_SETTING, USB2_BULKSIZE)
        else:
            self.write8(R_AX_RXDMA_SETTING, USB11_BULKSIZE)

        for ep in range(5, 13):
            if ep == 8:
                continue
            self.write8_mask(self.info.usb_endpoint_0, B_AX_EP_IDX, ep)
            self.write8(self.info.usb_endpoint_2 + 1, NUMP)

        self.rx_agg_cfg_v1()

    def write_port(self, ch_dma: int, data: bytes) -> int:
        """One bulk-OUT transfer, waited for up to 500 ms where the C queues a URB with no timeout. Raises ENODEV
        once the device is unplugged. Any other error is returned as -errno: the C carries on after a failed
        submit (usb.c:342) and after a stalled or broken transfer (usb.c:246)."""
        if self.unplugged:
            raise usb.core.USBError("device unplugged", errno=errno.ENODEV)
        pipe = self.out_pipe[self.info.bulkout_id[ch_dma]]
        try:
            if self.udev.write(pipe, data, 500) != len(data):
                return -errno.ETIMEDOUT     # pyusb returns a short count when it times out partway
            if len(data) % self.out_maxpacket[pipe] == 0:
                self.udev.write(pipe, b"", 500)     # URB_ZERO_PACKET
        except usb.core.USBError as e:
            if is_device_gone(e):
                self.unplugged = True
                raise
            return -(e.errno or errno.EIO)
        return 0

    def read_port(self) -> Optional[bytes]:
        """One bulk-IN transfer: rtw89_usb_rx_resubmit and rtw89_usb_read_port_complete. None if nothing arrived in
        rx_timeout or the transfer is shorter than an RX descriptor. An error is raised for the RX reader, which stops
        after 5 in a row, and isn't counted in continual_io_error, which the C shares with register I/O."""
        if self.unplugged:
            raise usb.core.USBError("device unplugged", errno=errno.ENODEV)
        try:
            data = bytes(self.udev.read(self.in_pipe[0], RTW89_USB_RECVBUF_SZ, self.rx_timeout))
        except usb.core.USBTimeoutError:
            return None
        except usb.core.USBError as e:
            if is_device_gone(e):
                self.unplugged = True
            raise
        if len(data) < sizeof_rtw89_rxdesc_short:
            logger.error("failed to get urb length: %d", len(data))
            return None
        return data

    def ops_tx_kick_off(self, txch: int) -> int:
        """Returns the last failed transfer's -errno, which the C drops."""
        failed = 0
        while self.tx_queue[txch]:
            ret = self.write_port(txch, self.tx_queue[txch].popleft())
            if ret:
                logger.error("write port txch %d failed: %d", txch, ret)
                failed = ret
        return failed
