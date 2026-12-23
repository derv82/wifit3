"""RTL8852AU driver: Realtek RTL8852A (802.11ax) over USB, ported from morrownr/rtw89.
See RTL8852AU.md.
"""
from typing import Callable, Optional

import usb.core
import usb.util

from ..driver import Driver, DeviceID, ProgressCallback


class RTL8852AUDriver(Driver):
    """Realtek RTL8852A (802.11ax) USB driver, ported from the rtw89 source."""

    # 2.4 GHz + 5 GHz. [SRC] rtw8852a.c:2410-2411 (support_bands).
    SUPPORTED_CHANNELS = Driver.CHANNELS_2G + Driver.CHANNELS_5G + Driver.CHANNELS_DFS

    def __init__(self) -> None:
        super().__init__()
        self.dev: Optional[usb.core.Device] = None

    @classmethod
    def from_usb_device(cls, dev: usb.core.Device, id_entry: DeviceID) -> "RTL8852AUDriver":
        self = cls()
        self.dev = dev
        return self

    def register_rx_callback(self, cb: Callable) -> None:
        ...

    def register_disconnect_callback(self, cb: Callable[[Exception], None]) -> None:
        ...

    async def connect(self, progress_cb: Optional[ProgressCallback] = None) -> bool:
        """Claims the vendor-specific (class 0xFF, rtw8852au.c:44) USB interface, which puts no bytes
        on the wire, then runs _bringup(): everything that does. verify_pcap drives _bringup()."""
        for intf in self.dev.get_active_configuration():
            if intf.bInterfaceClass != 0xFF:
                continue
            try:
                if self.dev.is_kernel_driver_active(intf.bInterfaceNumber):
                    self.dev.detach_kernel_driver(intf.bInterfaceNumber)
            except (NotImplementedError, usb.core.USBError):
                pass
            usb.util.claim_interface(self.dev, intf.bInterfaceNumber)
            break
        return await self._bringup(progress_cb)

    async def _bringup(self, progress_cb: Optional[ProgressCallback] = None) -> bool:
        ...

    async def set_channel(self, channel: int, scan: bool = False) -> None:
        ...

    async def close(self) -> None:
        ...

    async def _inject_frame(self, frame_bytes: bytes) -> None:
        ...

    def _stamp_tx_seq(self, frame_bytes: bytes) -> bytes:
        ...

    async def _enable_rx_acks(self) -> None:
        ...

    async def _disable_rx_acks(self) -> None:
        ...
