"""MT7601U chip package. Exposes SUPPORTED_IDS without importing driver.py.

VID:PID list is ported 1:1 from driver_sources/mt7601u-source-v7.2/mt7601u/usb.c:14
(the kernel's `mt7601u_device_table`).
"""
from wifit3.models.device_id import DeviceID
from wifit3.chips.products import ASUS, DLink, Edimax, IMC, MediaTek, Ralink, TPLink, Xiaomi

SUPPORTED_IDS = [
    DeviceID(0x0B05, 0x17D3, "MT7601U", products=(ASUS.USB_N10_V2,)),
    DeviceID(0x0E8D, 0x760A, "MT7601U", products=(MediaTek.MT7601U,)),
    DeviceID(0x0E8D, 0x760B, "MT7601U", products=(MediaTek.MT7601U,)),
    DeviceID(0x13D3, 0x3431, "MT7601U", products=(IMC.MT7601U,)),
    DeviceID(0x13D3, 0x3434, "MT7601U", products=(IMC.MT7601U,)),
    DeviceID(0x148F, 0x7601, "MT7601U", products=(TPLink.TL_WN727N_V4,)),
    DeviceID(0x148F, 0x760A, "MT7601U", products=(Ralink.MT7601U,)),
    DeviceID(0x148F, 0x760B, "MT7601U"),
    DeviceID(0x148F, 0x760C, "MT7601U", products=(Ralink.MT7601U,)),
    DeviceID(0x148F, 0x760D, "MT7601U", products=(Ralink.MT7601U,)),
    DeviceID(0x2001, 0x3D04, "MT7601U", products=(DLink.DWA_127_REV_B1,)),
    DeviceID(0x2717, 0x4106, "MT7601U", products=(Xiaomi.MT7601U,)),
    DeviceID(0x2955, 0x0001, "MT7601U"),
    DeviceID(0x2955, 0x1001, "MT7601U"),
    DeviceID(0x2955, 0x1003, "MT7601U"),
    DeviceID(0x2A5F, 0x1000, "MT7601U"),
    DeviceID(0x7392, 0x7710, "MT7601U", products=(Edimax.EW_7711UAN_V2,)),
]


def import_driver():
    from .driver import MT7601UDriver

    return MT7601UDriver