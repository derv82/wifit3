"""RTL8192EU mainline rtl8xxxu port. See RTL8192EU.md.

VID:PIDs from rtl8xxxu core.c's device table (``.driver_info = &rtl8192eu_fops``).
Ported from v6.19.14 source; see RTL8192EU.md for the hardware-verification status.
"""
from wifit3.chips.products import DLink, Mercusys, Planex, Realtek, TPLink
from wifit3.models.device_id import DeviceID

_IDS = (
    (0x0BDA, 0x818B, "RTL8192EU", (Realtek.RTL8192EU,)),
    (0x2357, 0x0108, "RTL8192EU", (TPLink.TL_WN822N_V4,)),
    (0x2001, 0x3319, "RTL8192EU", (DLink.DWA_131,)),
    (0x2357, 0x0109, "RTL8192EU", (TPLink.TL_WN823N_V2_V3,)),
    # found in the rtl8192eu vendor driver (CONFIG_RTL8XXXU_UNTESTED):
    (0x2357, 0x0107, "RTL8192EU", (TPLink.TL_WN821N_V5_V6,)),
    (0x2019, 0xAB33, "RTL8192EU", (Planex.RTL8192EU,)),
    (0x0BDA, 0x818C, "RTL8192EU", (Realtek.RTL8192EU,)),
    (0x2001, 0x3312, "RTL8192EU", (DLink.DWA_131_REV_C1,)),
    (0x2357, 0x0126, "RTL8192EU", (TPLink.TL_WN8200ND_V2,)),
    (0x2C4E, 0x0100, "RTL8192EU", (Mercusys.MW300UM,)),
    (0x2C4E, 0x0104, "RTL8192EU", (Mercusys.MW300UH,)),
)

SUPPORTED_IDS = [
    DeviceID(vid, pid, chipset, products)
    for (vid, pid, chipset, products) in _IDS
]


def import_driver():
    from .driver import RTL8192EUDriver
    return RTL8192EUDriver
