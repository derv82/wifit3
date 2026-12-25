from wifit3.models.device_id import DeviceID
from wifit3.chips.products import TPLink

# rtw8852au.c:43-77 rtw_8852au_id_table
_IDS = (
    (0x0411, 0x0312, "RTL8852AU", ()),
    (0x056E, 0x4020, "RTL8852AU", ()),
    (0x0B05, 0x1997, "RTL8852AU", ()),
    (0x0BDA, 0x8832, "RTL8852AU", ()),
    (0x0BDA, 0x885A, "RTL8852AU", ()),
    (0x0BDA, 0x885C, "RTL8852AU", ()),
    (0x2001, 0x3321, "RTL8852AU", ()),
    (0x2001, 0x3323, "RTL8852AU", ()),
    (0x2001, 0x332C, "RTL8852AU", ()),
    (0x2357, 0x013F, "RTL8852AU", (TPLink.ARCHER_TX20U_PLUS,)),
    (0x2357, 0x0140, "RTL8852AU", ()),
    (0x2357, 0x0141, "RTL8852AU", ()),
    (0x2C4E, 0x0124, "RTL8852AU", ()),
    (0x3625, 0x010D, "RTL8852AU", ()),
    (0x3625, 0x010F, "RTL8852AU", ()),
    (0x37AD, 0x0102, "RTL8852AU", ()),
)

SUPPORTED_IDS = [
    DeviceID(vid, pid, chipset, products)
    for (vid, pid, chipset, products) in _IDS
]


ZEROCD_IDS = [(0x0BDA, 0x1A2B)]   # Realtek "DISK" mass-storage stub; ejects to the Wi-Fi PID above.


def import_driver():
    from .driver import RTL8852AUDriver
    return RTL8852AUDriver
