from wifit3.models.device_id import DeviceID
from wifit3.chips.products import Acer, ASUS, AVM, Buffalo, DLink, Edimax, EDUP, Elecom, Fenvi, Mercusys, MSI, TPLink

SUPPORTED_IDS = [
    DeviceID(vid=0x0411, pid=0x03ef, chipset="RTL8922AU", products=(Buffalo._03EF,)),
    DeviceID(vid=0x0502, pid=0x76d7, chipset="RTL8922AU", products=(Acer.WAVE_D7,)),
    DeviceID(vid=0x056e, pid=0x4025, chipset="RTL8922AU", products=(Elecom.WDC_BE28TU3_B,)),
    DeviceID(vid=0x056e, pid=0x4026, chipset="RTL8922AU", products=(Elecom.GENERIC,)),
    DeviceID(vid=0x057c, pid=0x8701, chipset="RTL8922AU", products=(AVM.FRITZ_WLAN_AC860,)),
    DeviceID(vid=0x0b05, pid=0x1bcf, chipset="RTL8922AU", products=(ASUS.USB_BE92,)),
    DeviceID(vid=0x0b05, pid=0x1bd2, chipset="RTL8922AU", products=(ASUS.USB_BE92_NANO,)),
    DeviceID(vid=0x0b05, pid=0x1d84, chipset="RTL8922AU", products=(ASUS.USB_BE93,)),
    DeviceID(vid=0x0bda, pid=0x8912, chipset="RTL8912AU", products=(EDUP.EP_BE1703S, Fenvi.BE6500)),
    DeviceID(vid=0x0db0, pid=0xda0e, chipset="RTL8922AU", products=(MSI.RTL8922AU,)),
    DeviceID(vid=0x2001, pid=0x332b, chipset="RTL8922AU", products=(DLink.AE65U,)),
    DeviceID(vid=0x2c4e, pid=0x0125, chipset="RTL8922AU", products=(Mercusys.RTL8922AU,)),
    DeviceID(vid=0x2357, pid=0x0152, chipset="RTL8922AU", products=(TPLink.TL_7DN9200,)),
    DeviceID(vid=0x3625, pid=0x010a, chipset="RTL8922AU", products=(TPLink.ARCHER_TBE400UH,)),
    DeviceID(vid=0x37ad, pid=0x0100, chipset="RTL8922AU"),
    DeviceID(vid=0x37ad, pid=0x0101, chipset="RTL8922AU"),
    DeviceID(vid=0x7392, pid=0x3822, chipset="RTL8922AU", products=(Edimax.RTL8922AU,)),
    DeviceID(vid=0x7392, pid=0x4822, chipset="RTL8922AU", products=(Edimax.RTL8922AU,)),
    DeviceID(vid=0x7392, pid=0x5822, chipset="RTL8922AU", products=(Edimax.RTL8922AU,)),
]


ZEROCD_IDS = [(0x0BDA, 0x1A2B)]   # Realtek "DISK" mass-storage stub; ejects to the Wi-Fi PID above.


def import_driver():
    from .driver import RTL8922AUDriver
    return RTL8922AUDriver
