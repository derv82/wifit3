"""rt3070 chipset driver (Ralink RT3070, ALFA AWUS036NH)."""
from wifit3.models.device_id import DeviceID
from wifit3.chips.products import ALFA, DLink, Ralink

SUPPORTED_IDS = [
    DeviceID(0x148F, 0x3070, "RT3070", products=(ALFA.AWUS036NH,)),
    DeviceID(0x07D1, 0x3C16, "RT3070", products=(DLink.DWA_125_REV_A2,)),
    DeviceID(0x07D1, 0x3C0A, "RT3072", products=(DLink.DWA_140_REV_B2,)),
    DeviceID(0x148F, 0x3072, "RT3072", products=(Ralink.RT3072,)),
]


def import_driver():
    from .driver import RT3070Driver
    return RT3070Driver
