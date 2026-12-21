"""rt2870 chipset driver (Ralink RT2870 family: RT2860/RT2872 MAC + RF2xxx, ALFA AWUS051NH v1)."""
from wifit3.chips.products import ALFA
from wifit3.models.device_id import DeviceID

# The RT2770/RT2870 product IDs of rt2800usb_device_table (rt2800usb.c).
SUPPORTED_IDS = [
    DeviceID(0x148F, 0x2770, "RT2870", products=(ALFA.AWUS051NH_V1,)),
    DeviceID(0x148F, 0x2870, "RT2870"),
    DeviceID(0x07B8, 0x2770, "RT2870"),
    DeviceID(0x07B8, 0x2870, "RT2870"),
    DeviceID(0x8516, 0x2770, "RT2870"),
    DeviceID(0x8516, 0x2870, "RT2870"),
]


def import_driver():
    from .driver import RT2870Driver
    return RT2870Driver
