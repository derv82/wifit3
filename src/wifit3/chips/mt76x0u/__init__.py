"""MT76x0U chip package. Exposes SUPPORTED_IDS without importing driver.py."""
from wifit3.models.device_id import DeviceID

from .constants import USB_IDS_MT76X0U

SUPPORTED_IDS = [
    DeviceID(vid, pid, chipset, products)
    for (vid, pid, chipset, products) in USB_IDS_MT76X0U
]


def import_driver():
    from .driver import MT76x0UDriver
    return MT76x0UDriver
