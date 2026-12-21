from wifit3.models.device_id import DeviceID
from wifit3.chips.products import ALFA, Comfast, Netgear, Panda, TPLink

_IDS = (
    (0x0E8D, 0x7961, "MT7921AU", (ALFA.AWUS036AXML, Panda.PAU0F)),
    (0x3574, 0x6211, "MT7921AU", (Comfast.CF_953AX,)),
    (0x0846, 0x9060, "MT7921AU", (Netgear.A8000,)),
    (0x0846, 0x9065, "MT7921AU", (Netgear.A7500,)),
    (0x35BC, 0x0107, "MT7921AU", (TPLink.MT7921AU,)),
)

SUPPORTED_IDS = [
    DeviceID(vid, pid, chipset, products)
    for (vid, pid, chipset, products) in _IDS
]


def import_driver():
    from .driver import MT7921AUDriver
    return MT7921AUDriver
