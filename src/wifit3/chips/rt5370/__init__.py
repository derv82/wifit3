from wifit3.models.device_id import DeviceID

SUPPORTED_IDS = [
    DeviceID(0x148F, 0x5370, "RT5370"),
]


def import_driver():
    from .driver import RT5370Driver
    return RT5370Driver
