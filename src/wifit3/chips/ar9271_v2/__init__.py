"""AR9271 chip package. Exposes SUPPORTED_IDS without importing driver.py.

Only the AR9271 (single-chip, 2.4 GHz) IDs from the ath9k_htc table: the AR7010-based
dual-band entries are a different device (separate firmware) this port does not drive.
"""
from wifit3.models.device_id import DeviceID
from wifit3.chips.products import AirTies, ALFA, Altai, AVM, DLink, IMC, LiteOn, Netgear, Philips, TPLink, Ubiquiti, VIA

_IDS = (
    (0x0CF3, 0x9271, "AR9271", (TPLink.TL_WN722N_V1, ALFA.AWUS036NHA)),
    (0x0CF3, 0x1006, "AR9271", (TPLink.TL_WN322G_V2_V3,)),
    (0x0846, 0x9030, "AR9271", (Netgear.N150,)),
    (0x07B8, 0x9271, "AR9271", (Altai.WA1011N_GU,)),
    (0x07D1, 0x3A10, "AR9271", (DLink.DWA_126,)),
    (0x13D3, 0x3327, "AR9271", (IMC.AW_NU137,)),
    (0x13D3, 0x3328, "AR9271", (IMC.AR9271_R28,)),
    (0x13D3, 0x3346, "AR9271", (IMC.UB93,)),
    (0x13D3, 0x3348, "AR9271", (IMC.AR9271_R48,)),
    (0x13D3, 0x3349, "AR9271", (IMC.AR9271_R49,)),
    (0x13D3, 0x3350, "AR9271", (IMC.AR9271_R50,)),
    (0x04CA, 0x4605, "AR9271", (LiteOn.AR9271,)),
    (0x040D, 0x3801, "AR9271", (VIA._802_11BGN,)),
    (0x0CF3, 0xB003, "AR9271", (Ubiquiti.WIFISTATION_EXT,)),
    (0x0CF3, 0xB002, "AR9271", (Ubiquiti.WIFISTATION,)),
    (0x057C, 0x8403, "AR9271", (AVM.FRITZ_WLAN_N_V2,)),
    (0x0471, 0x209E, "AR9271", (Philips.PTA01,)),
    (0x1EDA, 0x2315, "AR9271", (AirTies.USB2,)),
)

SUPPORTED_IDS = [
    DeviceID(vid, pid, chipset, products)
    for (vid, pid, chipset, products) in _IDS
]


def import_driver():
    from .driver import AR9271V2Driver
    return AR9271V2Driver
