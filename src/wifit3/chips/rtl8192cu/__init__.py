"""RTL8192CU / RTL8188CU / RTL8188RU mainline rtlwifi port. See RTL8192CU.md.

VID:PID set from rtlwifi rtl8192cu/sw.c rtl8192c_usb_ids[] (linux-stable v6.12.107), in table order.
"""
from wifit3.chips.products import AboCom, ALFA, ASUS, AzureWave, Belkin, Chicony, Cirago, Corega, DLink, Edimax, Feixun, Gemtek, Hawking, Hercules, ISY, Netcore, Netgear, NetweeN, NovaTech, OnNetworks, Planex, Realtek, Sitecom, Thinkware, TPLink, TRENDnet, Zyxel
from wifit3.models.device_id import DeviceID

_IDS = (
    (0x0BDA, 0x8191, "RTL8192CU", (Realtek.RTL8192CU,)),
    (0x0BDA, 0x018A, "RTL8188CTV", (Realtek.RTL8188CTV,)),
    (0x0BDA, 0x8170, "RTL8188CE-VAU", (Realtek.RTL8188CE_VAU,)),
    (0x0BDA, 0x8176, "RTL8188CU", (Realtek.RTL8188CU,)),
    (0x0BDA, 0x8177, "RTL8188CU", (Realtek.RTL8188CU,)),
    (0x0BDA, 0x817A, "RTL8188CU", (Realtek.RTL8188CU,)),
    (0x0BDA, 0x817B, "RTL8188CU", (Cirago.BTA7300,)),
    (0x0BDA, 0x817D, "RTL8188RU", (Realtek.RTL8188RU,)),
    (0x0BDA, 0x817E, "RTL8188CE-VAU", (Realtek.RTL8188CE_VAU,)),
    (0x0BDA, 0x817F, "RTL8188RU", (ALFA.AWUS036NHR,)),
    (0x0BDA, 0x818A, "RTL8188CUS-VL", (Realtek.RTL8188CUS_VL,)),
    (0x0BDA, 0x819A, "RTL8188CU", (Realtek.RTL8188CU,)),
    (0x0BDA, 0x8754, "RTL8188CU", (Realtek.RTL8188CU,)),
    (0x0BDA, 0x8178, "RTL8192CU", (Realtek.RTL8192CU,)),
    (0x0BDA, 0x817C, "RTL8192CE-VAU", (Realtek.RTL8192CE_VAU,)),
    (0x050D, 0x1102, "RTL8188CU", (Belkin.F7D1102,)),
    (0x050D, 0x11F2, "RTL8188CU", (ISY.IWL_2000,)),
    (0x06F8, 0xE033, "RTL8188CU", (Hercules.HWNUP_150,)),
    (0x07B8, 0x8189, "RTL8188CU", (AboCom.RTL8188CU,)),
    (0x0846, 0x9041, "RTL8188CU", (Netgear.WNA1000M,)),
    (0x0846, 0x9043, "RTL8188CU", (Netgear.WNA1000M_V2,)),
    (0x0B05, 0x17BA, "RTL8188CU", (ASUS.USB_N10_NANO,)),
    (0x0BDA, 0x5088, "RTL8188CU", (Thinkware.RTL8188CU,)),
    (0x0DF6, 0x0052, "RTL8188CU", (Sitecom.RTL8188CU,)),
    (0x0DF6, 0x005C, "RTL8188CU", (Sitecom.RTL8188CU,)),
    (0x0DF6, 0x0070, "RTL8188CU", (Sitecom._150N,)),
    (0x0DF6, 0x0077, "RTL8188CU", (Sitecom.WLA_2100_V2,)),
    (0x0EB0, 0x9071, "RTL8188CU", (NovaTech.RTL8188CU,)),
    (0x4856, 0x0091, "RTL8188CU", (NetweeN.RTL8188CU,)),
    (0x103C, 0x1629, "RTL8188CUS", (Gemtek.RTL8188CE_HP,)),
    (0x13D3, 0x3357, "RTL8188CU", (AzureWave.RTL8188CU,)),
    (0x2001, 0x3308, "RTL8188CU", (DLink.DWA_121_REV_A1,)),
    (0x2019, 0x4902, "RTL8188CU", (Planex.RTL8188CU,)),
    (0x2019, 0xAB2A, "RTL8188CU", (Planex.GW_USNANO2,)),
    (0x2019, 0xAB2E, "RTL8188CU", (Planex.RTL8188CU,)),
    (0x2019, 0xED17, "RTL8188CU", (Planex.GW_USWEXTREME,)),
    (0x20F4, 0x648B, "RTL8188CU", (TRENDnet.TEW_648UBM,)),
    (0x7392, 0x7811, "RTL8188CU", (Edimax.EW_7811UN,)),
    (0x13D3, 0x3358, "RTL8188CE-VAU", (AzureWave.RTL8188CE_VAU,)),
    (0x13D3, 0x3359, "RTL8188CE-VAU", (AzureWave.RTL8188CE_VAU,)),
    (0x4855, 0x0090, "RTL8188CU", (Feixun.RTL8188CU,)),
    (0x4855, 0x0091, "RTL8188CU", (NetweeN.RTL8188CU,)),
    (0x9846, 0x9041, "RTL8188CU", (Netgear.RTL8188CU,)),
    (0x0BDA, 0x317F, "RTL8188RU", (Netcore.RTL8188RU,)),
    (0x04F2, 0xAFF7, "RTL8188CUS", (Chicony.RTL8188CUS,)),
    (0x04F2, 0xAFF9, "RTL8188CUS", (Chicony.RTL8188CUS,)),
    (0x04F2, 0xAFFA, "RTL8188CUS", (Chicony.RTL8188CUS,)),
    (0x0846, 0x9042, "RTL8188CUS", (OnNetworks.N150MA,)),
    (0x04F2, 0xAFF8, "RTL8188CUS", (Chicony.RTL8188CUS,)),
    (0x04F2, 0xAFFB, "RTL8188CUS", (Chicony.RTL8188CUS,)),
    (0x04F2, 0xAFFC, "RTL8188CUS", (Chicony.RTL8188CUS,)),
    (0x2019, 0x1201, "RTL8188CUS", (Planex.RTL8188CUS,)),
    (0x050D, 0x1004, "RTL8192CU", (Belkin.SURF_N300,)),
    (0x050D, 0x2102, "RTL8192CU", (Belkin.RTL8192CU,)),
    (0x050D, 0x2103, "RTL8192CU", (Belkin.F7D2102,)),
    (0x0586, 0x341F, "RTL8192CU", (Zyxel.NWD2205,)),
    (0x07AA, 0x0056, "RTL8192CU", (Corega.RTL8192CU,)),
    (0x07B8, 0x8178, "RTL8192CU", (AboCom.RTL8192CU,)),
    (0x0846, 0x9021, "RTL8192CU", (Netgear.WNA3100M,)),
    (0x0846, 0xF001, "RTL8192CU", (OnNetworks.N300MA,)),
    (0x0B05, 0x17AB, "RTL8192CU", (ASUS.USB_N13_REV_B1,)),
    (0x0BDA, 0x8186, "RTL8192CE-VAU", (Realtek.RTL8192CE_VAU,)),
    (0x0DF6, 0x0061, "RTL8192CU", (Sitecom.WLA_4001,)),
    (0x0E66, 0x0019, "RTL8192CU", (Hawking.HWDN3,)),
    (0x2001, 0x3307, "RTL8192CU", (DLink.RTL8192CU,)),
    (0x2001, 0x3309, "RTL8192CU", (DLink.DWA_135,)),
    (0x2001, 0x330A, "RTL8192CU", (DLink.DWA_132_133,)),
    (0x2001, 0x330D, "RTL8192CU", (DLink.DWA_131,)),
    (0x2019, 0xAB2B, "RTL8192CU", (Planex.GW_USECO300,)),
    (0x20F4, 0x624D, "RTL8192CU", (TRENDnet.TEW_624UB_REV_D1,)),
    (0x2357, 0x0100, "RTL8192CU", (TPLink.TL_WN8200ND,)),
    (0x7392, 0x7822, "RTL8192CU", (Edimax.EW_7722UTN_V2,)),
)

SUPPORTED_IDS = [
    DeviceID(vid, pid, chipset, products)
    for (vid, pid, chipset, products) in _IDS
]


def import_driver():
    from .driver import RTL8192CUDriver
    return RTL8192CUDriver
