"""Retail products a VID:PID can be. Each class is one brand; its members are bare model names.

How a card gets its name (``resolve_product`` and ``display_name`` in ``wifit3.id.product``):

1. The VID:PID picks the ``SUPPORTED_IDS`` row. Its ``products`` is empty (chipset only), one
   product, or several.
2. One product on a brand's own VID: that product, no MAC needed.
3. Several products, or any product on a chip maker's VID (Realtek 0bda, MediaTek 0e8d, Ralink 148f,
   Atheros 0cf3; many brands ship on those): the product whose brand's ``oui_vendor`` matches the
   start of the MAC's OUI vendor name (``wifit3.id.vendors``), once the driver has read the MAC.
4. No product, no MAC yet, or no single OUI match: the chipset name and the generic card art.

The name is "Brand Model" when it fits 16 characters, else the model. Splash runs before the MAC is
read and lists every candidate. Card art is keyed by product only (``_ART_BY_PRODUCT``).

Adding a row on a chip maker's VID: leave out a no-name product (chipset only); a named one needs its
brand's ``oui_vendor``. Anchor the regex: ``Alfa`` alone also matches "Alfa Laval", hence ``Alfa$``.
"""
import re
from enum import Enum
from typing import ClassVar


class ProductName(Enum):
    """``brand``: shown before the model. ``oui_vendor``: matches the start of the MAC's OUI vendor
    name (``wifit3.id.vendors``); needed by every brand on a shared or chip maker's VID:PID."""
    brand: ClassVar[str]
    oui_vendor: ClassVar[re.Pattern[str] | None]

    def __init_subclass__(cls, brand: str, oui_vendor: str | None = None, **kwargs) -> None:
        super().__init_subclass__(**kwargs)
        cls.brand = brand
        cls.oui_vendor = re.compile(oui_vendor, re.IGNORECASE) if oui_vendor else None

    @property
    def model(self) -> str:
        return self.value


class AboCom(ProductName, brand="AboCom"):
    AU7212    = "AU7212"
    BGN_MINI  = "BGN Mini"
    _802_11AC = "802.11ac"
    RTL8192CU = "RTL8192CU"
    RTL8188CU = "RTL8188CU"


class Acer(ProductName, brand="Acer"):
    WAVE_D7 = "Wave D7"


class AirLive(ProductName, brand="AirLive"):
    WN_370USB = "WN-370USB"


class AirTies(ProductName, brand="AirTies"):
    USB2 = "USB2"  # https://linux-hardware.org/?id=usb:1eda-2315


class ALFA(ProductName, brand="ALFA", oui_vendor=r"Alfa$"):
    AWUS036ACH   = "AWUS036AC/H"
    AWUS036ACHM  = "AWUS036ACHM"
    AWUS036ACM   = "AWUS036ACM"
    AWUS036ACS   = "AWUS036ACS"
    AWUS036AXML  = "AWUS036AXM/L"
    AWUS036H     = "AWUS036H"
    AWUS036NH    = "AWUS036NH"
    AWUS036NHA   = "AWUS036NHA"
    AWUS036NHR   = "AWUS036NHR"
    AWUS051NH_V1 = "AWUS051NH v1"
    AWUS051NH_V2 = "AWUS051NH v2"
    AWUS1900     = "AWUS1900"


class Altai(ProductName, brand="Altai"):
    WA1011N_GU = "WA1011N-GU"


class AMax(ProductName, brand="A-Max"):
    _54MBPS  = "54Mbps"
    _802_11G = "802.11g"


class AmpedWireless(ProductName, brand="Amped", oui_vendor=r"Amped Wireless\b"):
    ACA1 = "ACA1"


class ASUS(ProductName, brand="ASUS"):
    USB_AC50       = "USB-AC50"
    USB_AC51       = "USB-AC51"
    USB_AC53_NANO  = "USB-AC53 Nano"
    USB_AC54       = "USB-AC54"
    USB_AC55       = "USB-AC55"
    USB_AC55_B1    = "USB-AC55 B1"
    USB_AC56       = "USB-AC56"
    USB_AC58_A1    = "USB-AC58-A1"
    USB_AC68       = "USB-AC68"
    USB_BE92       = "USB-BE92 (ROG)"
    USB_BE92_NANO  = "USB-BE92 Nano"
    USB_BE93       = "USB-BE93 Mini"
    USB_N13_C1     = "USB-N13 rev C1"
    USB_N14        = "USB-N14"
    USB_N53_B1     = "USB-N53 B1"
    WL_167G        = "WL-167g"
    W_LINK         = "W.Link"  # https://linux-hardware.org/?id=usb:0b05-171d
    _8822BU_1870   = "8822BU-1870"
    _8822BU_1874   = "8822BU-1874"
    USB_N10_V2     = "USB-N10 v2"
    USB_N13_REV_B1 = "USB-N13 rev B1"
    USB_N10_NANO   = "USB-N10 Nano"


class AVM(ProductName, brand="AVM"):
    FRITZ_WLAN_AC430 = "FRITZ!WLAN AC430"
    FRITZ_WLAN_AC860 = "FRITZ!WLAN AC860"
    FRITZ_WLAN_N_V2  = "FRITZ!WLAN N v2"


class AzureWave(ProductName, brand="AzureWave"):
    RTL8188CU     = "RTL8188CU"
    RTL8188CE_VAU = "RTL8188CE-VAU"


class Belkin(ProductName, brand="Belkin"):
    F5D7050    = "F5D7050"
    F5D7050_V5 = "F5D7050 v5"  # https://wikidevi.wi-cat.ru/Belkin_F5D7050_v5
    F9L1106V1  = "F9L1106v1"  # https://linux-hardware.org/?id=usb:050d-1106
    F9L1109V1  = "F9L1109v1"  # https://linux-hardware.org/?id=usb:050d-1109
    SURF_N300  = "Surf N300"
    F7D1102    = "F7D1102"
    RTL8192CU  = "RTL8192CU"
    F7D2102    = "F7D2102"


class Buffalo(ProductName, brand="Buffalo"):
    WI_FI          = "Nintendo Wi-Fi"
    WI_U2_433DHP   = "WI-U2-433DHP"  # https://linux-hardware.org/?id=usb:0411-029b
    WI_U2_433DM    = "WI-U2-433DM"
    WI_U2_866DM    = "WI-U2-866DM"
    WI_U3_866D     = "WI-U3-866D"  # https://linux-hardware.org/?id=usb:0411-025d
    WI_U3_866DHP   = "WI-U3-866DHP"
    WLI_U2_KG54    = "WLI-U2-KG54"
    WLI_U2_KG54_AI = "WLI-U2-KG54-AI"
    WLI_U2_KG54_BB = "WLI-U2-KG54-BB"
    WLI_U2_KG54_YB = "WLI-U2-KG54-YB"
    _03EF          = "03EF"


class CCandC(ProductName, brand="CC&C", oui_vendor=r"CC&C Technologies\b"):
    _433MBPS  = "433Mbps"


class Chicony(ProductName, brand="Chicony"):
    RTL8188CUS = "RTL8188CUS"


class CNet(ProductName, brand="CNet"):
    CWD_8554 = "CWD-8554"  # https://linux-hardware.org/?id=usb:1371-9401


class Comcast(ProductName, brand="Xfinity"):
    KXW02AAA = "KXW02AAA"


class Comfast(ProductName, brand="COMFAST", oui_vendor=r"Four Seas Global Link\b"):
    CF_826F  = "CF-826F"
    CF_953AX = "CF-953AX"


class Corega(ProductName, brand="Corega"):
    RTL8192CU = "RTL8192CU"


class Devolo(ProductName, brand="Devolo"):
    STICK = "Stick"


class DLink(ProductName, brand="D-Link"):
    AC1200          = "AC1200"
    AC13U_REV_A1    = "AC13U rev. A1"
    AN3U_REV_A1     = "AN3U rev. A1"
    DWA_131         = "DWA-131"
    DWA_131_REV_C1  = "DWA-131 rev.C1"  # 2001:3312, rtl8xxxu rtl8192eu_fops
    DWA_121B1       = "DWA-121B1"  # https://linux-hardware.org/?id=usb:2001-331b
    DWA_123_REV_D1  = "DWA-123 rev.D1"
    DWA_125_REV_A2  = "DWA-125 rev.A2"
    DWA_125_REV_D1  = "DWA-125 rev.D1"
    DWA_126         = "DWA-126"
    DWA_137         = "DWA-137"
    DWA_140_REV_B2  = "DWA-140 rev.B2"
    DWA_140_REV_B3  = "DWA-140 rev.B3"
    DWA_171C        = "DWA-171C"
    DWA_171_REV_A1  = "DWA-171 rev.A1"
    DWA_171_REV_B   = "DWA-171 rev.B"
    DWA_172         = "DWA-172"
    DWA_181         = "DWA-181"
    DWA_182         = "DWA-182"  # https://linux-hardware.org/?id=usb:2001-3315
    DWA_182_D1      = "DWA-182 D1"
    DWA_182_REV_B   = "DWA-182 rev.B"
    DWA_183         = "DWA-183"  # https://linux-hardware.org/?id=usb:2001-330e
    DWA_183_D       = "DWA-183 D"
    DWA_192         = "DWA-192"
    DWA_T185_REV_A1 = "DWA-T185 rev.A1"
    DWL_G122_REV_B1 = "DWL-G122 rev.B1"
    GO_N150_REV_B1  = "GO-N150 rev.B1"
    DWA_127_REV_B1  = "DWA-127 rev B1"
    RTL8192CU       = "RTL8192CU"
    DWA_121_REV_A1  = "DWA-121 rev A1"
    DWA_135         = "DWA-135"
    DWA_132_133     = "DWA-132/133"
    AE65U           = "AE65U"


class Edimax(ProductName, brand="Edimax", oui_vendor=r"Edimax Technology\b"):
    EW_7711MAC    = "EW-7711MAC"
    EW_7722UAC    = "EW-7722UAC"
    EW_7722UTN_V3 = "EW-7722UTn V3"
    EW_7811UAC    = "EW-7811UAC"
    EW_7811UCB    = "EW-7811UCB"
    EW_7811UN_V2  = "EW-7811UN v2"
    EW_7811UTC    = "EW-7811UTC"
    EW_7811UTC_AC = "EW-7811UTC/AC"
    EW_7822UAC    = "EW-7822UAC"
    EW_7822UAD    = "EW-7822UAD"
    EW_7822ULC    = "EW-7822ULC"
    EW_7822UTC    = "EW-7822UTC"
    EW_7833UAC    = "EW-7833UAC"
    _8811CU       = "8811CU"
    EW_7711UAN_V2 = "EW-7711UAn v2"
    EW_7811UN     = "EW-7811Un"
    EW_7722UTN_V2 = "EW-7722UTn v2"
    RTL8822BU     = "RTL8822BU"
    RTL8922AU     = "RTL8922AU"


class EDUP(ProductName, brand="EDUP", oui_vendor=r"Edup International\b"):
    EP_BE1703S = "EP-BE1703S"
    EP_AC1605  = "EP-AC1605"


class Elecom(ProductName, brand="Elecom", oui_vendor=r"Elecom\b"):
    GENERIC       = "Generic"
    LD_USB20      = "LD-USB20"
    WDB_433SU2M2  = "WDB-433SU2M2"
    WDB_867DU3S   = "WDB-867DU3S"
    WDC_150SU2M   = "WDC-150SU2M"
    WDC_1300SU2   = "WDC-1300SU2"
    WDC_1300SU3   = "WDC-1300SU3"
    WDC_433DU2HBK = "WDC-433DU2HBK"
    WDC_433SU2M2  = "WDC-433SU2M2"
    WDC_BE28TU3_B = "WDC-BE28TU3-B"
    WDC_433SU2M   = "WDC-433SU2M"


class EnGenius(ProductName, brand="EnGenius"):
    EUB1200AC = "EUB1200AC"


class Feixun(ProductName, brand="Feixun"):
    RTL8188CU = "RTL8188CU"


class Fenvi(ProductName, brand="Fenvi", oui_vendor=r"Century Xinyang\b"):
    BE6500 = "BE6500"


class Gemtek(ProductName, brand="Gemtek"):
    RTL8188CE_HP = "RTL8188CE (HP)"


class Gigabyte(ProductName, brand="Gigabyte"):
    GN_54G  = "GN-54G"
    GN_WBKG = "GN-WBKG"


class Hawking(ProductName, brand="Hawking"):
    HD65U_22 = "HD65U-22"
    HD65U_23 = "HD65U-23"
    HW12ACU  = "HW12ACU"
    HW17ACU  = "HW17ACU"
    HWDN3    = "HWDN3"


class Hercules(ProductName, brand="Hercules"):
    HWGUSB2_54 = "HWGUSB2-54"
    HWNUP_150  = "HWNUp-150"


class IMC(ProductName, brand="IMC"):
    AR9271_R28 = "AR9271 r28"
    AR9271_R48 = "AR9271 r48"
    AR9271_R49 = "AR9271 r49"
    AR9271_R50 = "AR9271 r50"
    AW_NU137   = "AW-NU137"  # https://linux-hardware.org/?id=usb:13d3-3327
    UB93       = "UB93"
    MT7601U    = "MT7601U"


class IODATA(ProductName, brand="I-O DATA"):
    WN_AC433UK = "WN-AC433UK"
    WN_AC867U  = "WN-AC867U"


class ISY(ProductName, brand="ISY"):
    IWL_2000 = "IWL 2000"


class LBLINK(ProductName, brand="LB-LINK", oui_vendor=r"Bilian Electronic\b"):
    BL_WDN600 = "BL-WDN600"


class Linksys(ProductName, brand="Linksys"):
    AE6000      = "AE6000"
    HU200TS     = "HU200TS"
    WUSB54GP_V4 = "WUSB54GP v4"
    WUSB54GC_V2 = "WUSB54GC v2"  # https://wikidevi.wi-cat.ru/Linksys_WUSB54GC_v2
    WUSB54G_V4  = "WUSB54G v4"
    WUSB6300    = "WUSB6300"
    WUSB6300_V2 = "WUSB6300 v2"
    WUSB6400M   = "WUSB6400M"


class LiteOn(ProductName, brand="Lite-On"):
    AR9271  = "AR9271"
    WN4516R = "WN4516R"
    WN4519R = "WN4519R"
    WN8602L = "WN8602L"


class Logitec(ProductName, brand="Logitec"):
    AC866   = "AC866"
    RTL8187 = "RTL8187"


class MediaTek(ProductName, brand="MediaTek", oui_vendor=r"MediaTek\b"):
    MT7925U = "MT7925U"
    MT7601U = "MT7601U"
    M76USB  = "M76USB"


class Mercury(ProductName, brand="Mercury"):
    UD13 = "UD13"


class Mercusys(ProductName, brand="Mercusys", oui_vendor=r"Mercusys Technologies\b"):
    MA30H     = "MA30H"
    MA30N     = "MA30N"
    MW150US   = "MW150US"  # 2c4e:0102, rtl8xxxu core.c:7984
    MW300UH   = "MW300UH"  # 2c4e:0104, rtl8xxxu rtl8192eu_fops
    MW300UM   = "MW300UM"  # 2c4e:0100, rtl8xxxu rtl8192eu_fops
    MU6H_V1_0 = "MU6H v1.0"  # 0bda:c811, issue #53
    MU6H_V1_3 = "MU6H v1.3"  # 2c4e:0105, morrownr/8821cu-20210916 PR #206
    RTL8922AU = "RTL8922AU"


class Microsoft(ProductName, brand="Microsoft"):
    ADAPTER_E6 = "Xbox1 Adapter-e6"
    ADAPTER_FE = "Xbox1 Adapter-fe"


class MSI(ProductName, brand="MSI"):
    MS_6861   = "MS-6861"
    MS_6865   = "MS-6865"
    MS_6869   = "MS-6869"
    RTL8922AU = "RTL8922AU"


class NEC(ProductName, brand="NEC"):
    ATERMWL900U = "AtermWL900U"


class Netcore(ProductName, brand="Netcore"):
    RTL8188RU = "RTL8188RU"


class Netgear(ProductName, brand="Netgear"):
    A6100       = "A6100"
    A6150       = "A6150"
    A6200_V2    = "A6200 v2"
    A6210       = "A6210"
    A7000       = "A7000"  # https://wikidevi.wi-cat.ru/Netgear_A7000
    A7500       = "A7500"  # https://wikidevi.wi-cat.ru/Netgear_A9000 (mentioned)
    A8000       = "A8000"  # https://wikidevi.wi-cat.ru/Netgear_A8000
    A9000       = "A9000"  # https://wikidevi.wi-cat.ru/Netgear_A9000
    N150        = "N150"
    RTL8187     = "RTL8187"
    WG111_V1_V2 = "WG111 v1/v2"
    WG111V3     = "WG111v3"  # https://linux-hardware.org/?id=usb:0846-4260
    WNA1000M    = "WNA1000M"
    WNA1000M_V2 = "WNA1000Mv2"
    WNDA3100V3  = "WNDA3100v3"
    WNA3100M    = "WNA3100M"
    RTL8188CU   = "RTL8188CU"


class NetweeN(ProductName, brand="NetweeN"):
    RTL8188CU = "RTL8188CU"


class NovaTech(ProductName, brand="NovaTech"):
    NV_902W   = "NV-902W"
    RTL8188CU = "RTL8188CU"


class Obihai(ProductName, brand="Obihai"):
    OBIWIFI = "OBiWiFi"


class OnNetworks(ProductName, brand="On Networks"):
    N150MA = "N150MA"
    N300MA = "N300MA"


class Panda(ProductName, brand="Panda", oui_vendor=r"Panda Wireless\b"):
    PAU05_06   = "PAU05/06"
    PAU09_N600 = "PAU09 N600"
    PAU0B      = "PAU0B"
    PAU0F      = "PAU0F"


class Philips(ProductName, brand="Philips"):
    PTA01 = "PTA01"


class Planex(ProductName, brand="Planex"):
    GW_450D       = "GW-450D"
    GW_450S       = "GW-450S"
    GW_900D       = "GW-900D"
    RTL8188CUS    = "RTL8188CUS"
    RTL8188CU     = "RTL8188CU"
    GW_USNANO2    = "GW-USNano2"
    GW_USECO300   = "GW-USEco300"
    GW_USWEXTREME = "GW-USWExtreme"
    RTL8192EU     = "RTL8192EU"


class Qcom(ProductName, brand="Qcom"):
    _54G = "54G"  # https://linux-hardware.org/?id=usb:18e8-6232


class Ralink(ProductName, brand="Ralink"):
    C54RUV2   = "C54RUv2"  # https://linux-hardware.org/?id=usb:14b2-3c02
    MT7601U   = "MT7601U"
    MT7610U   = "MT7610U"
    RT2570    = "RT2570"
    RT3072    = "RT3072"


class Realtek(ProductName, brand="Realtek", oui_vendor=r"Realtek Semiconductor\b"):
    _8188EU       = "8188EU"
    _8188FTV      = "8188FTV"
    RTL8187B      = "RTL8187B"
    RTL8188CTV    = "RTL8188CTV"
    RTL8188CE_VAU = "RTL8188CE-VAU"
    RTL8188CU     = "RTL8188CU"
    RTL8192CU     = "RTL8192CU"
    RTL8192CE_VAU = "RTL8192CE-VAU"
    RTL8188RU     = "RTL8188RU"
    RTL8188CUS_VL = "RTL8188CUS-VL"
    RTL8192EU     = "RTL8192EU"
    RTL8192FU     = "RTL8192FU"
    RTL8812AU     = "RTL8812AU"
    RTL8821AU     = "RTL8821AU"
    RTL8821CU     = "RTL8821CU"
    RTL8822BU     = "RTL8822BU"
    RTL8822CU     = "RTL8822CU"


class Sagem(ProductName, brand="Sagem"):
    WIFI_11G = "WiFi 11g"


class Siemens(ProductName, brand="Siemens"):
    _54G = "54G"


class Sitecom(ProductName, brand="Sitecom"):
    AC1200      = "AC1200"
    N150_V2     = "N150 v2"
    WL3001      = "WL3001"
    WLA_3100    = "WLA-3100"
    WLA_2100_V2 = "WLA-2100 v2"
    _150N       = "150N"
    RTL8187L    = "RTL8187L"
    RTL8187B    = "RTL8187B"
    RTL8188CU   = "RTL8188CU"
    WLA_4001    = "WLA-4001"


class Spairon(ProductName, brand="Spairon"):
    UB801R = "UB801R"


class SureCom(ProductName, brand="SureCom"):
    EP_9001G = "EP-9001G"
    RT2570   = "RT2570"


class Tenda(ProductName, brand="Tenda"):
    U12 = "U12"
    U9  = "U9"


class Thinkware(ProductName, brand="Thinkware"):
    RTL8188CU = "RTL8188CU"


class TOTOLINK(ProductName, brand="TOTOLINK", oui_vendor=r"Totolink\b|Zioncom\b"):
    A650UA_V3 = "A650UA v3"


class TPLink(ProductName, brand="TP-Link", oui_vendor=r"Tp-Link\b"):
    ARCHER_T1U         = "Archer T1U"  # https://wikidevi.wi-cat.ru/TP-LINK_Archer_T1U
    ARCHER_T2U         = "Archer T2U"  # https://wikidevi.wi-cat.ru/TP-LINK_Archer_T2U
    ARCHER_T2U_V2      = "Archer T2U v2"  # https://wikidevi.wi-cat.ru/TP-LINK_Archer_T2U_v2
    ARCHER_T2U_V3      = "Archer T2U v3"  # https://wikidevi.wi-cat.ru/TP-LINK_Archer_T2U_v3
    ARCHER_T2U_PLUS    = "Archer T2U+"  # https://wikidevi.wi-cat.ru/TP-LINK_Archer_T2U_Plus
    ARCHER_T2UHP       = "Archer T2UHP"  # https://wikidevi.wi-cat.ru/TP-LINK_Archer_T2UHP
    ARCHER_T2U_NANO    = "Archer T2U Nano"  # https://wikidevi.wi-cat.ru/TP-LINK_Archer_T2U_Nano
    ARCHER_T3U         = "Archer T3U"  # https://wikidevi.wi-cat.ru/TP-LINK_Archer_T3U
    ARCHER_T3U_NANO    = "Archer T3U Nano"  # https://wikidevi.wi-cat.ru/TP-LINK_Archer_T3U_Nano
    ARCHER_T3U_PLUS    = "Archer T3U Plus"  # https://wikidevi.wi-cat.ru/TP-LINK_Archer_T3U_Plus
    ARCHER_T4U         = "Archer T4U"  # https://wikidevi.wi-cat.ru/TP-LINK_Archer_T4U
    ARCHER_T4UH        = "Archer T4UH"  # https://wikidevi.wi-cat.ru/TP-LINK_Archer_T4UH
    ARCHER_T4UH_V2     = "Archer T4UH v2"  # https://wikidevi.wi-cat.ru/TP-LINK_Archer_T4UH
    ARCHER_T4UHP       = "Archer T4UHP"  # https://wikidevi.wi-cat.ru/TP-LINK_Archer_T4UHP
    ARCHER_T4UHP_V2    = "Archer T4UHP v2"  # https://linux-hardware.org/?id=usb:2357-0122
    ARCHER_T4U_PLUS    = "Archer T4U+"  # https://wikidevi.wi-cat.ru/TP-LINK_Archer_T4U_Plus
    ARCHER_T4U_V2      = "Archer T4U v2"  # https://wikidevi.wi-cat.ru/TP-LINK_Archer_T4U_v2
    ARCHER_T4U_V3      = "Archer T4U v3"  # https://wikidevi.wi-cat.ru/TP-LINK_Archer_T4U_v3
    ARCHER_T9UH        = "Archer T9UH"  # https://wikidevi.wi-cat.ru/TP-LINK_Archer_T9UH
    ARCHER_TX20U_PLUS  = "Archer TX20U+"  # https://wikidevi.wi-cat.ru/TP-LINK_Archer_TX35U_Plus (diff page) says: TP-LINK Archer TX20U Plus (AX1800) • RTL8832AU [2357:013f]
    TL_7DN9200         = "TL-7DN9200"  # ???
    TL_WDN6200         = "TL-WDN6200"  # https://github.com/aircrack-ng/rtl8812au/issues/1262
    TL_WN322G_V2_V3    = "TL-WN322G v2/v3"  # https://wikidevi.wi-cat.ru/TP-LINK_TL-WN322G_v3
    TL_WN722N_V1       = "TL-WN722N v1"  # https://wikidevi.wi-cat.ru/TP-LINK_TL-WN722N_v1.x
    TL_WN722N_V2_V3    = "TL-WN722N v2/v3"  # https://wikidevi.wi-cat.ru/TP-LINK_TL-WN722N_v2 & v3
    TL_WN723N_V2_3_4   = "TL-WN723N v2/3/4"  # https://wikidevi.wi-cat.ru/TP-LINK_TL-WN723N_v3
    TL_WN821N_V5_V6    = "TL-WN821N v5/v6"  # 2357:0107, rtl8xxxu rtl8192eu_fops (CONFIG_RTL8XXXU_UNTESTED)
    TL_WN822N_V4       = "TL-WN822N v4"  # 2357:0108, rtl8xxxu rtl8192eu_fops
    TL_WN823N_V2       = "TL-WN823N v2"
    TL_WN823N_V2_V3    = "TL-WN823N v2/v3"  # 2357:0109, rtl8xxxu rtl8192eu_fops
    TL_WN8200ND        = "TL-WN8200ND"
    TL_WN8200ND_V2     = "TL-WN8200ND v2"  # 2357:0126, rtl8xxxu rtl8192eu_fops
    TL_WN727N_V5_21    = "TL-WN727N v5.21"  # 2357:0111, aircrack-ng/rtl8188eus os_dep/linux/usb_intf.c
    TL_WN727N_V4       = "TL-WN727N v4"
    MT7921AU           = "MT7921AU"
    RTL8822BU          = "RTL8822BU"
    ARCHER_TBE400UH    = "Archer TBE400UH"


class TRENDnet(ProductName, brand="TRENDnet"):
    TEW_805UB        = "TEW-805UB"
    TEW_805UBH       = "TEW-805UBH"
    TEW_806UBH       = "TEW-806UBH"
    TEW_808UBM       = "TEW-808UBM"
    TEW_809UB        = "TEW-809UB"
    TEW_624UB_REV_D1 = "TEW-624UB rev D1"
    TEW_648UBM       = "TEW-648UBM"


class Turbolink(ProductName, brand="Turbolink"):
    UB801RE = "UB801RE"


class Ubiquiti(ProductName, brand="Ubiquiti", oui_vendor=r"Ubiquiti\b"):
    WIFISTATION     = "WiFiStation"
    WIFISTATION_EXT = "WiFiStation EXT"


class VIA(ProductName, brand="VIA"):
    _802_11BGN = "802.11bgn"


class VTech(ProductName, brand="VTech"):
    RT2570 = "RT2570"


class WD(ProductName, brand="WD"):
    MYNET = "MyNet"


class Xiaomi(ProductName, brand="Xiaomi"):
    MT7601U = "MT7601U"


class Zinwell(ProductName, brand="Zinwell"):
    ZWX_G261 = "ZWX-G261"


class Zyxel(ProductName, brand="ZyXEL"):
    NWD6505 = "NWD6505"
    NWD6605 = "NWD6605"
    NWD2205 = "NWD2205"
