"""Product resolution: one product per VID:PID, or several told apart by the MAC's OUI vendor."""
import pytest

from wifit3.chips.products import ALFA, EDUP, Edimax, Elecom, Fenvi, LBLINK, Mercusys, OnNetworks, Panda, ProductName, TPLink
from wifit3.device import manager
from wifit3.id.common import VENDOR_BY_OUI
from wifit3.id.product import NAME_MAX, display_name, display_names, resolve_product
from tests.wlan_interface import wlan_interface

_AR9271 = (TPLink.TL_WN722N_V1, ALFA.AWUS036NHA)
_MT7610U = (ALFA.AWUS036ACHM, Panda.PAU0B, LBLINK.BL_WDN600)
_MT7921AU = (ALFA.AWUS036AXML, Panda.PAU0F)
_MT7612U = (ALFA.AWUS036ACM, EDUP.EP_AC1605)
_7392_B711 = (Edimax.EW_7722UAC, Elecom.WDC_433SU2M)
_RTL8912AU = (EDUP.EP_BE1703S, Fenvi.BE6500)


def test_one_product_on_a_brand_vid_needs_no_mac():
    assert resolve_product((TPLink.ARCHER_T4U_V3,), 0x2357, None) is TPLink.ARCHER_T4U_V3


def test_one_product_on_a_chip_maker_vid_needs_its_oui_vendor():
    assert resolve_product((ALFA.AWUS036ACH,), 0x0bda, "00:c0:ca:00:00:01") is ALFA.AWUS036ACH


@pytest.mark.parametrize("mac", [
    None,
    "00:e0:4c:00:00:01",                     # Realtek
    "02:00:00:00:00:01",                     # locally administered: no OUI vendor
])
def test_one_product_on_a_chip_maker_vid_without_its_oui_vendor_resolves_to_none(mac):
    assert resolve_product((ALFA.AWUS036ACH,), 0x0bda, mac) is None


def test_no_products_resolve_to_none():
    assert resolve_product((), 0x0bda, "00:c0:ca:00:00:01") is None


@pytest.mark.parametrize("products, vid, mac, expected", [
    (_AR9271, 0x0cf3, "f4:ec:38:00:00:01", TPLink.TL_WN722N_V1),
    (_AR9271, 0x0cf3, "00:c0:ca:00:00:01", ALFA.AWUS036NHA),
    (_MT7610U, 0x0e8d, "9c:ef:d5:00:00:01", Panda.PAU0B),
    (_MT7610U, 0x0e8d, "08:ea:40:00:00:01", LBLINK.BL_WDN600),
    (_MT7610U, 0x0e8d, "00:c0:ca:00:00:01", ALFA.AWUS036ACHM),
    (_MT7612U, 0x0e8d, "e8:4e:06:00:00:01", EDUP.EP_AC1605),
    (_MT7921AU, 0x0e8d, "00:c0:ca:00:00:01", ALFA.AWUS036AXML),
    (_MT7921AU, 0x0e8d, "9c:ef:d5:00:00:01", Panda.PAU0F),
    (_7392_B711, 0x7392, "00:1f:1f:00:00:01", Edimax.EW_7722UAC),
    (_7392_B711, 0x7392, "38:97:a4:00:00:01", Elecom.WDC_433SU2M),
    (_RTL8912AU, 0x0bda, "e8:4e:06:00:00:01", EDUP.EP_BE1703S),
    (_RTL8912AU, 0x0bda, "90:de:80:00:00:01", Fenvi.BE6500),
    ((Mercusys.MU6H_V1_0,), 0x0bda, "00:eb:d8:00:00:01", Mercusys.MU6H_V1_0),
])
def test_several_products_split_by_oui_vendor(products, vid, mac, expected):
    assert resolve_product(products, vid, mac) is expected


@pytest.mark.parametrize("products, vid, mac", [
    (_AR9271, 0x0cf3, None),
    (_AR9271, 0x0cf3, "02:00:00:00:00:01"),  # locally administered: no OUI vendor
    (_AR9271, 0x0cf3, "00:80:94:00:00:01"),  # "Alfa Laval Automation Ab" is not ALFA
    (_MT7610U, 0x0e8d, "00:1d:37:00:00:01"), # "Thales-Panda Transportation System" is not Panda
    (_7392_B711, 0x7392, "1c:ee:e8:00:00:01"), # "Ilshin Elecom" is not Elecom
])
def test_several_products_without_a_matching_oui_resolve_to_none(products, vid, mac):
    assert resolve_product(products, vid, mac) is None


def test_display_name_is_brand_and_model_when_it_fits():
    assert display_name(wlan_interface("AR9271", products=(ALFA.AWUS036NHA,))) == "ALFA AWUS036NHA"


def test_display_name_drops_the_brand_when_too_long():
    assert display_name(wlan_interface("RTL8188CUS", products=(OnNetworks.N150MA,))) == "N150MA"


def test_display_name_is_the_chipset_when_nothing_resolves():
    assert display_name(wlan_interface("AR9271", products=_AR9271, mac_address="02:00:00:00:00:01")) == "AR9271"


def test_display_names_adds_mac_octets_only_to_devices_that_share_a_name():
    first = wlan_interface("AR9271", products=(TPLink.TL_WN722N_V1,), mac_address="02:00:00:00:00:01")
    second = wlan_interface("AR9271", products=(TPLink.TL_WN722N_V1,), mac_address="02:00:00:00:00:02")
    other = wlan_interface("AR9271", products=(ALFA.AWUS036NHA,), mac_address="02:00:00:00:00:03")
    names = display_names([first, second, other])
    assert {iface: name.plain for iface, name in names.items()} == {
        first: "TL-WN722N:00:00:01", second: "TL-WN722N:00:00:02", other: "ALFA AWUS036NHA"}


def _supported_entries():
    manager.supported_ids.cache_clear()
    return [entry for entry, _key, _import in manager.supported_ids().values()]


def test_every_name_fits_the_name_limit():
    for entry in _supported_entries():
        assert len(entry.chipset) <= NAME_MAX, entry.description
        for product in entry.products:
            assert len(product.model) <= NAME_MAX, entry.description


def test_every_shared_vidpid_product_has_an_oui_vendor():
    for entry in _supported_entries():
        if len(entry.products) > 1:
            for product in entry.products:
                assert product.oui_vendor is not None, entry.description


def test_every_oui_vendor_pattern_matches_a_known_vendor():
    vendors = set(VENDOR_BY_OUI.values())
    for brand_class in ProductName.__subclasses__():
        pattern = brand_class.oui_vendor
        if pattern is None:
            continue
        assert any(pattern.match(vendor) for vendor in vendors), brand_class.__name__
