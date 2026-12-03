"""Product resolution: one product per VID:PID, or several told apart by the MAC's OUI vendor."""
import pytest

from wifit3.chips.products import ALFA, EDUP, Edimax, Elecom, LBLINK, OnNetworks, Panda, ProductName, TPLink
from wifit3.device import manager
from wifit3.id.common import VENDOR_BY_OUI
from wifit3.id.product import NAME_MAX, display_name, resolve_product
from tests.wlan_interface import wlan_interface

_AR9271 = (TPLink.TL_WN722N_V1, ALFA.AWUS036NHA)
_MT7610U = (ALFA.AWUS036ACHM, Panda.PAU0B, LBLINK.BL_WDN600)
_MT7921AU = (ALFA.AWUS036AXML, Panda.PAU0F)
_MT7612U = (ALFA.AWUS036ACM, EDUP.EP_AC1605)
_7392_B711 = (Edimax.EW_7722UAC, Elecom.WDC_433SU2M)


def test_one_product_needs_no_mac():
    assert resolve_product((ALFA.AWUS036ACH,), None) is ALFA.AWUS036ACH


def test_no_products_resolve_to_none():
    assert resolve_product((), "00:c0:ca:00:00:01") is None


@pytest.mark.parametrize("products, mac, expected", [
    (_AR9271, "f4:ec:38:00:00:01", TPLink.TL_WN722N_V1),
    (_AR9271, "00:c0:ca:00:00:01", ALFA.AWUS036NHA),
    (_MT7610U, "9c:ef:d5:00:00:01", Panda.PAU0B),
    (_MT7610U, "08:ea:40:00:00:01", LBLINK.BL_WDN600),
    (_MT7610U, "00:c0:ca:00:00:01", ALFA.AWUS036ACHM),
    (_MT7612U, "e8:4e:06:00:00:01", EDUP.EP_AC1605),
    (_MT7921AU, "00:c0:ca:00:00:01", ALFA.AWUS036AXML),
    (_MT7921AU, "9c:ef:d5:00:00:01", Panda.PAU0F),
    (_7392_B711, "00:1f:1f:00:00:01", Edimax.EW_7722UAC),
    (_7392_B711, "38:97:a4:00:00:01", Elecom.WDC_433SU2M),
])
def test_several_products_split_by_oui_vendor(products, mac, expected):
    assert resolve_product(products, mac) is expected


@pytest.mark.parametrize("products, mac", [
    (_AR9271, None),
    (_AR9271, "02:00:00:00:00:01"),          # locally administered: no OUI vendor
    (_AR9271, "00:80:94:00:00:01"),          # "Alfa Laval Automation Ab" is not ALFA
    (_MT7610U, "00:1d:37:00:00:01"),         # "Thales-Panda Transportation System" is not Panda
    (_7392_B711, "1c:ee:e8:00:00:01"),       # "Ilshin Elecom" is not Elecom
])
def test_several_products_without_a_matching_oui_resolve_to_none(products, mac):
    assert resolve_product(products, mac) is None


def test_display_name_is_brand_and_model_when_it_fits():
    assert display_name(wlan_interface("AR9271", products=(ALFA.AWUS036NHA,))) == "ALFA AWUS036NHA"


def test_display_name_drops_the_brand_when_too_long():
    assert display_name(wlan_interface("RTL8188CUS", products=(OnNetworks.N150MA,))) == "N150MA"


def test_display_name_is_the_chipset_when_nothing_resolves():
    assert display_name(wlan_interface("AR9271", products=_AR9271, mac_address="02:00:00:00:00:01")) == "AR9271"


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
