"""DeviceID structured fields: description and product_names."""
from wifit3.chips.products import ALFA, Chicony, Panda, TPLink
from wifit3.models import DeviceID


def test_description_composes_brand_and_model():
    e = DeviceID(0x2357, 0x0106, "RTL8814AU", (TPLink.ARCHER_T9UH,))
    assert e.description == "RTL8814AU (TP-Link Archer T9UH)"


def test_description_lists_every_product_of_a_shared_vidpid():
    e = DeviceID(0x0e8d, 0x7961, "MT7921AU", (ALFA.AWUS036AXML, Panda.PAU0F))
    assert e.description == "MT7921AU (ALFA AWUS036AXM/L / Panda PAU0F)"


def test_description_shows_the_brand_alone_when_the_model_is_the_chipset():
    assert DeviceID(0x04f2, 0xaff7, "RTL8188CUS", (Chicony.RTL8188CUS,)).description == "RTL8188CUS (Chicony)"


def test_description_chipset_only_when_no_products():
    assert DeviceID(0x0bda, 0xb812, "RTL8822BU").description == "RTL8822BU"
