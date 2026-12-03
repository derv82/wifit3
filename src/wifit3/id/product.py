"""Which retail product a card is, and the name the app shows for it."""
import functools
from typing import Optional

from wifit3.chips.products import ProductName
from wifit3.id.common import lookup_oui
from wifit3.wlan.interface import WlanInterface

NAME_MAX = 16
CHIP_MAKER_VIDS = frozenset({0x0bda, 0x0e8d, 0x148f, 0x0cf3})


@functools.cache
def resolve_product(products: tuple[ProductName, ...], vid: Optional[int],
                    mac: Optional[str]) -> Optional[ProductName]:
    """The product a VID:PID names; on a chip maker's VID or among several, the one whose brand's
    ``oui_vendor`` matches the MAC's OUI vendor. None when the OUI picks none or several."""
    if len(products) == 1 and vid not in CHIP_MAKER_VIDS:
        return products[0]
    if not products or not mac:
        return None
    vendor = lookup_oui(mac)
    if vendor is None:
        return None
    matches = []
    for product in products:
        if product.oui_vendor is not None and product.oui_vendor.match(vendor):
            matches.append(product)
    if len(matches) == 1:
        return matches[0]
    return None


def display_name(iface: WlanInterface) -> str:
    """``"Brand Model"`` if it fits ``NAME_MAX``, else the model; the chipset when no product resolves."""
    product = resolve_product(iface.products, iface.vid, iface.mac_address)
    if product is None:
        return iface.chipset or "card"
    branded = f"{product.brand} {product.model}"
    if len(branded) <= NAME_MAX:
        return branded
    return product.model
