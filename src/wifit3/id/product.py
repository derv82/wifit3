"""Which retail product a card is, and the name the app shows for it."""
import functools
from collections import Counter
from collections.abc import Sequence
from typing import Optional

from rich.text import Text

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


def display_names(ifaces: Sequence[WlanInterface]) -> dict[WlanInterface, Text]:
    """Each device's ``display_name``; devices that share one get ``model:dd:ee:ff`` instead."""
    name_counts = Counter(display_name(iface) for iface in ifaces)
    names = {}
    for iface in ifaces:
        name = display_name(iface)
        if name_counts[name] > 1 and iface.mac_address:
            product = resolve_product(iface.products, iface.vid, iface.mac_address)
            model = product.model if product else name
            names[iface] = Text.assemble(model[:9], (iface.mac_address[-9:], "bold dim"))
        else:
            names[iface] = Text(name)
    return names
