"""``DeviceID``: the VID:PID a driver claims (a leaf dataclass, used across the whole app)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from wifit3.chips.products import ProductName


@dataclass(frozen=True)
class DeviceID:
    """One VID:PID a driver claims. ``chipset`` is the bare silicon (e.g. ``"RTL8812AU"``);
    ``products`` is empty (chipset only), one product, or several told apart by the MAC's OUI."""
    vid: int
    pid: int
    chipset: str
    products: tuple[ProductName, ...] = ()
    bus: Optional[int] = None       # None on the static SUPPORTED_IDS catalog entries;
    address: Optional[int] = None   # set on the live devices find_devices() returns

    @property
    def instance_key(self) -> tuple:
        """Identity of one physical card on the bus. ``address`` is assigned per-bus, so two identical
        models on different host controllers can share it; ``bus`` and ``address`` together are unique.
        vid/pid ride along so a catalog entry (bus/address None) never collides with a live instance."""
        return (self.vid, self.pid, self.bus, self.address)

    @property
    def product_names(self) -> str:
        """``"Brand Model / Brand Model"``, or ``""`` when chipset only. A product whose model is the
        chipset shows its brand alone."""
        names = []
        for product in self.products:
            if product.model == self.chipset:
                names.append(product.brand)
            else:
                names.append(f"{product.brand} {product.model}")
        return " / ".join(names)

    @property
    def description(self) -> str:
        """``"CHIPSET (product_names)"``, or ``"CHIPSET"``: the WinUSB package name and dialog label."""
        if not self.products:
            return self.chipset
        return f"{self.chipset} ({self.product_names})"
