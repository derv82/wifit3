"""Test helper: a real ``WlanInterface`` around a ``MagicMock(spec=Driver)``. No USB, no array, no
event loop; the driver mock carries only the class attributes a test sets."""
from typing import Optional, Sequence
from unittest.mock import MagicMock

from wifit3.chips.driver import Driver, FakeMacSupport
from wifit3.wlan.interface import WlanInterface


def wlan_interface(chipset: str, *, product_name: Optional[str] = None,
                   driver_product_name: Optional[str] = None,
                   supported_channels: Sequence[int] = (1, 6, 11),
                   fake_mac: FakeMacSupport = FakeMacSupport.UNIMPLEMENTED,
                   mac_address: Optional[str] = None) -> WlanInterface:
    driver = MagicMock(spec=Driver)
    driver.product_name = driver_product_name
    driver.SUPPORTED_CHANNELS = list(supported_channels)
    driver.FAKE_MAC = fake_mac
    driver.mac_address = mac_address
    return WlanInterface(driver, "wlan0", chipset, chipset=chipset, product_name=product_name)
