from unittest.mock import MagicMock

import pytest

from wifit3.chips.rtl8192fu.transport import RTL8192FUTransport


@pytest.mark.parametrize("claimed", [True, False])
def test_release_closes_the_usb_device(claimed):
    """Unclaimed: a claim that failed has already opened the device."""
    dev = MagicMock()
    transport = RTL8192FUTransport(dev)
    if claimed:
        transport.claim()

    transport.release()

    dev._ctx.dispose.assert_called_once_with(dev)
    assert transport.interface is None and transport.interface_number is None
