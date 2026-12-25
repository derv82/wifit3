from unittest.mock import MagicMock

import wifit3.chips.rt3070.driver as drv


async def test_enter_writes_mac_and_unicast_to_me_mask_as_one_multiwrite():
    """rt2800_config_intf: U2ME 0xff for a non-zero MAC, one 8-byte MAC_ADDR_DW0 multiwrite (rt2800lib.c:2057-2064)."""
    d = drv.RT3070Driver(MagicMock())
    await d.enter_active_monitor(bytes([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]))
    d.transport.register_multiwrite.assert_called_once_with(
        0x1008, bytes([0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0xff, 0x00]))


async def test_exit_clears_mac_to_zero_without_unicast_to_me_mask():
    """rt2x00mac_remove_interface passes a NULL mac: conf.mac all zero, no U2ME (rt2x00config.c:51-53)."""
    d = drv.RT3070Driver(MagicMock())
    await d.exit_active_monitor()
    d.transport.register_multiwrite.assert_called_once_with(0x1008, bytes(8))
