"""rtl8852au monitor interface (mac80211.c:177): the state it leaves, and what a failure gives back."""
import errno

import pytest

from wifit3.chips.rtl8852au import SUPPORTED_IDS, driver as driver_module, mac80211
from wifit3.chips.rtl8852au.driver import RTL8852AUDriver
from wifit3.chips.rtl8852au.state import rtw89_vif_link
from wifit3.errors import BringUpError

from .test_probe import _device

MONITOR = 7                                 # enum rtw89_wifi_role


@pytest.fixture
def driver(monkeypatch):
    """A card whose bring-up runs only rtw89_ops_add_interface."""
    async def _chip_info_setup(driver, progress_cb):
        pass
    monkeypatch.setattr(RTL8852AUDriver, "_chip_info_setup", _chip_info_setup)
    monkeypatch.setattr(driver_module, "rtw89_core_register", lambda rtwdev: None)
    return RTL8852AUDriver.from_usb_device(_device(None), SUPPORTED_IDS[0])


async def test_the_interface_takes_the_first_free_ids_and_no_address(driver):
    driver.rtwdev.efuse.addr = bytes((2, 0, 0, 0, 0, 1))
    driver.rtwdev.mac_id_map = {0, 2}
    driver.rtwdev.hw_port = {0}
    await driver._bringup()
    assert driver.rtwdev.rtwvifs_list == [rtw89_vif_link(
        mac_id=1, port=1, mac_idx=0, phy_idx=0, mac_addr=bytes(6), net_type=0, wifi_role=MONITOR,
        self_role=0)]
    assert (driver.rtwdev.mac_id_map, driver.rtwdev.hw_port) == ({0, 1, 2}, {0, 1})


@pytest.mark.parametrize("mac_ids, ports", [(range(128), ()), ((), range(5))])
async def test_no_free_mac_id_or_port_ends_the_bring_up(driver, mac_ids, ports):
    driver.rtwdev.mac_id_map, driver.rtwdev.hw_port = set(mac_ids), set(ports)
    with pytest.raises(BringUpError, match="ENOSPC"):
        await driver._bringup()
    assert (driver.rtwdev.mac_id_map, driver.rtwdev.hw_port) == (set(mac_ids), set(ports))
    assert driver.rtwdev.rtwvifs_list == []


async def test_a_failed_vif_setup_gives_the_ids_back(driver, monkeypatch):
    monkeypatch.setattr(mac80211, "rtw89_mac_add_vif", lambda rtwdev, rtwvif_link: -errno.EINVAL)
    with pytest.raises(BringUpError, match="EINVAL"):
        await driver._bringup()
    assert (driver.rtwdev.mac_id_map, driver.rtwdev.hw_port, driver.rtwdev.rtwvifs_list) == (set(), set(), [])
