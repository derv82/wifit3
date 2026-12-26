"""Automatic MAC randomization: scanner log rows and the start-up toast."""
from unittest.mock import AsyncMock

import pytest

from wifit3.chips.driver import DeviceID, FakeMacSupport
from wifit3.device.manager import BringupResult
from wifit3.ui.app import WifiteApp
from wifit3.ui.screens.scanner import mac_randomization_rows
from tests.wlan_interface import wlan_interface


async def _randomized_interface():
    iface = wlan_interface("RTL8814AU", fake_mac=FakeMacSupport.SPOOFABLE,
                           mac_address="00:11:22:33:44:55")
    iface.driver.enter_active_monitor = AsyncMock(side_effect=lambda m, b=None: bytes(m))
    await iface.randomize_mac()
    return iface


async def test_scanner_log_rows_name_each_randomized_mac_only():
    iface = await _randomized_interface()
    rows = mac_randomization_rows([iface])
    assert len(rows) == 1
    assert iface.current_mac in rows[0]
    assert "00:11:22:33:44:55" not in rows[0]
    assert mac_randomization_rows([wlan_interface("RTL8814AU", mac_address="00:11:22:33:44:55")]) == []


@pytest.mark.usefixtures("no_usb_devices")
async def test_start_notifies_the_new_mac_in_the_interface(monkeypatch):
    app = WifiteApp()
    async with app.run_test() as pilot:
        splash = app.screen
        notices = []
        monkeypatch.setattr(app, "notify", lambda msg, **kw: notices.append((msg, kw)))
        monkeypatch.setattr(app, "switch_screen", lambda *a, **k: None)
        monkeypatch.setattr(app.device_manager, "bringup",
                            AsyncMock(return_value=BringupResult.ready("02:aa:bb:cc:dd:ee")))
        splash.perform_start([DeviceID(0x0BDA, 0x8813, "RTL8814AU")])
        for _ in range(30):
            await pilot.pause(0)
            if notices:
                break
        assert any("New MAC" in message and "02:aa:bb:cc:dd:ee" in message
                   and kw.get("title") == "MAC address randomized" for message, kw in notices)
