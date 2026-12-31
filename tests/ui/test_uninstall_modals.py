"""The uninstall modals: what each button returns, and which rules files the Linux one lists."""
from __future__ import annotations

import pytest
import pytest_asyncio
from textual.app import App
from textual.widgets import Button, Label

from wifit3.setup.linux import ChipsetRules
from wifit3.ui.setup.linux_uninstall_modal import LinuxUninstallModal
from wifit3.ui.setup.windows_uninstall_modal import WindowsUninstallModal


def _rules(chipset: str, *modules: str, udev: bool = True, modprobe: bool = True) -> ChipsetRules:
    return ChipsetRules(chipset, f"{chipset}.rules" if udev else None, f"{chipset}.conf" if modprobe else None,
                        list(modules))


@pytest_asyncio.fixture(loop_scope="module", scope="module")
async def pilot():
    async with App().run_test() as pilot:
        yield pilot


async def _press(pilot, modal, button_id: str) -> object:
    got = []
    pilot.app.push_screen(modal, got.append)
    await pilot.pause(0)
    modal.query_one(button_id, Button).press()
    await pilot.pause(0)
    return got[0]


async def _body(pilot, modal) -> str:
    pilot.app.push_screen(modal)
    await pilot.pause(0)
    text = str(modal.query_one("#body", Label).render())
    modal.dismiss(None)
    await pilot.pause(0)
    return text


@pytest.mark.asyncio(loop_scope="module")
@pytest.mark.parametrize("button_id, answer", [("#uninstall", True), ("#cancel", False)])
async def test_windows_buttons(pilot, button_id, answer):
    assert await _press(pilot, WindowsUninstallModal("RT5372"), button_id) is answer


@pytest.mark.asyncio(loop_scope="module")
@pytest.mark.parametrize("own, siblings, button_id, answer", [
    (_rules("RT5372", "rt2800usb"), [], "#narrow", "narrow"),
    (_rules("RT5372", "rt2800usb"), [_rules("RT5370", "rt2800usb")], "#narrow", "narrow"),
    (_rules("RT5372", "rt2800usb"), [_rules("RT5370", "rt2800usb")], "#wide", "wide"),
    (_rules("RT5372", udev=False, modprobe=False), [_rules("RT5370", "rt2800usb")], "#wide", "wide"),
    (_rules("RT5372", "rt2800usb"), [_rules("RT5370", "rt2800usb")], "#cancel", None),
])
async def test_linux_buttons(pilot, own, siblings, button_id, answer):
    assert await _press(pilot, LinuxUninstallModal(own, siblings), button_id) == answer


@pytest.mark.asyncio(loop_scope="module")
async def test_linux_without_a_udev_file_never_mentions_udev(pilot):
    body = await _body(pilot, LinuxUninstallModal(_rules("RT5372", "rt2800usb", udev=False), []))
    assert "udev" not in body and "RT5372.conf" in body


@pytest.mark.asyncio(loop_scope="module")
async def test_linux_names_only_the_modules_a_sibling_shares(pilot):
    own = _rules("RTL8192CU", "rtl8192cu", "rtl8xxxu")
    body = await _body(pilot, LinuxUninstallModal(own, [_rules("RTL8192EU", "rtl8xxxu")]))
    assert "Blacklists kernel modules rtl8192cu, rtl8xxxu" in body
    assert "wifit3 also blacklists rtl8xxxu in these rules:\nRTL8192EU.conf" in body


@pytest.mark.asyncio(loop_scope="module")
async def test_linux_without_own_files_lists_the_siblings_files(pilot):
    own = _rules("RT5372", udev=False, modprobe=False)
    body = await _body(pilot, LinuxUninstallModal(own, [_rules("RT5370", "rt2800usb"), _rules("RT3070", "rt2800usb")]))
    for file in ("RT5370.rules", "RT3070.rules", "RT5370.conf", "RT3070.conf"):
        assert file in body
