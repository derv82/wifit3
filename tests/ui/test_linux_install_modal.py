"""The Linux install modal: what it says for each grantee, and what its buttons return."""
from __future__ import annotations

import pytest
import pytest_asyncio
from textual.app import App
from textual.widgets import Button, Label

from wifit3.ui.setup.linux_install_modal import LinuxInstallModal


@pytest_asyncio.fixture(loop_scope="module", scope="module")
async def pilot():
    async with App().run_test() as pilot:
        yield pilot


@pytest.mark.asyncio(loop_scope="module")
@pytest.mark.parametrize("button_id, answer", [("#install", True), ("#cancel", False)])
async def test_buttons(pilot, button_id, answer):
    got = []
    modal = LinuxInstallModal("MT7921AU", "group sudo", ["mt7921u"])
    pilot.app.push_screen(modal, got.append)
    await pilot.pause(0)
    modal.query_one(button_id, Button).press()
    await pilot.pause(0)
    assert got == [answer]


@pytest.mark.asyncio(loop_scope="module")
@pytest.mark.parametrize("grantee", ["group wheel", "user kali", None])
async def test_root_sees_no_udev_rules_and_no_password_prompt(pilot, grantee):
    modal = LinuxInstallModal("MT7921AU", grantee, ["mt7921u"])
    pilot.app.push_screen(modal)
    await pilot.pause(0)
    body = str(modal.query_one("#body", Label).render())
    modal.dismiss(False)
    await pilot.pause(0)
    assert "Blacklist kernel module mt7921u" in body
    if grantee:
        assert f"Grant {grantee} access" in body and "password" in body
    else:
        assert "udev" not in body and "password" not in body
