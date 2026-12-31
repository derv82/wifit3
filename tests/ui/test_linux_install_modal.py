"""The Linux install modal: what it says for each grantee, and what its buttons return."""
from __future__ import annotations

import pytest
import pytest_asyncio
from textual.app import App
from textual.widgets import Button, Checkbox, Label

from wifit3.persist.config import Config
from wifit3.ui.setup.linux_install_modal import LinuxInstallModal


class _App(App):
    config_saves = 0

    def persist_config(self) -> None:
        self.config_saves += 1


@pytest_asyncio.fixture(loop_scope="module", scope="module")
async def pilot():
    async with _App().run_test() as pilot:
        yield pilot


@pytest.mark.asyncio(loop_scope="module")
@pytest.mark.parametrize("button_id, answer", [("#install", True), ("#cancel", False)])
async def test_only_install_saves_the_checkbox(pilot, monkeypatch, button_id, answer):
    monkeypatch.setattr(Config, "remove_rules_on_exit", False)
    pilot.app.config_saves = 0
    got = []
    modal = LinuxInstallModal("MT7921AU", "group sudo", ["mt7921u"])
    pilot.app.push_screen(modal, got.append)
    await pilot.pause(0)
    modal.query_one(Checkbox).value = True
    modal.query_one(button_id, Button).press()
    await pilot.pause(0)
    assert got == [answer]
    assert Config.remove_rules_on_exit is answer
    assert pilot.app.config_saves == int(answer)


@pytest.mark.asyncio(loop_scope="module")
@pytest.mark.parametrize("saved", [True, False])
async def test_y_key_installs_with_the_saved_checkbox(pilot, monkeypatch, saved):
    monkeypatch.setattr(Config, "remove_rules_on_exit", saved)
    got = []
    modal = LinuxInstallModal("MT7921AU", "group sudo", ["mt7921u"])
    pilot.app.push_screen(modal, got.append)
    await pilot.pause(0)
    assert modal.query_one(Checkbox).value is saved
    await pilot.press("y")
    await pilot.pause(0)
    assert got == [True] and Config.remove_rules_on_exit is saved


@pytest.mark.asyncio(loop_scope="module")
@pytest.mark.parametrize("grantee", ["group wheel", "user kali", None])
async def test_root_sees_no_udev_rules_and_no_password_prompt(pilot, grantee):
    modal = LinuxInstallModal("MT7921AU", grantee, ["mt7921u"])
    pilot.app.push_screen(modal)
    await pilot.pause(0)
    body = str(modal.query_one("#body", Label).render())
    asks_on_exit = len(modal.query("#password-on-exit")) == 1
    modal.dismiss(False)
    await pilot.pause(0)
    assert "Blacklist kernel module mt7921u" in body
    if grantee:
        assert f"Grant {grantee} access" in body and "password" in body
    else:
        assert "udev" not in body and "password" not in body
    assert asks_on_exit is bool(grantee)
