"""AutoDeauth's modal: the settings it returns, and what an AP's PMF or a missing beacon disables."""
from __future__ import annotations

from unittest.mock import MagicMock

import pytest
import pytest_asyncio
from textual.app import App
from textual.widgets import Button, Checkbox, Select

from wifit3.campaigns.deauth import DeauthCampaign
from wifit3.models import AccessPoint
from wifit3.persist.config import AutoDeauthSettings, Config
from wifit3.ui.screens.focus_v2.autodeauth_modal import AutoDeauthInputModal
from wifit3.ui.screens.focus_v2.screen import FocusViewV2

_CHECKBOX_IDS = ("each-client", "broadcast", "csa")


def _ap(*, pmf_required: bool = False, beacon: bytes | None = b"beacon") -> AccessPoint:
    return AccessPoint(bssid="aa:bb:cc:dd:ee:01", channel=6, pmf_capable=pmf_required,
                       pmf_required=pmf_required, last_beacon_frame=beacon)


@pytest_asyncio.fixture(loop_scope="module", scope="module")
async def pilot():
    async with App().run_test() as pilot:
        yield pilot


@pytest.mark.asyncio(loop_scope="module")
async def test_enter_starts_with_the_saved_settings(pilot):
    saved = AutoDeauthSettings(broadcast=False, csa_channel=14, delay_sec=60)
    got = []
    pilot.app.push_screen(AutoDeauthInputModal(_ap(), saved), got.append)
    await pilot.pause(0)
    await pilot.press("enter")
    await pilot.pause(0)
    assert got == [saved]


@pytest.mark.asyncio(loop_scope="module")
async def test_start_returns_the_edited_settings(pilot):
    got = []
    modal = AutoDeauthInputModal(_ap(), AutoDeauthSettings())
    pilot.app.push_screen(modal, got.append)
    await pilot.pause(0)
    modal.query_one("#each-client", Checkbox).value = False
    modal.query_one("#broadcast", Checkbox).value = False
    modal.query_one("#csa-channel", Select).value = 14
    modal.query_one("#delay", Select).value = 60
    await pilot.pause(0)
    modal.query_one("#btn-start", Button).press()
    await pilot.pause(0)
    assert got == [AutoDeauthSettings(each_client=False, broadcast=False, csa_channel=14, delay_sec=60)]


@pytest.mark.asyncio(loop_scope="module")
async def test_cancel_returns_none(pilot):
    got = []
    modal = AutoDeauthInputModal(_ap(), AutoDeauthSettings())
    pilot.app.push_screen(modal, got.append)
    await pilot.pause(0)
    modal.action_cancel()
    await pilot.pause(0)
    assert got == [None]


@pytest.mark.asyncio(loop_scope="module")
@pytest.mark.parametrize("ap, disabled", [
    (_ap(pmf_required=True), {"each-client", "broadcast"}),
    (_ap(beacon=None), {"csa"}),
])
async def test_methods_the_ap_blocks_are_unchecked_but_stay_saved(pilot, ap, disabled):
    got = []
    modal = AutoDeauthInputModal(ap, AutoDeauthSettings())
    pilot.app.push_screen(modal, got.append)
    await pilot.pause(0)
    for checkbox_id in _CHECKBOX_IDS:
        checkbox = modal.query_one(f"#{checkbox_id}", Checkbox)
        assert checkbox.disabled is (checkbox_id in disabled)
        assert checkbox.value is (checkbox_id not in disabled)
    modal.query_one("#btn-start", Button).press()
    await pilot.pause(0)
    assert got == [AutoDeauthSettings()]


@pytest.mark.asyncio(loop_scope="module")
async def test_start_is_disabled_with_nothing_checked(pilot):
    modal = AutoDeauthInputModal(_ap(), AutoDeauthSettings())
    pilot.app.push_screen(modal)
    await pilot.pause(0)
    for checkbox_id in _CHECKBOX_IDS:
        modal.query_one(f"#{checkbox_id}", Checkbox).value = False
    await pilot.pause(0)
    assert modal.query_one("#btn-start", Button).disabled
    assert modal.query_one("#csa-channel", Select).disabled
    await pilot.app.pop_screen()


@pytest.mark.asyncio(loop_scope="module")
async def test_a_hand_edited_channel_or_delay_opens_on_the_default(pilot):
    modal = AutoDeauthInputModal(_ap(), AutoDeauthSettings(csa_channel=13, delay_sec=7))
    pilot.app.push_screen(modal)
    await pilot.pause(0)
    assert modal.query_one("#csa-channel", Select).value is None
    assert modal.query_one("#delay", Select).value == 5
    await pilot.app.pop_screen()


def test_focus_saves_the_settings_and_starts_the_campaign_with_them():
    host = MagicMock(_target_ap=_ap())
    settings = AutoDeauthSettings(csa_channel=14)

    FocusViewV2._on_deauth_input(host, settings)

    assert Config.auto_deauth == settings
    host.app.persist_config.assert_called_once()
    host._controls.start.assert_called_once_with(DeauthCampaign, host.app.array, host._target_ap, settings,
                                                 log=host._log)


def test_cancelling_saves_and_starts_nothing():
    host = MagicMock()

    FocusViewV2._on_deauth_input(host, None)

    host.app.persist_config.assert_not_called()
    host._controls.start.assert_not_called()
