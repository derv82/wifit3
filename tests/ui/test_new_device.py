"""The mid-session new-device prompt (ui/screens/new_device.py): shows the card, dismisses a bool."""
import pytest
from textual.app import App
from textual.widgets import Button

from wifit3.chips.products import ALFA
from wifit3.models import DeviceID
from wifit3.ui.screens.new_device import NewDeviceDialog


class _Host(App):
    """A bare app to host the modal (no USB, no splash)."""


async def _prompt(pilot, app):
    result = {}
    device = DeviceID(vid=0x0BDA, pid=0x8812, chipset="RTL8812AU", products=(ALFA.AWUS036ACH,))
    app.push_screen(NewDeviceDialog(device),
                    lambda value: result.__setitem__("value", value))
    await pilot.pause(0)
    return result


@pytest.mark.asyncio
async def test_shows_description_and_prompt():
    app = _Host()
    async with app.run_test() as pilot:
        await _prompt(pilot, app)
        modal = app.screen
        assert isinstance(modal, NewDeviceDialog)
        assert "RTL8812AU (ALFA AWUS036AC/H)" in str(modal.query_one("#desc").render())
        assert "A new wireless device was detected" in str(modal.query_one("#title").render())


@pytest.mark.asyncio
async def test_yes_dismisses_true():
    app = _Host()
    async with app.run_test() as pilot:
        result = await _prompt(pilot, app)
        app.screen.query_one("#btn-yes", Button).press()
        await pilot.pause(0)
        assert result["value"] is True


@pytest.mark.asyncio
async def test_no_dismisses_false():
    app = _Host()
    async with app.run_test() as pilot:
        result = await _prompt(pilot, app)
        app.screen.query_one("#btn-no", Button).press()
        await pilot.pause(0)
        assert result["value"] is False
