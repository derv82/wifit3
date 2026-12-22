import pytest
from textual.app import App
from textual.widgets import Button, Checkbox, Input, Label, Select

import wifit3.ui.vault.modals.flamejob as mod
from wifit3.persist.config import Config
from wifit3.ui.vault.modals.flamejob import FlamejobConfigModal
from wifit3.vault.tools.flamejob_api import FlamejobError, ServerWordlist
from tests.ui.wait_until import wait_until


class _Host(App):
    """A bare app to host the modal (no USB, no splash)."""


class FakeApi:
    wordlist_files = [ServerWordlist("a", "rockyou.txt"), ServerWordlist("b", "top1k.txt")]
    access_error: Exception | None = None

    def __init__(self, url: str, api_key: str, ca_bundle: str | None) -> None:
        self.url, self.api_key = url, api_key

    def check_access(self) -> str:
        if self.access_error:
            raise self.access_error
        return "nick"

    def wordlists(self) -> list[ServerWordlist]:
        return self.wordlist_files


@pytest.fixture
def server(monkeypatch):
    FakeApi.access_error = None
    monkeypatch.setattr(mod, "FlamejobApi", FakeApi)
    for name, value in (("url", None), ("api_key", None), ("wordlist_id", None),
                        ("wordlist_name", None), ("sensitive", True), ("ca_bundle", None)):
        monkeypatch.setattr(Config.flamejob, name, value)
    return FakeApi


async def _test_connection(app, pilot) -> Label:
    app.screen.query_one("#flamejob-url", Input).value = "http://server:8443"
    app.screen.query_one("#flamejob-api-key", Input).value = "fj_key"
    result = app.screen.query_one("#flamejob-test-result", Label)
    before = str(result.render())
    app.screen.query_one("#flamejob-test", Button).press()
    await wait_until(pilot, lambda: str(result.render()) != before)
    await app.workers.wait_for_complete()
    await pilot.pause(0)
    return result


async def test_confirm_saves_settings_and_keeps_the_key_out_of_the_job(server):
    app = _Host()
    async with app.run_test() as pilot:
        dismissed = []
        app.push_screen(FlamejobConfigModal(confirm_label="Save"), dismissed.append)
        await pilot.pause(0)
        await _test_connection(app, pilot)
        app.screen.query_one("#flamejob-wordlist", Select).value = "b"
        app.screen.query_one("#flamejob-sensitive", Checkbox).value = False
        app.screen.query_one("#flamejob-confirm", Button).press()
        await pilot.pause(0)

    assert dismissed == [{"wordlist_id": "b", "wordlist_name": "top1k.txt", "sensitive": False}]
    assert (Config.flamejob.url, Config.flamejob.api_key, Config.flamejob.sensitive) == (
        "http://server:8443", "fj_key", False)


async def test_failed_connection_shows_the_server_message(server):
    server.access_error = FlamejobError("HTTP 401 from http://server:8443: invalid api key")
    app = _Host()
    async with app.run_test() as pilot:
        app.push_screen(FlamejobConfigModal())
        await pilot.pause(0)
        result = await _test_connection(app, pilot)

        assert "invalid api key" in str(result.render())


async def test_confirm_without_a_wordlist_stays_open(server):
    app = _Host()
    async with app.run_test() as pilot:
        dismissed = []
        app.push_screen(FlamejobConfigModal(), dismissed.append)
        await pilot.pause(0)
        app.screen.query_one("#flamejob-url", Input).value = "http://server:8443"
        app.screen.query_one("#flamejob-api-key", Input).value = "fj_key"
        app.screen.query_one("#flamejob-confirm", Button).press()
        await pilot.pause(0)

        assert dismissed == [] and isinstance(app.screen, FlamejobConfigModal)
