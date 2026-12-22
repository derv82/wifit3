from collections.abc import Sequence
from typing import Any, Optional

from rich.markup import escape
from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Input, Label, Select

from wifit3.persist.ap_state import DatedHashline
from wifit3.persist.config import Config, ConfigError
from wifit3.vault.tools.flamejob_api import FlamejobApi, FlamejobError, ServerWordlist

_SERVER_URL_HINT = "[dim]The flamejobd API, e.g. http://192.168.1.10:8443[/dim]"
_API_KEY_HINT = "[dim]Dashboard → API keys (fj_…); an operator role or higher[/dim]"
_CA_BUNDLE_HINT = "[dim]Optional PEM file, for a server behind a private CA[/dim]"
_REFRESH_HINT = "[dim]Refresh to list wordlists[/dim]"


class FlamejobConfigModal(ModalScreen[dict]):
    """Server, API key and wordlist for flamejob jobs; dismisses with the job's ``config``, or
    None when cancelled."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    # CSS, not DEFAULT_CSS: the app's `Button { min-width: 12 }` outranks any DEFAULT_CSS rule.
    CSS = """
    #flamejob-reveal { min-width: 0; width: auto; }
    #flamejob-test { min-width: 0; width: auto; }
    """

    DEFAULT_CSS = """
    FlamejobConfigModal {
        align: center middle;
        background: rgba(0, 0, 0, 0.5);
    }
    #flamejob-dialog {
        width: 64;
        max-width: 100%;
        height: auto;
        max-height: 100%;
        padding: 0 1;
        background: $surface;
        border: solid $primary;
    }
    #flamejob-body { height: auto; max-height: 1fr; }
    #flamejob-title {
        width: 1fr;
        text-align: center;
        text-style: bold;
        color: $accent;
    }
    #flamejob-dialog Horizontal { height: auto; }
    #flamejob-api-key-label { width: 1fr; }
    #flamejob-test-row { margin-top: 1; }
    #flamejob-test-result { width: 1fr; margin-left: 1; }
    .flamejob-hint { padding-left: 3; }
    .flamejob-target-label { width: 10; height: 3; content-align: left middle; }
    .flamejob-target-row Select { width: 1fr; }
    #flamejob-buttons { align: right middle; }
    """

    def __init__(self, confirm_label: str = "Launch", bssid: Optional[str] = None,
                 probed_ssids: Sequence[str] = (), hashlines: Sequence[DatedHashline] = (),
                 capture_ids: Sequence[str] = ()) -> None:
        """``confirm_label`` "Save" configures the tool without the caller launching a job; the
        other arguments (LaunchModalConstructor's) are unused: the server holds the wordlists."""
        super().__init__()
        self._confirm_label = confirm_label
        settings = Config.flamejob
        self._wordlists: dict[str, str] = {}
        if settings.wordlist_id:
            self._wordlists[settings.wordlist_id] = settings.wordlist_name or settings.wordlist_id

    def compose(self) -> ComposeResult:
        with Vertical(id="flamejob-dialog"):
            with VerticalScroll(id="flamejob-body"):
                yield Label("Flamejob", id="flamejob-title")
                yield from self._compose_server()
                yield from self._compose_test()
                yield from self._compose_targets()
                with Horizontal(id="flamejob-buttons"):
                    yield Button("Cancel", variant="error", id="flamejob-cancel")
                    yield Button(self._confirm_label, variant="success", id="flamejob-confirm")

    def _compose_server(self) -> ComposeResult:
        settings = Config.flamejob
        yield Label("Server URL:")
        yield Input(settings.url or "", placeholder="http://192.168.1.10:8443", id="flamejob-url")
        yield Label(_SERVER_URL_HINT, classes="flamejob-hint")
        with Horizontal():
            yield Label("API key:", id="flamejob-api-key-label")
            yield Button("reveal", compact=True, id="flamejob-reveal")
        yield Input(settings.api_key or "", password=True, id="flamejob-api-key")
        yield Label(_API_KEY_HINT, classes="flamejob-hint")
        yield Label("CA bundle:")
        yield Input(settings.ca_bundle or "", placeholder="/etc/ssl/flamejob-ca.pem",
                    id="flamejob-ca-bundle")
        yield Label(_CA_BUNDLE_HINT, classes="flamejob-hint")

    def _compose_test(self) -> ComposeResult:
        with Horizontal(id="flamejob-test-row"):
            yield Button("Test / Refresh", "primary", compact=True, id="flamejob-test")
            yield Label("" if self._wordlists else _REFRESH_HINT, id="flamejob-test-result")

    def _compose_targets(self) -> ComposeResult:
        settings = Config.flamejob
        with Horizontal(classes="flamejob-target-row"):
            yield Label("Wordlist:", classes="flamejob-target-label")
            yield Select([(name, file_id) for file_id, name in self._wordlists.items()],
                         prompt="Choose a wordlist", value=settings.wordlist_id or Select.NULL,
                         id="flamejob-wordlist")
        yield Checkbox("Keep off cloud GPUs (sensitive hashlist)", settings.sensitive,
                       id="flamejob-sensitive")

    @on(Button.Pressed, "#flamejob-reveal")
    def _toggle_reveal(self, event: Button.Pressed) -> None:
        event.stop()
        api_key = self.query_one("#flamejob-api-key", Input)
        api_key.password = not api_key.password
        event.button.label = "reveal" if api_key.password else "hide"

    @on(Button.Pressed, "#flamejob-test")
    def _test_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        self.query_one("#flamejob-test-result", Label).update("[dim]Connecting...[/dim]")
        self._test(*self._server_inputs())

    def _server_inputs(self) -> tuple[str, str, str]:
        return (self.query_one("#flamejob-url", Input).value.strip(),
                self.query_one("#flamejob-api-key", Input).value.strip(),
                self.query_one("#flamejob-ca-bundle", Input).value.strip())

    @work(thread=True, exclusive=True, group="flamejob-test")
    def _test(self, url: str, api_key: str, ca_bundle: str) -> None:
        try:
            api = FlamejobApi(url, api_key, ca_bundle or None)
            username = api.check_access()
            wordlists = api.wordlists()
        except (FlamejobError, OSError) as e:
            self.app.call_from_thread(self._show_test_failure, str(e))
            return
        self.app.call_from_thread(self._show_wordlists, username, wordlists)

    def _show_test_failure(self, message: str) -> None:
        if not self.is_attached:
            return
        self.query_one("#flamejob-test-result", Label).update(f"[$error]{escape(message)}[/]")

    def _show_wordlists(self, username: str, wordlists: list[ServerWordlist]) -> None:
        if not self.is_attached:
            return
        result = self.query_one("#flamejob-test-result", Label)
        if wordlists:
            count = f"{len(wordlists)} wordlist{'' if len(wordlists) == 1 else 's'}"
            result.update(f"[$success]Connected as {escape(username)} · {count}[/]")
        else:
            result.update("[$warning]Connected · no wordlists found[/]")
        self._wordlists = {w.file_id: w.name for w in wordlists}
        select = self.query_one("#flamejob-wordlist", Select)
        chosen = select.value
        select.set_options([(w.name, w.file_id) for w in wordlists])
        if chosen in self._wordlists:
            select.value = chosen
        elif len(wordlists) == 1:
            select.value = wordlists[0].file_id

    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#flamejob-cancel")
    def _cancel(self, event: Button.Pressed) -> None:
        event.stop()
        self.action_cancel()

    @on(Button.Pressed, "#flamejob-confirm")
    def _confirm(self, event: Button.Pressed) -> None:
        event.stop()
        url, api_key, ca_bundle = self._server_inputs()
        if not (url and api_key):
            self.notify("Please provide the server URL and API key", severity="error")
            return
        wordlist_id = self.query_one("#flamejob-wordlist", Select).selection
        if wordlist_id is None:
            self.notify("Please refresh and choose a wordlist", severity="error")
            return
        config = {"wordlist_id": wordlist_id, "wordlist_name": self._wordlists.get(wordlist_id, ""),
                  "sensitive": self.query_one("#flamejob-sensitive", Checkbox).value}
        self._remember(url, api_key, ca_bundle, config)
        self.dismiss(config)

    def _remember(self, url: str, api_key: str, ca_bundle: str, config: dict[str, Any]) -> None:
        settings = Config.flamejob
        settings.url = url
        settings.api_key = api_key
        settings.ca_bundle = ca_bundle or None
        settings.wordlist_id = config["wordlist_id"]
        settings.wordlist_name = config["wordlist_name"]
        settings.sensitive = config["sensitive"]
        try:
            Config.save()
        except ConfigError as e:
            self.notify(str(e), title="Config Error", severity="warning")
