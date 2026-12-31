"""AutoDeauth's launch modal: which frames to send, and how often."""
from __future__ import annotations

from dataclasses import replace
from typing import Optional

from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Label, Select

from wifit3.dot11.pmf import PmfPosture
from wifit3.models import AccessPoint
from wifit3.persist.config import AutoDeauthSettings

_CSA_CHANNELS = {None: "Auto", 1: "1", 6: "6", 11: "11", 14: "14", 36: "36", 40: "40",
                 52: "52 (DFS)", 100: "100 (DFS)", 149: "149"}
_DELAYS = {5: "5 seconds", 10: "10 seconds", 20: "20 seconds", 30: "30 seconds", 45: "45 seconds",
           60: "60 seconds"}


class AutoDeauthInputModal(ModalScreen[Optional[AutoDeauthSettings]]):
    """Select the deauth methods, the CSA channel and the wait after each step."""

    AUTO_FOCUS = "#btn-start"

    BINDINGS = [Binding("escape", "cancel", "Cancel", show=True)]

    DEFAULT_CSS = """
    AutoDeauthInputModal { align: center middle; }
    AutoDeauthInputModal #dialog {
        width: 58; max-width: 100%; height: auto; max-height: 100%; overflow-y: auto;
        border: thick $primary; background: $surface; padding: 1 2;
    }
    AutoDeauthInputModal #title { width: 100%; text-align: center; text-style: bold; color: $accent; }
    AutoDeauthInputModal #about { width: 100%; text-align: center; color: $text-muted; margin-bottom: 1; }
    AutoDeauthInputModal #blocked { width: 100%; color: $text-warning; margin-bottom: 1; }
    AutoDeauthInputModal .row { height: 1; margin-bottom: 1; }
    AutoDeauthInputModal .row Label { padding-right: 1; }
    AutoDeauthInputModal .row Select { width: 16; }
    AutoDeauthInputModal #csa-row { padding-left: 4; }
    AutoDeauthInputModal #button-row { height: auto; align: center middle; }
    AutoDeauthInputModal #button-row Button { margin: 0 1; }
    """

    def __init__(self, ap: AccessPoint, settings: AutoDeauthSettings) -> None:
        super().__init__()
        self._settings = settings
        self._deauth_blocked = ap.pmf_posture in (PmfPosture.REQUIRED, PmfPosture.INVALID)
        self._csa_blocked = not ap.last_beacon_frame

    def compose(self) -> ComposeResult:
        settings = self._settings
        csa_channel = settings.csa_channel if settings.csa_channel in _CSA_CHANNELS else None
        delay_sec = settings.delay_sec if settings.delay_sec in _DELAYS else AutoDeauthSettings.delay_sec
        with Vertical(id="dialog"):
            yield Label("AutoDeauth", id="title")
            yield Label("Disconnects clients until a handshake is captured", id="about")
            if self._deauth_blocked:
                yield Label("This network uses PMF: only CSA works", id="blocked")
            elif self._csa_blocked:
                yield Label("No beacon received yet: can't send CSA", id="blocked")
            yield Checkbox("Deauth each client, one by one", settings.each_client and not self._deauth_blocked,
                           disabled=self._deauth_blocked, compact=True, id="each-client")
            yield Checkbox("Deauth all clients at once (broadcast)", settings.broadcast and not self._deauth_blocked,
                           disabled=self._deauth_blocked, compact=True, id="broadcast")
            yield Checkbox("Channel Switch Announcement (CSA)", settings.csa and not self._csa_blocked,
                           disabled=self._csa_blocked, compact=True, id="csa")
            with Horizontal(id="csa-row", classes="row"):
                yield Label("Switch to channel")
                yield Select([(label, channel) for channel, label in _CSA_CHANNELS.items()],
                             value=csa_channel, allow_blank=False, compact=True, id="csa-channel")
            with Horizontal(classes="row"):
                yield Label("Deauth every")
                yield Select([(label, seconds) for seconds, label in _DELAYS.items()],
                             value=delay_sec, allow_blank=False, compact=True, id="delay")
            with Horizontal(id="button-row"):
                yield Button("Start AutoDeauth", variant="primary", id="btn-start")
                yield Button("Cancel", id="btn-cancel")

    def on_mount(self) -> None:
        self._sync_disabled()

    @on(Checkbox.Changed)
    def _sync_disabled(self) -> None:
        self.query_one("#csa-channel", Select).disabled = not self._checked("csa")
        self.query_one("#btn-start", Button).disabled = not (
            self._checked("each-client") or self._checked("broadcast") or self._checked("csa"))

    def _checked(self, checkbox_id: str) -> bool:
        return self.query_one(f"#{checkbox_id}", Checkbox).value

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(self._selected_settings() if event.button.id == "btn-start" else None)

    def action_cancel(self) -> None:
        self.dismiss(None)

    def _selected_settings(self) -> AutoDeauthSettings:
        """The settings to save; a checkbox this AP disables keeps its saved value."""
        settings = replace(self._settings, csa_channel=self.query_one("#csa-channel", Select).value,
                           delay_sec=self.query_one("#delay", Select).value)
        if not self._deauth_blocked:
            settings.each_client = self._checked("each-client")
            settings.broadcast = self._checked("broadcast")
        if not self._csa_blocked:
            settings.csa = self._checked("csa")
        return settings
