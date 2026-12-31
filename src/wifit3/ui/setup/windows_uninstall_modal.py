"""Asks before uninstalling the WinUSB driver on Windows."""
from __future__ import annotations

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Label


class WindowsUninstallModal(ModalScreen[bool]):
    """Dismisses True to uninstall, False to cancel."""

    BINDINGS = [Binding("n,escape", "dismiss(False)", "Cancel")]

    DEFAULT_CSS = """
    WindowsUninstallModal { align: center middle; }
    WindowsUninstallModal #dialog {
        width: 72; max-width: 96%; height: auto;
        border: thick $accent; background: $surface; padding: 1 2;
    }
    WindowsUninstallModal #title { width: 1fr; text-align: center; text-style: bold; color: $text-accent; margin-bottom: 1; }
    WindowsUninstallModal #body { width: 1fr; margin-bottom: 1; }
    WindowsUninstallModal #button-row { height: auto; align: center middle; }
    WindowsUninstallModal #button-row Button { margin: 0 2; }
    """

    def __init__(self, chipset: str) -> None:
        super().__init__()
        self._chipset = chipset

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog"):
            yield Label("Uninstall wifit3's WinUSB driver?", id="title")
            yield Label(
                f"This will uninstall the WinUSB driver for [b]{self._chipset}[/b].\n"
                "The card will return to normal on Windows.\n\n"
                "You can re-install WinUSB at any time by clicking [b]START[/b].", id="body")
            with Horizontal(id="button-row"):
                yield Button("Uninstall", variant="success", id="uninstall")
                yield Button("Cancel", id="cancel")

    def on_mount(self) -> None:
        self.query_one("#cancel", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "uninstall")
