"""Asks before installing the WinUSB driver on Windows."""
from __future__ import annotations

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Label, Link

from wifit3.ui.setup.install_diagram import InstallDiagram

ZADIG_URL = "https://zadig.akeo.ie"

_BODY = """\
Choosing [b $text-success]Install[/] will:
   Ask for admin access (Windows prompt),
   Replace this card's driver with WinUSB.

[$text-warning]Windows can't use this card for Wi-Fi until you uninstall WinUSB.[/]
To undo, click [b]Uninstall[/b] at wifit3's splash screen.

Or install WinUSB yourself with Zadig:"""


class WindowsInstallModal(ModalScreen[bool]):
    """Dismisses True to install, False to cancel."""

    BINDINGS = [
        Binding("y", "dismiss(True)", "Install"),
        Binding("n,escape", "dismiss(False)", "Cancel"),
    ]

    DEFAULT_CSS = """
    WindowsInstallModal { align: center middle; }
    WindowsInstallModal #dialog {
        width: 72; max-width: 96%; height: auto;
        border: thick $accent; background: $surface; padding: 1 2;
    }
    WindowsInstallModal #title { width: 1fr; text-align: center; text-style: bold; color: $text-accent; margin-bottom: 1; }
    WindowsInstallModal #body { width: 1fr; }
    WindowsInstallModal #zadig { margin: 0 0 1 3; }
    WindowsInstallModal #button-row { height: auto; align: center middle; }
    WindowsInstallModal #button-row Button { margin: 0 2; }
    """

    def __init__(self, chipset: str) -> None:
        super().__init__()
        self._chipset = chipset

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog"):
            yield Label("wifit3 needs the WinUSB driver to use this card", id="title")
            yield InstallDiagram("WinUSB driver", self._chipset)
            yield Label(_BODY, id="body")
            yield Link(ZADIG_URL, id="zadig")
            with Horizontal(id="button-row"):
                yield Button("Install", variant="success", id="install")
                yield Button("Cancel", id="cancel")

    def on_mount(self) -> None:
        self.query_one("#install", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "install")
