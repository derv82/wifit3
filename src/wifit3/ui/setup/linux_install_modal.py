"""Asks before installing wifit3's udev and modprobe rules on Linux."""
from __future__ import annotations

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Label

from wifit3.persist.config import Config
from wifit3.ui.setup.install_diagram import InstallDiagram


class LinuxInstallModal(ModalScreen[bool]):
    """Dismisses True to install, False to cancel. ``grantee`` is who the udev rules grant access to
    ("group sudo", "user kali"), or None as root, which needs no udev rules and no password."""

    BINDINGS = [
        Binding("y", "install", "Install"),
        Binding("n,escape", "dismiss(False)", "Cancel"),
    ]

    DEFAULT_CSS = """
    LinuxInstallModal { align: center middle; }
    LinuxInstallModal #dialog {
        width: 76; max-width: 96%; height: auto;
        border: thick $accent; background: $surface; padding: 1 2;
    }
    LinuxInstallModal #title { width: 1fr; text-align: center; text-style: bold; color: $text-accent; margin-bottom: 1; }
    LinuxInstallModal #body { width: 1fr; margin-bottom: 1; }
    LinuxInstallModal #password-on-exit { padding-left: 4; }
    LinuxInstallModal #button-row { height: auto; align: center middle; margin-top: 1; }
    LinuxInstallModal #button-row Button { margin: 0 2; }
    """

    def __init__(self, chipset: str, grantee: str | None, kernel_modules: list[str]) -> None:
        super().__init__()
        self._chipset = chipset
        self.grantee = grantee
        self._kernel_modules = kernel_modules

    def _body(self) -> str:
        steps = []
        if self.grantee:
            steps.append("Ask for sudo access (password prompt)")
            steps.append(f"Grant [b]{self.grantee}[/b] access to {self._chipset} devices ([$text-primary]udev[/] rules)")
        if self._kernel_modules:
            modules = f"[b]{', '.join(self._kernel_modules)}[/b]"
            if len(self._kernel_modules) == 1:
                steps.append(f"Blacklist kernel module {modules} ([$text-primary]modprobe[/] rules)")
            else:
                steps.append(f"Blacklist these kernel modules ([$text-primary]modprobe[/] rules):\n      {modules}")
        return ("Choosing [b $text-success]Install[/] will:\n   " + ",\n   ".join(steps) + ".\n\n"
                "Linux can't use this device for Wi-Fi until you remove these rules.\n"
                "To undo, click [b]Uninstall[/b] at wifit3's splash screen.")

    def compose(self) -> ComposeResult:
        rule_types = []
        if self.grantee:
            rule_types.append("udev")
        if self._kernel_modules:
            rule_types.append("modprobe")
        with Vertical(id="dialog"):
            yield Label("wifit3 needs permissions to use this device", id="title")
            yield InstallDiagram(" + ".join(rule_types), self._chipset)
            yield Label(self._body(), id="body")
            yield Checkbox("Remove all related rules on exit", Config.remove_rules_on_exit, compact=True,
                           id="remove-rules-on-exit")
            if self.grantee:
                yield Label("[dim](Asks for your password while exiting)[/dim]", id="password-on-exit")
            with Horizontal(id="button-row"):
                yield Button("Install", variant="success", id="install")
                yield Button("Cancel", id="cancel")

    def on_mount(self) -> None:
        self.query_one("#install", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "install":
            self.action_install()
        else:
            self.dismiss(False)

    def action_install(self) -> None:
        Config.remove_rules_on_exit = self.query_one("#remove-rules-on-exit", Checkbox).value
        self.app.persist_config()
        self.dismiss(True)
