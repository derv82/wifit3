"""Asks before removing wifit3's udev and modprobe rules on Linux."""
from __future__ import annotations

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Label

from wifit3.setup.linux import ChipsetRules


class LinuxUninstallModal(ModalScreen[str | None]):
    """Dismisses "narrow" (this chipset), "wide" (also ``siblings``) or None (cancel).
    ``siblings`` are the other installed chipsets that blacklist the same kernel modules."""

    BINDINGS = [Binding("n,escape", "dismiss(None)", "Cancel")]

    DEFAULT_CSS = """
    LinuxUninstallModal { align: center middle; }
    LinuxUninstallModal #dialog {
        width: 72; max-width: 96%; height: auto;
        border: thick $accent; background: $surface; padding: 1 2;
    }
    LinuxUninstallModal #title { width: 1fr; text-align: center; text-style: bold; color: $text-accent; margin-bottom: 1; }
    LinuxUninstallModal #body { width: 1fr; margin-bottom: 1; }
    LinuxUninstallModal #button-row { height: auto; align: center middle; }
    LinuxUninstallModal #button-row Button { margin: 0 1; }
    """

    def __init__(self, own: ChipsetRules, siblings: list[ChipsetRules]) -> None:
        super().__init__()
        self._own = own
        self._siblings = siblings
        self._has_own_files = own.udev_file is not None or own.modprobe_file is not None

    def _rules_text(self, removed: list[ChipsetRules]) -> str:
        udev_files = [rules.udev_file for rules in removed if rules.udev_file]
        modprobe_files = [rules.modprobe_file for rules in removed if rules.modprobe_file]
        types, files = [], []
        if udev_files:
            types.append("[$text-primary]udev[/]")
            files += [f"[b $text-primary]{file}[/]" for file in udev_files]
            files.append("    [dim]Grants userspace access to the device[/]")
        if modprobe_files:
            types.append("[$text-primary]modprobe[/]")
            files += [f"[b $text-primary]{file}[/]" for file in modprobe_files]
            modules = sorted({module for rules in removed for module in rules.kernel_modules})
            noun = "kernel module" if len(modules) == 1 else "kernel modules"
            files.append(f"    [dim]Blacklists {noun} {', '.join(modules)}[/]")
        chipsets = ", ".join(rules.chipset for rules in removed)
        return f"This removes wifit3's {' and '.join(types)} rules for {chipsets}:\n\n" + "\n".join(files)

    def _body(self) -> str:
        if not self._has_own_files:
            return self._rules_text(self._siblings) + (
                "\n\nThe device returns to normal after unplugging and replugging.")
        text = self._rules_text([self._own])
        if not self._siblings:
            return text + "\n\nThe device returns to normal after unplugging and replugging."
        shared_modules = {module for rules in self._siblings for module in rules.kernel_modules}
        if self._own.kernel_modules:
            shared_modules &= set(self._own.kernel_modules)
        sibling_files = "\n".join(f"[b $text-primary]{rules.modprobe_file}[/]" for rules in self._siblings)
        return text + (
            f"\n\nwifit3 also blacklists [b]{', '.join(sorted(shared_modules))}[/b] in these rules:\n{sibling_files}\n\n"
            f"Remove all {len(self._siblings) + 1} then replug to return the device to normal.")

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog"):
            yield Label("Remove wifit3's rules?", id="title")
            yield Label(self._body(), id="body")
            with Horizontal(id="button-row"):
                if self._has_own_files and self._siblings:
                    chipsets = ", ".join(rules.chipset for rules in [self._own, *self._siblings])
                    yield Button(f"Remove {self._own.chipset} (1)", variant="success", id="narrow")
                    yield Button(f"Remove All ({len(self._siblings) + 1})", variant="success", id="wide",
                                 tooltip=f"Removes the udev and modprobe rules for {chipsets}")
                elif self._siblings:
                    yield Button("Remove", variant="success", id="wide")
                else:
                    yield Button("Remove", variant="success", id="narrow")
                yield Button("Cancel", id="cancel")

    def on_mount(self) -> None:
        self.query_one("#cancel", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(None if event.button.id == "cancel" else event.button.id)
