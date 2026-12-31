"""The wifit3 <-> driver <-> device picture at the top of the install modals."""
from __future__ import annotations

from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from textual.widgets import Static

_PULSE_REDS = ("#6e0000", "#8a0000", "#a40000", "#c00000", "#a40000", "#8a0000")
_PULSE_SECONDS = 0.16


class InstallDiagram(Static):
    """``required`` names the missing link between wifit3 and the chipset; its badge pulses red."""

    DEFAULT_CSS = "InstallDiagram { content-align: center middle; margin-bottom: 1; }"

    def __init__(self, required: str, chipset: str) -> None:
        super().__init__()
        self._required = required
        self._chipset = chipset
        self._red_index = 0

    def on_mount(self) -> None:
        self.update(self._diagram())
        self.set_interval(_PULSE_SECONDS, self._pulse)

    def _pulse(self) -> None:
        self._red_index = (self._red_index + 1) % len(_PULSE_REDS)
        self.update(self._diagram())

    def _diagram(self) -> Table:
        diagram = Table.grid(padding=(0, 1))
        for _ in range(5):
            diagram.add_column(justify="center", vertical="middle")
        diagram.add_row(
            Panel("wifit3", border_style="green"),
            Text("◄──►", style="bold"),
            Panel(self._required, border_style="red"),
            Text("◄──►", style="bold"),
            Panel(self._chipset, border_style="green"))
        diagram.add_row(
            Text("✓", style="bold green"),
            "",
            Text(" ✗ REQUIRED ", style=f"bold white on {_PULSE_REDS[self._red_index]}"),
            "",
            Text("✓ SUPPORTED", style="bold green"))
        return diagram
