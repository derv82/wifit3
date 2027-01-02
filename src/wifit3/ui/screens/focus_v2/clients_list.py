"""Clients list: List of related client MAC addresses underneath the AP."""
from __future__ import annotations

import time
from typing import Iterable

from rich.cells import cell_len
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.message import Message
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, Static, Tooltip

from wifit3.dot11.mac import str_to_mac
from wifit3.id import Fingerprint
from wifit3.models.client import PACKET_INTERVAL_S, Client
from wifit3.persist.config import Config
from wifit3.ui.signal_bar import render_mini_signal_bar

_LOCALLY_ADMINISTERED = 0x02
_RANDOM_MAC = "Random MAC"
_SPARKLINE_BLOCKS = "▁▂▃▄▅▆▇█"


def _widget_id(mac: str) -> str:
    return "cl-" + mac.replace(":", "")


def _vendor(mac: str, fingerprint: Fingerprint | None) -> str:
    if fingerprint is not None:
        return fingerprint.label
    if str_to_mac(mac)[0] & _LOCALLY_ADMINISTERED:
        return _RANDOM_MAC
    return "Unknown vendor"


def _signal(dbm: int) -> str:
    return f"{dbm}dBm" if dbm > -100 else "?"


class ClientSparkline(Static):
    """A client's packets, one column per PACKET_INTERVAL_S, newest on the right. The first step up
    is 1 packet and every step after it is twice as many, so clients compare at a glance."""

    def __init__(self, client) -> None:
        super().__init__(classes="cl-sparkline")
        self.client = client
        self._bars = ""

    def on_resize(self) -> None:
        self.repaint()

    def repaint(self) -> None:
        now = int(time.time() / PACKET_INTERVAL_S)
        bars = " "                                               # not a margin: with no room, nothing shows
        for interval in range(now - self.size.width + 1, now):   # up to the last full one
            packets = self.client.packets_by_interval.get(interval, 0)
            bars += _SPARKLINE_BLOCKS[min(packets.bit_length(), len(_SPARKLINE_BLOCKS) - 1)]
        if bars != self._bars:
            self._bars = bars
            self.update(bars, layout=False)


class ClientWidget(Container):
    """A Client of the currently-focused target: two lines, or one where the screen is small."""

    BINDINGS = [Binding("escape", "end_rename", "Cancel")]

    class Renamed(Message):
        """A client's nickname in Config was set or cleared."""

    class DeauthRequested(Message):
        def __init__(self, mac: str) -> None:
            super().__init__()
            self.mac = mac

    class FingerprintClicked(Message):
        def __init__(self, mac: str, fingerprint: Fingerprint | None, probed_ssids: Iterable[str],
                     offset: tuple[int, int]) -> None:
            super().__init__()
            self.mac = mac
            self.fingerprint = fingerprint
            self.probed_ssids = probed_ssids
            self.offset = offset

    def __init__(self, client, has_handshake: bool = False, ap_ssid: str | None = None, **kwargs) -> None:
        super().__init__(id=_widget_id(client.mac), classes="client-row", **kwargs)
        self._mac = client.mac
        self._client = client
        self._sparkline = ClientSparkline(client)
        self._ap_ssid = ap_ssid
        self._fp = client.fingerprint
        self._vendor = _vendor(client.mac, client.fingerprint)
        self._power = client.signal
        self._packets = client.packets
        self._probe_count = 0
        self._handshake_label = Label("[ansi_green]✓HS[/]", classes="cl-handshake")
        self._handshake_label.tooltip = "Handshake Captured"
        self._handshake_label.visible = has_handshake     # not display: the column keeps its width

    def compose(self) -> ComposeResult:
        self._name_label = Label(classes="cl-name", markup=False)
        self._rename_button = Button("✎", classes="cl-rename-button", tooltip="Rename Client")
        self._show_name()
        self._fp_label = Label(self._fp.emoji if self._fp else "", classes="cl-fp")
        self._mac_label = Label(self._mac, classes="cl-bssid")
        self._pwr_label = Label(_signal(self._power), classes="cl-pwr")
        self._bar_label = Label(render_mini_signal_bar(self._power), classes="cl-bar")
        self._probes_label = Label(classes="cl-probes")
        self._show_probe_count()
        self._pkts_label = Label(str(self._packets), classes="cl-pkts")
        if self._fp is not None:
            self._fp_label.tooltip = self._fp.label
        self._deauth = Button("✕", classes="cl-deauth", tooltip="Deauthenticate Client")
        yield self._fp_label
        yield Horizontal(
            Horizontal(self._name_label, self._rename_button, classes="cl-title"),
            self._pkts_label, self._bar_label, self._handshake_label, self._deauth,
            classes="cl-line1")
        yield Horizontal(self._mac_label, self._probes_label, self._sparkline, self._pwr_label,
                         classes="cl-line2")

    def update_stats(self, client: Client, ap_ssid: str | None = None) -> None:
        """Repaint power/packets in place, only on a real change (a blind ``Label.update`` at 10 Hz
        wipes text selection and burns CPU)."""
        self._client = self._sparkline.client = client         # a new object after its AP was evicted
        if client.signal != self._power:
            self._power = client.signal
            self._pwr_label.update(_signal(self._power), layout=False)      # fixed-width column
            self._bar_label.update(render_mini_signal_bar(self._power), layout=False)
        if client.packets != self._packets:
            self._packets = client.packets
            self._pkts_label.update(str(self._packets), layout=False)
        self._ap_ssid = ap_ssid
        self._show_probe_count()

    def _other_probed_ssids(self) -> set[str]:
        """The SSIDs it probed for, without the SSID of the AP it's on."""
        return self._client.probed_ssids - {self._ap_ssid}

    def _show_probe_count(self) -> None:
        count = len(self._other_probed_ssids())
        if count != self._probe_count:
            self._probe_count = count
            if count:
                self._probes_label.update(f" [dim]({count} {'probe' if count == 1 else 'probes'})[/dim]")
            else:
                self._probes_label.update("")

    def show_handshake(self, has_handshake: bool) -> None:
        self._handshake_label.visible = has_handshake

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button is not self._rename_button:
            self.post_message(self.DeauthRequested(self._mac))
        elif self.has_class("-renaming"):
            self.action_end_rename()
        else:
            self._start_rename()

    def _show_name(self) -> None:
        name = Config.client_nickname(self._mac) or self._vendor
        self._name_label.update(name)
        self._name_label.styles.max_width = cell_len(name)     # keeps the rename button next to it
        self._name_label.set_class(name == _RANDOM_MAC, "random-mac")

    def _start_rename(self) -> None:
        name_input = Input(Config.client_nickname(self._mac) or self._vendor, compact=True, classes="cl-name-input")
        self.query_one(".cl-title").mount(name_input, before=self._rename_button)
        name_input.focus()                                     # selects all of it
        self.add_class("-renaming")
        self._rename_button.label = "✕"
        self._rename_button.tooltip = "Cancel"

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        name = event.value.strip()
        Config.set_client_nickname(self._mac, "" if name == self._vendor else name)
        self._show_name()
        self.post_message(self.Renamed())
        self.action_end_rename()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        return action != "end_rename" or self.has_class("-renaming")

    def action_end_rename(self) -> None:
        self._rename_button.focus()                            # else the focus lands on the deauth button
        self.query_one(Input).remove()
        self.remove_class("-renaming")
        self._rename_button.label = "✎"
        self._rename_button.tooltip = "Rename Client"

    def on_click(self, event: events.Click) -> None:
        if event.widget in (self._fp_label, self._mac_label):
            self.post_message(
                self.FingerprintClicked(self._mac, self._fp, self._other_probed_ssids(),
                                        (event.screen_x, event.screen_y)))

    # Keyboard a11y: the mac label is not focusable, so focusing the row's ✕ surfaces the
    # fingerprint as a tooltip at the button (Textual otherwise shows tooltips on hover only).
    def on_descendant_focus(self, event: events.DescendantFocus) -> None:
        if self._fp is None or event.widget is not self._deauth:
            return
        try:
            tooltip = self.screen.query_one(Tooltip)
        except Exception:
            return
        tooltip.update(self._fp.label)
        tooltip.absolute_offset = self._deauth.region.offset
        tooltip.display = True

    def on_descendant_blur(self, _event: events.DescendantBlur) -> None:
        try:
            self.screen.query_one(Tooltip).display = False
        except Exception:
            pass


class FingerprintModal(ModalScreen[None]):
    """A small popup showing a Client's vendor and the SSIDs it probed for."""

    BINDINGS = [Binding("escape", "dismiss", "Close", show=False)]

    DEFAULT_CSS = """
    FingerprintModal { background: $background 0%; }
    FingerprintModal > #fp-box {
        width: auto; height: auto; border: round $primary; background: $panel; padding: 0 1;
    }
    FingerprintModal #fp-probed-ssids { width: auto; height: auto; max-height: 10; padding: 0 0 0 2; }
    """

    def __init__(self, mac: str, fp: Fingerprint | None, probed_ssids: Iterable[str] = (), *,
                 offset: tuple[int, int]) -> None:
        super().__init__()
        self._mac = mac
        self._fp = fp
        self._probed_ssids = sorted(probed_ssids)
        self._offset = offset

    def compose(self) -> ComposeResult:
        vendor = _vendor(self._mac, self._fp)
        rows = [Label(f"{self._fp.emoji} {vendor}" if self._fp is not None else vendor)]
        if vendor != _RANDOM_MAC:
            rows.append(Label(f"[dim]OUI: {self._mac[:8]}[/dim]"))
        if self._probed_ssids:
            rows.append(Label(f"Probed SSIDs ({len(self._probed_ssids)}):"))
            rows.append(VerticalScroll(Label("\n".join(self._probed_ssids), markup=False), id="fp-probed-ssids"))
        else:
            rows.append(Label("[dim]No probed SSIDs[/dim]"))
        box = Vertical(*rows, id="fp-box")
        box.styles.offset = self._offset
        yield box

    def on_mount(self) -> None:
        # The box's real size isn't known until after layout, so a click near the screen edge
        # would place it partly off-screen; clamp once the size is known.
        self.call_after_refresh(self._keep_on_screen)

    def _keep_on_screen(self) -> None:
        box = self.query_one("#fp-box")
        max_x = max(0, self.size.width - box.outer_size.width)
        max_y = max(0, self.size.height - box.outer_size.height)
        x, y = self._offset
        box.styles.offset = (max(0, min(x, max_x)), max(0, min(y, max_y)))

    def on_click(self, event: events.Click) -> None:
        if event.widget is self:            # the transparent backdrop, not the box or its labels
            self.dismiss()


class ClientsList(Vertical):
    def __init__(self, clients, **kwargs) -> None:
        super().__init__(**kwargs)
        self._clients = clients
        self._rows: dict[str, ClientWidget] = {}
        self._handshake_macs: set[str] = set()  # Clients that provided handshakes
        self._deauth_enabled: bool | None = None
        self._last_snapshot: tuple | None = None

    def compose(self) -> ComposeResult:
        # Broadcast button pinned at the top; only the row list scrolls below it.
        yield Button("Deauth all", id="deauth-all", classes="bcast-btn",
                     tooltip="Deauthenticate all clients (Broadcast)")
        rows = []
        for c in self._clients:
            widget = ClientWidget(c)
            self._rows[c.mac] = widget
            rows.append(widget)
        yield VerticalScroll(*rows, id="client-rows")

    def on_mount(self) -> None:
        self._update_title()
        self.set_interval(PACKET_INTERVAL_S, self._repaint_sparklines)     # one timer, so they move together

    def _repaint_sparklines(self) -> None:
        for sparkline in self.query(ClientSparkline):
            sparkline.repaint()

    def _rows_host(self) -> VerticalScroll:
        """The scroll container the client rows live in (new rows mount here)."""
        return self.query_one("#client-rows", VerticalScroll)

    def sync(self, clients, ap_ssid: str | None = None) -> None:
        """Reconcile client row information to match ``clients``."""
        clients = list(clients)
        snapshot = (ap_ssid, *((c.mac, c.signal, c.packets, c.fingerprint) for c in clients))
        if snapshot == self._last_snapshot:
            return
        self._last_snapshot = snapshot
        current = {c.mac for c in clients}
        for mac in list(self._rows):
            if mac not in current:
                self._remove_row(mac)
        for c in clients:
            row = self._rows.get(c.mac)
            if row is None:
                if self.query(f"#{_widget_id(c.mac)}"):
                    continue
                widget = ClientWidget(c, c.mac in self._handshake_macs, ap_ssid)
                self._rows[c.mac] = widget
                self._rows_host().mount(widget)
            else:
                row.update_stats(c, ap_ssid)
        self._update_title()

    def _remove_row(self, mac: str) -> None:
        row = self._rows.pop(mac, None)
        if row is not None:
            row.remove()

    def set_handshake_macs(self, macs: set[str]) -> None:
        self._handshake_macs = set(macs)
        for mac, row in self._rows.items():
            row.show_handshake(mac in macs)

    def add_handshake_mac(self, mac: str) -> None:
        self._handshake_macs.add(mac)
        row = self._rows.get(mac)
        if row is not None:
            row.show_handshake(True)

    def set_deauth_enabled(self, enabled: bool) -> None:
        """Enable/disable every deauth control (✕)."""
        if enabled == self._deauth_enabled:
            return
        self._deauth_enabled = enabled
        disabled = not enabled
        for btn in self.query("#deauth-all, .cl-deauth"):
            btn.disabled = disabled

    def _update_title(self) -> None:
        title = f"CLIENTS ({len(self._rows)})"
        if self.border_title != title:
            self.border_title = title
