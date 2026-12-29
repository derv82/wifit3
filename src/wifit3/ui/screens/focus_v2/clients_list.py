"""Clients list: List of related client MAC addresses underneath the AP."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional

from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.message import Message
from textual.screen import ModalScreen
from textual.widgets import Button, Label, Tooltip

from wifit3.id import Fingerprint


class EapolStatus(Enum):
    """What the session has captured for a client, worst to best."""
    NONE = "none"          # no EAPOL seen; a deauth may elicit a handshake
    PARTIAL = "partial"    # some EAPOL frames, no crackable pair yet
    PMKID = "pmkid"        # a PMKID (crackable without a client)
    CAPTURED = "captured"  # a crackable 4-way handshake


# A glyph marks only a complete capture (a crackable handshake or a PMKID). Partial EAPOL shows
# nothing: the bright ✕ deauth already flags that the client still needs one.
_EAPOL_GLYPH = {
    EapolStatus.CAPTURED: "[b green]\N{HANDSHAKE}[/]",
    EapolStatus.PMKID: "[b cyan]\N{KEY}[/]",
    EapolStatus.PARTIAL: "",
    EapolStatus.NONE: "",
}
_EAPOL_TIP = {
    EapolStatus.CAPTURED: "EAPOL handshake captured",
    EapolStatus.PMKID: "PMKID captured",
    EapolStatus.PARTIAL: "Partial EAPOL \u2014 deauth this client to complete the handshake",
    EapolStatus.NONE: "No EAPOL yet \u2014 deauth this client to capture a handshake",
}


@dataclass(frozen=True)
class ClientRow:
    """One row's data: a Client's live fields plus the EAPOL the session has for it."""
    mac: str
    signal: int
    packets: int
    fingerprint: Optional[Fingerprint]
    eapol: EapolStatus = EapolStatus.NONE


def _widget_id(mac: str) -> str:
    return "cl-" + mac.replace(":", "")


class ClientWidget(Horizontal):
    """A Client of the currently-focused target."""

    class DeauthRequested(Message):
        def __init__(self, mac: str) -> None:
            super().__init__()
            self.mac = mac

    class FingerprintClicked(Message):
        def __init__(self, mac: str, fingerprint: Fingerprint, offset: tuple[int, int]) -> None:
            super().__init__()
            self.mac = mac
            self.fingerprint = fingerprint
            self.offset = offset

    def __init__(self, client, **kwargs) -> None:
        super().__init__(id=_widget_id(client.mac), classes="client-row", **kwargs)
        self._mac = client.mac
        self._fp = client.fingerprint
        self._power = client.signal
        self._packets = client.packets
        self._eapol = getattr(client, "eapol", EapolStatus.NONE)

    def compose(self) -> ComposeResult:
        self._fp_label = Label(self._fp.emoji if self._fp else "", classes="cl-fp")
        self._mac_label = Label(self._mac, classes="cl-bssid")
        self._pwr_label = Label(str(self._power), classes="cl-pwr")
        self._pkts_label = Label(str(self._packets), classes="cl-pkts")
        self._eapol_label = Label(_EAPOL_GLYPH[self._eapol], classes="cl-eapol")
        if self._fp is not None:
            self._fp_label.tooltip = self._fp.label
            self._fp_label.add_class("fp-known")
            self._mac_label.add_class("fp-known")
        self._deauth = Button("✕", classes="cl-deauth", tooltip="Deauthenticate Client")
        self._apply_eapol(self._eapol)
        yield self._fp_label
        yield self._mac_label
        yield self._pwr_label
        yield self._pkts_label
        yield self._eapol_label
        yield self._deauth

    def _apply_eapol(self, status: "EapolStatus") -> None:
        """Paint the EAPOL glyph and dim the deauth control once a handshake/PMKID is captured,
        so the clients that still need a deauth stand out."""
        self._eapol_label.update(_EAPOL_GLYPH[status])
        self._eapol_label.tooltip = _EAPOL_TIP[status]
        captured = status in (EapolStatus.CAPTURED, EapolStatus.PMKID)
        self._deauth.set_class(captured, "captured")
        self._deauth.tooltip = ("Deauthenticate Client" if not captured
                                 else "Deauthenticate Client (handshake already captured)")

    def update_stats(self, power: int, packets: int, eapol: "EapolStatus") -> None:
        """Repaint power/packets/EAPOL in place, only on a real change (a blind ``Label.update`` at
        10 Hz wipes text selection and burns CPU)."""
        if power != self._power:
            self._power = power
            self._pwr_label.update(str(power), layout=False)      # fixed-width column
        if packets != self._packets:
            self._packets = packets
            self._pkts_label.update(str(packets), layout=False)
        if eapol != self._eapol:
            self._eapol = eapol
            self._apply_eapol(eapol)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        self.post_message(self.DeauthRequested(self._mac))

    def on_click(self, event: events.Click) -> None:
        if self._fp is not None and event.widget in (self._fp_label, self._mac_label):
            self.post_message(
                self.FingerprintClicked(self._mac, self._fp, (event.screen_x, event.screen_y)))

    # Keyboard a11y: the mac label is not focusable, so focusing the row's ✕ surfaces the
    # fingerprint as a tooltip at the button (Textual otherwise shows tooltips on hover only).
    def on_descendant_focus(self, _event: events.DescendantFocus) -> None:
        if self._fp is None:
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
    """A small popup showing a Client's vendor information."""

    BINDINGS = [Binding("escape", "dismiss", "Close", show=False)]

    DEFAULT_CSS = """
    FingerprintModal { background: $background 0%; }
    FingerprintModal > #fp-box {
        width: auto; height: auto; border: round $primary; background: $panel; padding: 0 1;
    }
    """

    def __init__(self, mac: str, fp: Fingerprint, *, offset: tuple[int, int]) -> None:
        super().__init__()
        self._mac = mac
        self._fp = fp
        self._offset = offset

    def compose(self) -> ComposeResult:
        box = Vertical(
            Label(f"{self._fp.emoji} {self._fp.label}"),
            Label(f"[dim]OUI: {self._mac[:8]}[/dim]"),
            id="fp-box",
        )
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

    def _rows_host(self) -> VerticalScroll:
        """The scroll container the client rows live in (new rows mount here)."""
        return self.query_one("#client-rows", VerticalScroll)

    def sync(self, clients) -> None:
        """Reconcile client row information to match ``clients``."""
        clients = list(clients)
        snapshot = tuple((c.mac, c.signal, c.packets, c.fingerprint,
                          getattr(c, "eapol", EapolStatus.NONE)) for c in clients)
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
                widget = ClientWidget(c)
                self._rows[c.mac] = widget
                self._rows_host().mount(widget)
            else:
                row.update_stats(c.signal, c.packets, getattr(c, "eapol", EapolStatus.NONE))
        self._update_title()

    def _remove_row(self, mac: str) -> None:
        row = self._rows.pop(mac, None)
        if row is not None:
            row.remove()

    def set_deauth_enabled(self, enabled: bool) -> None:
        """Enable/disable every deauth control (✕)."""
        if enabled == self._deauth_enabled:
            return
        self._deauth_enabled = enabled
        disabled = not enabled
        for btn in self.query(Button):
            btn.disabled = disabled

    def _update_title(self) -> None:
        title = f"CLIENTS ({len(self._rows)})"
        if self.border_title != title:
            self.border_title = title
