"""Endpoint ANSI art + the green-LED breathe.

The ``.ans`` files are pre-rendered 24-bit art, 20x10 cells each. Convention:
any cell painted dark green ``rgb(0,128,0)`` is a live-indicator LED. The
breather lerps it toward bright green ``(0,255,0)`` and back on a slow cycle, so
the art self-describes what animates without coordinate tables in code (paint a
cell dark green and it breathes).
"""
from __future__ import annotations

import math
from functools import lru_cache
from pathlib import Path

from rich import get_console
from rich.color import Color
from rich.style import Style
from rich.text import Span, Text
from textual.geometry import Region
from textual.strip import Strip
from textual.widget import Widget

from wifit3.chips.products import ALFA, ASUS, Buffalo, DLink, Mercusys, Netgear, Panda, ProductName, TPLink
from wifit3.id.product import resolve_product
from wifit3.wlan.interface import WlanInterface
from ...ansi_art import make_black_transparent

_ASSETS = Path(__file__).parent.parent.parent / "assets"
_GENERIC = "focus-card.ans"        # fallback card art when no per-card art resolves
_LED = (0, 128, 0)                 # dark green = the animation target

# Hybrid LED levels (green channel, 0-255). Idle is a *dim* breathe band so the
# art reads "alive but quiet"; a real packet punches a bright flicker spike well
# above that band, so activity is unmistakable against the idle glow.
_BREATHE_LO = 60
_BREATHE_HI = 150
_FLICKER_GREEN = 255
_BREATHE_LEVELS = 4    # each level change repaints the LED cells; ~4 repaints/s per cycle


@lru_cache(maxsize=None)
def _load(name: str) -> Text:
    try:
        raw = (_ASSETS / name).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        # A map entry pointing at a not-yet-drawn .ans must never crash the screen.
        raw = (_ASSETS / _GENERIC).read_text(encoding="utf-8")
    return Text.from_ansi(raw)


def art_size(name: str) -> tuple[int, int]:
    """(cell width, row count) of the art, used to pin the widget box."""
    lines = _load(name).split("\n")
    return max((len(ln.plain) for ln in lines), default=0), len(lines)


def _is_led(color: Color | None) -> bool:
    return color is not None and color.triplet is not None and tuple(color.triplet) == _LED


@lru_cache(maxsize=None)
def _transparent(name: str) -> Text:
    """Art with pure-black backgrounds made transparent."""
    return make_black_transparent(_load(name))


def _paint(name: str, green: int) -> Text:
    """The (transparent) art with its LED cells set to ``rgb(0, green, 0)``."""
    lit = Color.from_rgb(0, green, 0)
    src = _transparent(name)
    spans: list[Span] = []
    for span in src.spans:
        st = span.style
        if isinstance(st, Style) and _is_led(st.color):
            st = st + Style(color=lit)
        spans.append(Span(span.start, span.end, st))
    out = src.copy()
    out.spans = spans
    return out


@lru_cache(maxsize=None)
def _strips(name: str, green: int) -> list[Strip]:
    """The rows of ``_paint``, rendered once per LED level."""
    return [Strip(line.render(get_console()), line.cell_len) for line in _paint(name, green).split("\n")]


@lru_cache(maxsize=None)
def _led_cells(name: str) -> list[Region]:
    """Where the LED cells are in the art; empty for a card without one."""
    return [Region(span.start, y, span.end - span.start, 1)
            for y, line in enumerate(_transparent(name).split("\n"))
            for span in line.spans if isinstance(span.style, Style) and _is_led(span.style.color)]


def _breathe_green(phase: float) -> int:
    """Idle-glow green level for ``phase`` (0..1, one smooth lo->hi->lo cycle)."""
    factor = (1.0 - math.cos(2.0 * math.pi * phase)) / 2.0      # 0 -> 1 -> 0
    step = round(factor * (_BREATHE_LEVELS - 1)) / (_BREATHE_LEVELS - 1)
    return int(round(_BREATHE_LO + (_BREATHE_HI - _BREATHE_LO) * step))


class BreathingArt(Widget):
    """Endpoint art whose green LED cells do a dim idle *breathe*, with a bright
    *flicker* spike on each real packet (instrumentation, not decoration).

    The screen calls :meth:`pulse` on traffic: RX for the router, TX for the
    card. Breathe (~1.5 s cycle) keeps the art alive while idle so it never looks
    dead; the flicker is throttled by a 1-frame ON + 2-frame refractory state
    machine (~3.3 Hz cap at 10 FPS), so a beacon storm or 400 Hz WEP injection
    blinks at a calm rate instead of pinning the LED solid-on or strobing."""

    ALLOW_SELECT = False
    CYCLE_S = 1.5
    FPS = 10
    _ON_FRAMES = 1            # flicker bright for ~0.1 s …
    _REFRACTORY_FRAMES = 2    # … then forced dim ~0.2 s, ignoring fresh pulses

    def __init__(self, art_name: str, **kwargs) -> None:
        super().__init__(**kwargs)
        self._name = art_name
        self._phase = 0.0
        self._blink = "idle"      # idle | on | refractory
        self._blink_left = 0
        self._pending = False     # a pulse arrived mid-cycle → blink again next
        self._green: int | None = _BREATHE_LO   # LED level last painted; None repaints all of the art

    def on_mount(self) -> None:
        w, h = art_size(self._name)
        self.styles.width = w
        self.styles.height = h
        self._repaint()
        self.set_interval(1.0 / self.FPS, self._tick)

    def render_line(self, y: int) -> Strip:
        strips = _strips(self._name, self._green or _BREATHE_LO)
        return (strips[y] if y < len(strips) else Strip.blank(self.size.width)).apply_style(self.rich_style)

    def pulse(self) -> None:
        """Signal a packet. Starts a flicker when idle; during an in-progress
        flicker/refractory it just arms the next one, so a continuous stream
        blinks at the capped rate rather than holding the LED solid-on."""
        if self._blink == "idle":
            self._blink, self._blink_left = "on", self._ON_FRAMES
        else:
            self._pending = True

    def _tick(self) -> None:
        self._phase = (self._phase + 1.0 / (self.FPS * self.CYCLE_S)) % 1.0
        self._repaint()           # render the current state for its full duration
        self._advance_blink()     # …then step the flicker machine for next frame

    def _advance_blink(self) -> None:
        if self._blink == "idle":
            return
        self._blink_left -= 1
        if self._blink_left > 0:
            return
        if self._blink == "on":
            self._blink, self._blink_left = "refractory", self._REFRACTORY_FRAMES
        elif self._pending:
            self._blink, self._blink_left, self._pending = "on", self._ON_FRAMES, False
        else:
            self._blink = "idle"

    def _repaint(self) -> None:
        green = _FLICKER_GREEN if self._blink == "on" else _breathe_green(self._phase)
        if green == self._green:
            return
        if self._green is None:
            self.refresh()
        elif led_cells := _led_cells(self._name):     # refresh() without any would repaint all of the art
            self.refresh(*led_cells)
        self._green = green

    def set_art(self, name: str) -> None:
        """Swap which .ans this widget shows: the card art follows the selected/primary card. No-op
        when unchanged; re-pins the box (art may differ in size) and repaints now rather than
        waiting up to a frame for the next tick."""
        if name == self._name:
            return
        self._name = name
        self._green = None
        w, h = art_size(name)
        self.styles.width = w
        self.styles.height = h
        self._repaint()


# --- Card art selection -----------------------------------------------------
_ART_BY_PRODUCT: dict[ProductName, str] = {
    ALFA.AWUS036ACH: "cards/card-awus036ach.ans",
    ALFA.AWUS036ACHM: "cards/card-awus036achm.ans",
    ALFA.AWUS036ACM: "cards/card-awus036acm.ans",
    ALFA.AWUS036ACS: "cards/card-awus036acs.ans",
    ALFA.AWUS036AXML: "cards/card-awus036axml.ans",
    ALFA.AWUS036H: "cards/card-awus036h.ans",
    ALFA.AWUS036NH: "cards/card-awus036nh.ans",
    ALFA.AWUS036NHA: "cards/card-awus036nha.ans",
    ALFA.AWUS051NH_V1: "cards/card-awus051nh.ans",
    ALFA.AWUS1900: "cards/card-awus1900.ans",
    ASUS.USB_AC68: "cards/card-asusac68.ans",
    ASUS.USB_BE93: "cards/card-asusbe93.ans",
    Buffalo.WI_FI: "cards/card-buffalonintendo.ans",
    DLink.AC13U_REV_A1: "cards/card-dlink-ac13u.ans",
    DLink.AN3U_REV_A1: "cards/card-dlink-an3u-n300.ans",
    DLink.DWA_125_REV_A2: "cards/card-dlinkdwa125.ans",
    DLink.DWA_126: "cards/card-dlinkdwa126.ans",
    DLink.DWA_140_REV_B2: "cards/card-dlinkdwa140.ans",
    Mercusys.MU6H_V1_0: "cards/card-archert2uplus.ans",
    Mercusys.MU6H_V1_3: "cards/card-archert2uplus.ans",
    Mercusys.MW150US: "cards/card-mercusys-mw150us.ans",
    Netgear.A9000: "cards/card-netgeara9000.ans",
    Panda.PAU05_06: "cards/card-pau06.ans",
    Panda.PAU09_N600: "cards/card-pau09n600.ans",
    Panda.PAU0B: "cards/card-pau0b.ans",
    Panda.PAU0F: "cards/card-pau0f.ans",
    TPLink.ARCHER_T2U: "cards/card-archert2u.ans",
    TPLink.ARCHER_T2U_V2: "cards/card-archert2u.ans",
    TPLink.ARCHER_T2U_V3: "cards/card-archert2u.ans",
    TPLink.ARCHER_T2U_PLUS: "cards/card-archert2uplus.ans",
    TPLink.ARCHER_T2U_NANO: "cards/card-archert2unano.ans",
    TPLink.ARCHER_T3U: "cards/card-archert3u.ans",
    TPLink.ARCHER_T3U_PLUS: "cards/card-archert3uplus.ans",
    TPLink.ARCHER_T4U_PLUS: "cards/card-archert4uplus.ans",
    TPLink.ARCHER_T4U_V3: "cards/card-archert4u.ans",
    TPLink.ARCHER_TX20U_PLUS: "cards/card-archertx20uplus.ans",
    TPLink.TL_7DN9200: "cards/card-tp7dn9200.ans",
    TPLink.TL_WN722N_V1: "cards/card-tpwn722nv23.ans",       # AR9271 sibling; same physical card, same art
    TPLink.TL_WN722N_V2_V3: "cards/card-tpwn722nv23.ans",
    TPLink.TL_WN821N_V5_V6: "cards/card-tpwn821nv56.ans",
    TPLink.TL_WN822N_V4: "cards/card-tpwn822nv4.ans",
    TPLink.TL_WN823N_V2_V3: "cards/card-tpwn823nv23.ans",
}


@lru_cache(maxsize=None)
def _exists(name: str) -> bool:
    return (_ASSETS / name).is_file()


def _card_art(iface: WlanInterface) -> str | None:
    """The per-card .ans for one interface's product, or None if it has no art file."""
    product = resolve_product(iface.products, iface.vid, iface.mac_address)
    if product is None:
        return None
    path = _ART_BY_PRODUCT.get(product)
    if path is None or not _exists(path):
        return None
    return path


def art_path_for(iface: WlanInterface) -> str:
    """The .ans filename to show for a card: its product's art, else generic."""
    return _card_art(iface) or _GENERIC


def pick_primary(members: list[WlanInterface]) -> WlanInterface | None:
    """The pool member whose art the card endpoint shows: the first with real per-card art, else the
    first member (order doesn't matter for the pick, only that one is chosen)."""
    for iface in members:
        if _card_art(iface):
            return iface
    return members[0] if members else None


def pool_art(members: list[WlanInterface]) -> str:
    """The .ans for the whole pool: the primary's art, or the generic when the pool is empty."""
    primary = pick_primary(members)
    return art_path_for(primary) if primary is not None else _GENERIC
