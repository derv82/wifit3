"""``FocusViewV2``: the spatial "router-admin" Focus redesign (landscape v1).

Layout (top to bottom):
- **Top bar** (fixed height): an "action area" on the left (the back button +
  the encryption-conditional attack buttons, all the clickables in one place)
  then the status line, expanding to fill and stay centered.
- **Mid band**: card | packet-dashboard | router. Card and router are fixed-width
  (the art is 20 cells) and vertically centered; the dashboard fills the
  middle. The band's height is capped so the sparklines reach full 2-row height
  and the endpoint columns fit, then extra terminal height goes to the bottom.
- **Bottom band**: LOG (fluid width) | CLIENTS (fixed width). Grows once the mid
  band is satisfied, so tall terminals show more log lines + clients.

Power + signal live above the router ESSID (the live rainbow signal bar), not in
the top bar. Portrait is deferred.
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Optional

from rich.markup import escape
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal
from textual.content import Content
from textual.screen import Screen
from textual.widgets import Button, Footer, Header, Static

from wifit3.campaigns import treelog
from wifit3.campaigns.campaign import Campaign
from wifit3.campaigns.pmkid import PmkidHarvestAttack
from wifit3.campaigns.wep import WepCampaign
from wifit3.campaigns.deauth import DeauthBroadcastOnce, DeauthCampaign, DeauthClientOnce
from wifit3.campaigns.decloak import DecloakCampaign, DecloakInput, KnownDecloakCampaign
from wifit3.campaigns.eviltwin import EvilTwinCampaign, EvilTwinInput
from wifit3.campaigns.pbc import WpsPbcCampaign
from wifit3.campaigns.pin import (EMPTY_PIN_LABEL, WpsCampaign, load_run_state,
                                  run_progress_line)
from wifit3.campaigns.probe import probe_ap
from wifit3.campaigns.probe.broadcom_wps import WpsImplementation, probe_wps_implementation
from wifit3.campaigns.saenguine import SaeCommitCampaign
from wifit3.campaigns.verify import verify_campaign
from wifit3.campaigns.verify.campaign import VerifyCampaign, VerifyOutcome
from wifit3.campaigns.wps.registrar import PinResult
from wifit3.crack.handshake import handshake_uncrackable_label
from wifit3.dot11 import status_description
from wifit3.dot11.chan import is_dfs_channel
from wifit3.dot11.pmf import PmfPosture
from wifit3.errors import SetChannelError
from wifit3.models import CREDENTIAL_NAMES, AccessPoint, IdSource
from wifit3.models.access_point import eap_only, is_mediatek_sae, no_passphrase
from wifit3.models.client import PACKET_INTERVAL_S
from wifit3.persist.ap_state import Key, epoch_sort_key
from wifit3.persist.config import AutoDeauthSettings, Config
from wifit3.persist.save import SaveResult
from wifit3.ui import focus_model as fm, pmkid_log
from wifit3.ui.capture_log import (DECLOAK_METHOD_LABELS, auto_crack_started_markup, job_finished_markup,
                                  saved_psk_badge, short_sta)
from wifit3.ui.eapol_aggregate import EapolAggregator
from wifit3.ui.encryption_format import psk_capture_supported, wep_key_hex_and_ascii
from wifit3.ui.modals.nickname import NicknameModal
from wifit3.ui.screens.focus_v2.eviltwin_modal import EvilTwinInputModal, _can_host
from wifit3.ui.screens.vault.key_row import key_text
from wifit3.ui.toasts import TOAST_TIMEOUT_S
from wifit3.ui.vault.global_tracker import GlobalJobTracker
from wifit3.watchers.ap_watcher import (
    ApDecloaked, ApEvent, ChannelSwitchAnnounced, EapolFrameSeen, HandshakeCaptured, PmkidCaptured,
    SaeCommitCaptured
)

from .autodeauth_modal import AutoDeauthInputModal
from .campaign_controls import CampaignControls
from .card_endpoint import CardEndpoint
from .clients_list import ClientsList, ClientWidget, FingerprintModal
from .decloak_modal import DecloakInputModal
from .log_band import LogBand
from .router_endpoint import RouterEndpoint
from .tx_picker import TxDevicePicker
from .verify_menu import VerifyKeyMenu
from .packet_dashboard import PacketDashboard
from . import art

if TYPE_CHECKING:
    from wifit3.ui.app import WifiteApp

logger = logging.getLogger(__name__)

_ENDPOINT_W = 20  # the .ans art is exactly 20 cells wide
_TOPBAR_H = 3
_CHROME_H = 2  # Buffer for Textual's Header & Footer (1 row each)
_BORDER = "$primary"  # Border/title color for  LOG / CLIENTS panels
_STACKED_CLIENT_ROWS_MAX = 6

# Mid-band height
_CENTER_MAX = 13
_CENTER_MIN = 7
_COMPACT_CENTER_H = 8
_BOTTOM_MIN = 6
# Horizontal padding on the mid row
_PAD_START = 80
_PAD_RATE = 0.4

_PBC_RETRY_COOLDOWN_S = 3.0

_ATTACK_BUTTONS = [
    ("btn-decloak", "Decloak"), ("btn-known-decloak", "Decloak"),
    ("btn-gen-ivs", "ARP Replay"), ("btn-chop", "ChopChop"), ("btn-deauth", "AutoDeauth"),
    ("btn-pmkid", "PMKID"), ("btn-wps-pin", "WPS PIN"), ("btn-eviltwin", "EvilTwin"),
    ("btn-saenguine", "SAEnguine"),
    ("btn-verify", "Verify"), ("btn-pbc", "Stop PBC"),
]

# Static button tooltips, keyed by live label so toggled buttons get idle/run-specific tips.
_BUTTON_TIPS = {
    "ARP Replay": "Listen for & replay ARP packets",
    "Stop Replay": "Stop the entire WEP campaign.",
    "ChopChop": "Forge a replayable packet",
    "Stop Chop": "Interrupt chopping and return to ARP replay",
    "AutoDeauth": "Force clients to reconnect\nto capture a 4-way handshake",
    "PMKID": "Associate to extract PMKID\n(some APs not applicable)",
    "WPS PIN": "PIN attacks: PixieDust, default vendor PINs, then brute-force",
    "EvilTwin": "Punt clients onto a WPA2 twin to capture a crackable handshake",
    "Stop EvilTwin": "Tear down the twin and return clients to the AP",
    "Verify": "Connect & verify the stored credential",
    "Verify ▾": "Connect & verify stored credentials",
    "SAEnguine": "[bold]Extract SAE Commit[/] [dim](weak PRNG)[/]\n"
                 "[dim]Certain MediaTek routers only.[/]\n\n"
                 "[italic]Thanks MediaTek for the free Wi-Fi![/]"
}


# <ssid>_<bssid>.hc22000, or <ssid>_<bssid>_<epoch>_<kind>.<ext>
_CAPTURE_FILENAME = re.compile(
    r"(?P<ssid>.+)_(?P<bssid>[0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})(?P<epoch>_\d+_)?(?P<ending>.+)")


def _save_line(result: SaveResult) -> str:
    """Short, dim 'saved/exists: captures/<first 5 of the SSID>…<bssid>.hc22000' line for a save result."""
    verb = "saved" if result.was_new else "exists"
    name = result.path.name
    match = _CAPTURE_FILENAME.fullmatch(name)
    if match:
        name = f"{match['ssid'][:5]}…{match['bssid']}{'…' if match['epoch'] else ''}{match['ending']}"
    return f"[dim]{verb}: {escape(str(Path(Config.captures_dir) / name))}[/dim]"


def _wep_key_badge(key_hex) -> str:
    """Black-bold-on-cyan WEP key badge (bare hex for non-printable keys)."""
    if not key_hex:
        return "[dim]?[/dim]"
    return treelog.on_cyan(wep_key_hex_and_ascii(key_hex))


class FocusViewV2(Screen):
    app: "WifiteApp"

    HORIZONTAL_BREAKPOINTS = [
        (0, "-tiny"), (60, "-narrow"), (81, "-compact"),
        (100, "-normal"), (117, "-wide"),     # 117: the log at 73 + clients at 44
        (140, "-extra-wide"),
    ]
    VERTICAL_BREAKPOINTS = [(0, "-compact-height"), (32, "-short"), (36, "-tall")]

    BINDINGS = [
        Binding("escape", "go_back", "Back", show=True),
        Binding("r", "app.start_recording", "Record", show=True),
        Binding("r", "app.stop_recording", "Stop Recording", show=True),
        Binding("a", "campaign('wep')", "Replay", show=True),
        Binding("c", "campaign('chop')", "ChopChop", show=True),
        Binding("h", "campaign('decloak')", "Decloak", show=True),
        Binding("p", "campaign('pmkid')", "PMKID", show=True),
        Binding("d", "deauth_all", "Deauth", show=True),
        Binding("D", "campaign('deauth')", "AutoDeauth", show=True),
        Binding("i", "campaign('wps')", "WPS PIN", show=True),
        Binding("w", "wps_pbc_mode", "WPS PBC", show=True),
        Binding("n", "set_nickname", "Nickname", show=True),
        Binding("s", "silence", "Silence", show=True),
        Binding("s", "unsilence", "unSilence", show=True),
    ]

    CSS = """
    FocusViewV2 { layout: vertical; background: $surface; overflow: hidden; }

    #topbar { height: %(top)d; }
    #actions { width: auto; height: 100%%; }
    #topbar Button { height: 3; width: auto; min-width: 0; margin: 0 1 0 0; }
    FocusViewV2.-compact-height #actions { align: left middle; }
    FocusViewV2.-compact-height #topbar Button { height: 1; border: none; }
    /* No background override on .attack-btn */
    #status { width: 1fr; height: 3; content-align: center middle; text-align: center; }
    #rspacer { width: 0; height: 1; }

    #mid { height: 1fr; }
    #card, #router { width: %(ew)d; align: center middle; }
    #card { dock: left; }
    /* Router art is a row shorter than the card's, so bottom-align it. */
    #router { dock: right; align: center bottom; }
    FocusViewV2.-tiny #mid { layers: graph router card; }
    FocusViewV2.-tiny #dashboard {
        layer: graph;
        width: 1fr;
        margin-right: %(ew)d;
    }
    FocusViewV2.-tiny #router {
        layer: router;
        dock: right;
        height: 50%%;
    }
    FocusViewV2.-tiny #card {
        layer: card;
        dock: right;
        height: 50%%;
        offset-y: 50%%;
    }
    FocusViewV2.-tiny.-short #card,
    FocusViewV2.-tiny.-compact-height #card {
        display: block;
        dock: right;
    }
    #dashboard { width: 1fr; height: 100%%; padding: 0 1; }
    .endpoint-art { width: %(ew)d; background: transparent; }
    FocusViewV2.-tiny .endpoint-art,
    FocusViewV2.-short .endpoint-art,
    FocusViewV2.-compact-height .endpoint-art { display: none; }
    FocusViewV2.-short #card,
    FocusViewV2.-compact-height #card {
        height: 3;
        offset-y: 4;
        align: center top;
    }
    FocusViewV2.-short #router,
    FocusViewV2.-compact-height #router {
        height: 5;
        offset-y: 0;
        align: center top;
    }
    FocusViewV2.-short #ap-power,
    FocusViewV2.-compact-height #ap-power { margin-bottom: 1; }
    FocusViewV2.-tiny.-short #router,
    FocusViewV2.-tiny.-compact-height #router { height: 4; }
    FocusViewV2.-tiny.-short #ap-power,
    FocusViewV2.-tiny.-compact-height #ap-power { margin-bottom: 0; }

    .card-static, .ap-static { width: 100%%; height: 1; text-align: center; color: $text-muted; }
    .card-dynamic { width: 100%%; height: 1; text-align: center; color: $accent; }
    .ap-essid { width: 100%%; height: 1; text-align: center; text-style: bold; }
    .ap-power { width: 100%%; height: 1; text-align: center; }
    #ap-identity-row { width: 100%%; height: 1; align-horizontal: center; }
    #ap-identity {
        width: 1fr; height: 1; min-width: 0; border: none; margin: 0; padding: 0;
        background: transparent; color: $text-muted; content-align: center middle;
    }
    #ap-identity.identity-known { text-style: underline; color: $secondary; }
    #ap-identity:focus { text-style: bold reverse; }
    TxDevicePicker:focus #card-chipset { background: $secondary; }
    #ap-probe {
        width: 4; height: 1; min-width: 0; border: none; margin: 0; padding: 0;
        background: transparent;
    }
    #ap-probe:hover { background: $surface-lighten-1; }
    #ap-probe:focus { text-style: bold reverse; }

    #bottom { height: 1fr; }
    #log { width: 1fr; height: 100%%; border: round %(border)s;
           border-title-color: %(border)s; border-title-style: bold; padding: 0 1; }
    #log-rich { width: 100%%; height: 1fr; background: transparent; border: none; padding: 0; }
    #clients { dock: right; width: 44; height: 100%%; border: round %(border)s;
               border-title-color: %(border)s; border-title-style: bold; padding: 0 1; }
    FocusViewV2.-wide #log, FocusViewV2.-extra-wide #log { dock: left; width: 73; }
    FocusViewV2.-wide #clients, FocusViewV2.-extra-wide #clients { dock: none; width: 1fr; }
    FocusViewV2.-tiny #bottom, FocusViewV2.-narrow #bottom { layout: vertical; }
    FocusViewV2.-tiny #clients, FocusViewV2.-narrow #clients {
        dock: none; width: 100%%; height: auto;
    }
    FocusViewV2.-tiny #client-rows, FocusViewV2.-narrow #client-rows {
        height: auto; min-height: 1; max-height: %(stacked_client_rows_max)d;
    }
    FocusViewV2.-tiny #log, FocusViewV2.-narrow #log { width: 100%%; height: 1fr; }
    /* Rows scroll inside a fixed-height region; the broadcast button stays pinned. */
    #client-rows { width: 100%%; height: 1fr; }

    .bcast-btn { width: 100%%; height: 1; min-width: 0; border: none; margin: 0 0 1 0;
                 background: $error; color: $text; content-align: center middle; }
    .client-row { height: 2; width: 100%%; }
    FocusViewV2.-tall .client-row { margin: 0 0 1 0; }
    .cl-line1, .cl-line2 { height: 1; width: 1fr; }
    .cl-fp { dock: left; width: 3; }
    .cl-title { width: 1fr; height: 1; }
    .cl-name { width: 1fr; text-style: bold; text-wrap: nowrap; text-overflow: ellipsis; }
    .cl-name.random-mac { text-style: italic; }
    .cl-name-input { width: 1fr; max-width: 32; }
    .client-row.-renaming .cl-name { display: none; }
    .cl-rename-button { width: 3; height: 1; min-width: 3; border: none; margin: 0;
                        background: transparent; color: $text-muted; }
    /* Clickable (pops up the detail popup): underline + accent color, same as any other actionable
       text. Not on the emoji, which is clickable too: the underline renders through the glyph. */
    .cl-bssid { width: 17; text-style: underline; color: $secondary; }
    .cl-probes { display: none; width: auto; }
    FocusViewV2.-extra-wide .cl-probes { display: block; }
    .cl-sparkline { width: 1fr; height: 1; color: $secondary; }
    .cl-pwr { width: 7; margin: 0 8 0 0; text-align: right; }     /* ends under .cl-bar */
    .cl-bar { width: 3; margin: 0 0 0 1; }
    .cl-pkts { width: 6; text-align: right; }
    .cl-handshake { width: 4; text-align: right; }
    .cl-deauth { width: 3; min-width: 3; height: 1; border: none; margin: 0 0 0 1;
                 background: red; color: white; content-align: center middle; }
    /* One line per client: line 1 (without the name) goes to the right of line 2. */
    FocusViewV2.-tiny .client-row, FocusViewV2.-narrow .client-row,
    FocusViewV2.-compact-height .client-row { layout: horizontal; height: 1; margin: 0; }
    FocusViewV2.-tiny .cl-fp, FocusViewV2.-narrow .cl-fp, FocusViewV2.-compact-height .cl-fp { width: 2; }
    FocusViewV2.-tiny .cl-pwr, FocusViewV2.-narrow .cl-pwr, FocusViewV2.-compact-height .cl-pwr { margin: 0; dock: right; }
    FocusViewV2.-tiny .cl-title, FocusViewV2.-narrow .cl-title,
    FocusViewV2.-compact-height .cl-title { display: none; }
    FocusViewV2.-compact-height .cl-probes { display: none; }
    FocusViewV2.-tiny .cl-line1, FocusViewV2.-compact-height .cl-line1 { dock: right; width: 14; }
    FocusViewV2.-tiny .cl-bar, FocusViewV2.-compact-height .cl-bar { display: none; }
    FocusViewV2.-narrow .cl-line1 { dock: right; width: 18; }
    FocusViewV2.-narrow .cl-bar { display: block; dock: left; }     /* next to the dBm on line 2 */
    """ % {
        "stacked_client_rows_max": _STACKED_CLIENT_ROWS_MAX,
        "ew": _ENDPOINT_W,
        "top": _TOPBAR_H,
        "border": _BORDER,
    }

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self._target_ap = None
        self._last_status: list[str] | None = None   # last-pushed headline; skip no-op repaints
        self._beacon_samples: deque = deque()
        self._eapol_agg = EapolAggregator(settle_s=3.0)
        self._tick_timer = None
        # The one running campaign (Campaign.active is the radio mutex).
        self._controls = CampaignControls()
        self._verify_key: Optional[Key] = None     # the credential the running Verify checks
        self._pbc_user_stopped = False
        self._pbc_retry_after = 0.0   # monotonic time before which we won't re-arm a PBC retry
        self._probe_task: Optional[asyncio.Task] = None
        self._prev_stats = None
        self._campaign_toggles = {
            "wep": self._toggle_generate_ivs, "pmkid": self._toggle_pmkid,
            "wps": self._toggle_wps_pin, "chop": self._toggle_chop,
            "deauth": self._toggle_deauth, "decloak": self._toggle_decloak,
        }
        self._binding_sig: Optional[tuple] = None
        self._rspacer_w = -1                          # last-set spacer width; skip no-op relayouts
        self._status_below_actions = False
        self._status_layout_inputs: tuple = ()
        self._last_footer_markups: tuple[str, ...] | None = None

    # ----- compose -----------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal(id="topbar"):
            with Horizontal(id="actions"):
                yield Button("‹ Scanner", id="back")
                # The full attack set is composed once (hidden); refresh_buttons shows the ones that fit the target.
                for bid, label in _ATTACK_BUTTONS:
                    btn = Button(label, id=bid, classes="attack-btn")
                    btn.display = False
                    yield btn
            status = self._status()
            self._last_status = status
            yield Static(self._render_status(status), id="status")
            # Right spacer to accurately align status to sparklines.
            yield Static("", id="rspacer")
        with Horizontal(id="mid") as mid:
            mid.ALLOW_SELECT = False
            yield PacketDashboard(self._dashboard_rows(), id="dashboard")
            yield CardEndpoint(**self._card_values(), id="card")
            yield RouterEndpoint(**self._router_values(), id="router")
        with Horizontal(id="bottom"):
            yield ClientsList(self._client_list(), id="clients")
            yield LogBand([], id="log")
        yield GlobalJobTracker()
        yield Footer()

    async def on_mount(self) -> None:
        self._tick_timer = self.set_interval(1 / 10, self._tick)
        self.set_interval(PACKET_INTERVAL_S, self._sync_clients)
        if hasattr(self.app, "active_jobs"):
            self.watch(self.app, "active_jobs", self._redistribute_after_tracker_update)
        if hasattr(self.app, "vault_open"):
            self.watch(self.app, "vault_open", self._redistribute_after_tracker_update)
        self._distribute()
        await self._enter_target()

    def _redistribute_after_tracker_update(self, *_args) -> None:
        self.call_after_refresh(self._distribute)

    async def on_screen_resume(self) -> None:
        # Full re-acquire only on a target change; a same-target return keeps the live view.
        target = self.app.target_ap
        if target is not self._target_ap:
            await self._enter_target()
        elif target is not None and self.app.array is not None:
            self.run_worker(self._repin_to_target(self.app.array, target), group="tune", exclusive=True)
        if target is not None:
            # HandshakeCaptured events don't reach this screen while Scanner is showing.
            macs = {mac for mac, handshake in target.handshakes.items() if handshake.is_complete}
            self.query_one("#clients", ClientsList).set_handshake_macs(macs)

    async def _tune_to_target(self, array, ap: AccessPoint) -> None:
        await array.stop_hopping()
        await self._tune_array_to(array, ap.channel)

    async def _repin_to_target(self, array, target: AccessPoint) -> None:
        await array.stop_hopping()
        # Re-pin the pool to the target's channel on re-entry (STACK across channel-capable cards).
        # Not while a campaign runs: it owns its cards' channels (EvilTwin's twin sits off-target).
        if self._any_campaign_active():
            return
        needs_tune = False
        for m in array.members:
            if target.channel in m.supported_channels and m.current_channel != target.channel:
                needs_tune = True
        if needs_tune:
            await self._tune_array_to(array, target.channel)

    async def _tune_array_to(self, array, channel: int) -> None:
        members_to_tune = []
        for m in array.members:
            if channel in m.supported_channels and m.current_channel != channel:
                members_to_tune.append(m)
        try:
            await array.set_channel(channel, scan=False)
        except SetChannelError:
            self._log(f"[red]No device could tune to channel {channel}; go back to Scanner to retune[/red]")
            return
        failed = [m for m in members_to_tune if m.current_channel is None]
        if failed:
            names = ", ".join(m.chipset for m in failed)
            self._log(f"[yellow]{names} failed to tune to channel {channel}[/yellow]")
        else:
            self._log(f"Tuned to [cyan]channel {channel}[/cyan]")

    def on_resize(self) -> None:
        self._distribute()

    # ----- snapshot building -------------------------------------------------

    def _pbc_busy(self) -> bool:
        cur = self._controls.current
        return isinstance(cur, WpsPbcCampaign) and not cur.done

    def _is_probing(self) -> bool:
        return self._probe_task is not None and not self._probe_task.done()

    def _any_campaign_active(self) -> bool:
        return Campaign.active is not None or self._controls.current is not None

    def _stop_probe(self) -> None:
        if self._probe_task is not None and not self._probe_task.done():
            self._probe_task.cancel()
        self._probe_task = None

    def _router_values(self) -> dict:
        """The AP identity + power primitives the router endpoint renders, read live from
        the target (blanks when there's no target). ``beacon_rate`` mutates the beacon
        deque, so this is its single caller per tick."""
        ap = self.app.target_ap
        if ap is None:
            return dict(essid="", bssid="", channel=0, power_dbm=-100, signal=None,
                        wps=False, has_m1=False, probing=False, probe_disabled=False,
                        identity="", identity_details=None)
        if ap.ssid_displayable:
            essid = fm.truncate_ssid(ap.ssid_displayable)
        else:
            essid = "‹hidden›"
            guessid = self.app.guessid(ap)
            if guessid:
                essid = f"{fm.truncate_ssid(guessid)}?"
        nickname = Config.nickname(ap.bssid)
        if nickname:
            essid = fm.truncate_ssid(f"{nickname} ({essid})")
        rate, _ = fm.beacon_rate(ap, self._beacon_samples, time.time())
        return dict(essid=essid, bssid=ap.bssid, channel=ap.channel,
                    power_dbm=ap.signal, signal=rate,
                    wps=bool(ap.wps),
                    has_m1=ap.identity.has_source(IdSource.WSC_M1),
                    probing=self._is_probing(),
                    probe_disabled=self._any_campaign_active(),
                    identity=ap.identity.summary,
                    identity_details=fm.router_identity_details(ap))

    def _card_values(self) -> dict:
        """The card endpoint's compose seed: chipset + own MAC from the live pool, plus the
        current dynamic line. Identity then tracks the pool live via ``_sync_card``."""
        chipset, bssid = fm.card_identity(self.app.array)
        return dict(chipset=chipset, bssid=bssid, dynamic=fm.status_under_card())

    def _status(self) -> list[str]:
        """The headline lines for the live target (empty when there's no target)."""
        ap = self.app.target_ap
        if ap is None:
            return []
        return fm.status_headlines(ap, self.app.array, self.app.vault)

    def _dashboard_rows(self) -> list:
        """The packet-dashboard row set for the live target's encryption family (empty when
        there's no target). The widget samples the live counters itself."""
        ap = self.app.target_ap
        return fm.dashboard_rows(ap) if ap is not None else []

    def _client_list(self) -> list:
        """The live target's clients. Forged/own MACs are already excluded by the sink;
        other APs' clients are filtered here by BSSID. Empty when there's no target."""
        ap = self.app.target_ap
        array = self.app.array
        if ap is None or array is None:
            return []
        return [c for c in array.clients.values() if c.bssid == ap.bssid]

    @staticmethod
    def _render_status(status) -> Text:
        return Text("\n").join(Text.from_markup(s, emoji=False) for s in status)

    def _sync_card(self) -> None:
        """Refresh the card endpoint (picker + art) from the live pool, polled because WlanArray has
        no arrival callback. The shown card is the TX card: select_iface's pick for this target, the
        same one lease() takes (the picker is locked while a campaign runs)."""
        array = self.app.array
        members = array.members if array else []
        active = Campaign.active
        ap = self.app.target_ap
        if ap is not None and array is not None:
            primary = array.select_iface(ap.channel)
        else:
            primary = None
        primary = primary or art.pick_primary(members)   # no capable card: still show something
        card = self.query_one("#card", CardEndpoint)
        card.set_art(art.art_path_for(primary) if primary is not None else art.pool_art(members))
        card.sync_picker(members, ap.channel if ap is not None else None,
                         primary, active is not None)
        if len(members) == 1:
            card.update_bssid(members[0].fake_mac or members[0].mac_address)
        else:
            card.update_bssid(None)

    def on_tx_device_picker_selected(self, event: TxDevicePicker.Selected) -> None:
        """User pinned a TX card in the picker: record the preference and sync the endpoint."""
        if self.app.array is not None:
            self.app.array.prefer(event.iface)
        self._sync_card()

    def refresh_buttons(self) -> None:
        """Set each attack button straight from its campaign class + the active campaign.
        No ButtonState in between: read the campaign, write the widget."""
        ap = self.app.target_ap
        if ap is None:
            return
        active = Campaign.active
        probing = self._is_probing()
        for cls in fm.BUTTON_CAMPAIGNS:
            btn = self.query_one(f"#{cls.button_id}", Button)
            btn.display = cls.visible(ap)
            running = active is not None and active.key == cls.key and cls.stoppable
            if running and active.stopped:
                btn.label, btn.variant, btn.disabled, reason = "Stopping…", cls.run_variant, True, ""
            elif running:
                btn.label, btn.variant, btn.disabled, reason = cls.run_label, cls.run_variant, False, ""
            else:
                reason = fm.campaign_blocked(cls, ap, self.app.array)
                btn.label, btn.variant = Content(cls.button_label(ap)), cls.idle_variant
                btn.disabled = reason is not None
            if probing and not running:
                btn.disabled, reason = True, "Disabled while probing"
            btn.tooltip = reason or _BUTTON_TIPS.get(str(btn.label))
        self._refresh_chop_button(ap, active, probing)
        self._refresh_pbc_button(ap, probing)
        self._refresh_verify_button(ap, probing)

    def _refresh_chop_button(self, ap, active, probing: bool) -> None:
        """ChopChop: a WEP sub-action, enabled only while the WEP campaign runs."""
        btn = self.query_one("#btn-chop", Button)
        wep_running = active is not None and active.key == "wep" and not active.stopped
        chopping = wep_running and getattr(active, "chop_active", False)
        btn.display = WepCampaign.visible(ap)
        btn.disabled = not wep_running or Config.is_silenced(ap.bssid) or probing
        btn.label = "Stop Chop" if chopping else "ChopChop"
        btn.variant = "warning" if chopping else "primary"
        btn.tooltip = _BUTTON_TIPS.get(str(btn.label))

    def _refresh_pbc_button(self, ap, probing: bool) -> None:
        """Stop PBC while it runs; Start PBC while the target's window is open and it doesn't."""
        btn = self.query_one("#btn-pbc", Button)
        if self._pbc_busy():
            stopping = getattr(self._controls.current, "stopped", False)
            btn.display = True
            btn.disabled = stopping or probing         # already draining → no double-stop
            btn.variant = "error"
            btn.label = "Stopping…" if stopping else "Stop PBC"
        elif ap.wps_pbc_active:
            reason = fm.campaign_blocked(WpsPbcCampaign, ap, self.app.array)
            btn.display = True
            btn.disabled = reason is not None or probing
            btn.variant = "primary"
            btn.label = "Start PBC"
            btn.tooltip = reason
        else:
            btn.display = False

    def _verify_keys(self, ap) -> list[Key]:
        """The target's stored credentials, newest first."""
        return sorted(self.app.vault.ap_state(ap.bssid).keys,
                      key=lambda key: epoch_sort_key(key.newest_capture.timestamp), reverse=True)

    def _refresh_verify_button(self, ap, probing: bool) -> None:
        """Shown while the Vault holds a credential for the target; ``Verify ▾`` picks one of several."""
        btn = self.query_one("#btn-verify", Button)
        keys = self._verify_keys(ap)
        btn.display = bool(keys)
        current = self._controls.current
        if isinstance(current, VerifyCampaign):
            btn.label = "Verifying…"
            btn.disabled = True
            btn.variant = "warning"
            reason = None
        else:
            btn.label = "Verify ▾" if len(keys) > 1 else "Verify"
            btn.variant = "success"
            reason = fm.campaign_blocked(VerifyCampaign, ap, self.app.array)
            if probing:
                reason = "Disabled while probing"
            btn.disabled = reason is not None or current is not None
        btn.tooltip = reason or _BUTTON_TIPS.get(str(btn.label))

    # ----- target (re)acquisition --------------------------------------------

    async def _enter_target(self) -> None:
        """Bind to ``app.target_ap``: stop campaigns, reset state, update panels/radio/log."""
        campaign = self._controls.current
        self._controls.stop()
        if campaign is not None:
            await campaign.stop()      # let its teardown finish before we retune for the new target
        self._stop_probe()
        self._pbc_user_stopped = False
        self._pbc_retry_after = 0.0

        ap = self.app.target_ap
        self._target_ap = ap
        if ap is None:
            return
        array = self.app.array
        logger.info("[FOCUS] enter: ssid=%r bssid=%s ch=%s", ap.ssid, ap.bssid, ap.channel)

        self._beacon_samples.clear()
        self._eapol_agg.reset()
        self._prev_stats = None        # drop the old target's counters
        self._last_footer_markups = None
        self.query_one("#log", LogBand).clear()

        status = self._status()
        self._last_status = status
        self.query_one("#status", Static).update(self._render_status(status))
        self.query_one("#dashboard", PacketDashboard).reconfigure(self._dashboard_rows(), array, ap.bssid)
        self.query_one("#card", CardEndpoint).update(dynamic=fm.status_under_card())
        self._sync_card()
        self.query_one("#router", RouterEndpoint).update(**self._router_values())
        self.query_one("#clients", ClientsList).sync(self._client_list(), ap.ssid)
        self.refresh_buttons()
        self._balance_status()
        self._refresh_status_footer()  # dashboard footer (cleared by reconfigure)

        # Log initial "target acquired"
        enc = fm.format_encryption_markup(ap, detailed=False)
        guessid = self.app.guessid(ap)
        if ap.ssid_displayable:
            badge = treelog.on_cyan(escape(ap.ssid_displayable))
            self._log(f"[bold]Target acquired:[/bold] {badge}")
        elif guessid:
            self._log("[bold]Target acquired:[/bold] "
                      f"[dim italic]cloaked network, likely {escape(guessid)}?[/dim italic]")
        else:
            self._log("[bold]Target acquired:[/bold] "
                      "[dim italic]cloaked network (hidden SSID)[/dim italic]")
        self._log(treelog.branch(f"[dim]Encryption:[/dim] {enc}"))
        self._log(treelog.branch(f"[dim]BSSID:[/dim] {ap.bssid}"))
        if array:
            channel_text = f"[cyan]channel {ap.channel}[/cyan]"
            if is_dfs_channel(ap.channel):
                channel_text += " [dim](DFS)[/dim]"
            self._log(treelog.leaf(f"Tuning to {channel_text}…"))
            self.run_worker(self._tune_to_target(array, ap), group="tune", exclusive=True)
        else:
            self._log(treelog.leaf("[yellow]no interface: passive view only[/yellow]"))

        if ap.pmf_posture is PmfPosture.REQUIRED:
            self._log("[bold yellow]PMF Required:[/] "
                      "AP requires [bold]Protected Management Frames[/]")
            self._log(treelog.leaf("[italic]Deauth[/] attacks have been disabled"))
        elif ap.pmf_posture is PmfPosture.INVALID:
            self._log("[bold yellow]PMF Invalid:[/] contradictory MFPC/MFPR advertisement")
            self._log(treelog.leaf("[italic]Deauth[/] disabled because protection is unknown"))

        self._log_persisted_history(ap)

        if Config.is_silenced(ap.bssid):
            self._log_silenced()
            return

        enc = (ap.encryption or "").upper()
        if enc == "WEP":
            self._log("[bold italic]Passively listening[/bold italic] for [bold]WEP IVs[/bold]")
        elif enc in ("OPEN", ""):
            pass
        elif is_mediatek_sae(ap) and psk_capture_supported(ap) is False:
            self._log("[bold italic]Passively listening[/bold italic] for an [bold]SAE Commit[/bold]")
        elif eap_only(ap):
            self._log("[dim]802.1X Enterprise: not yet supported[/dim]")
        elif ap.wpa3 and not ap.transition_mode:
            self._log("[dim]WPA3/SAE: passive capture not applicable[/dim]")
        elif no_passphrase(ap):
            self._log("[dim]OWE (Enhanced Open): Diffie-Hellman key, nothing to crack[/dim]")
        elif ap.akm_suites and psk_capture_supported(ap) is False:
            self._log("[dim]Not yet supported: no crack path for this AKM[/dim]")
        else:
            self._log("[bold italic]Passively listening[/bold italic] for")
            self._log(treelog.branch("Crackable 4-Way [bold]Handshakes[/bold]"))
            self._log(treelog.leaf("Crackable [bold]PMKIDs[/bold]"))

    def _log_persisted_history(self, ap) -> None:
        """On focus init, print captures/ artifacts for this AP to the log."""
        wps_state = load_run_state(Config.captures_dir, ap.bssid)
        wps_progress = run_progress_line(wps_state) if wps_state else None
        rows = list(self.app.vault.detailed_summary(ap).items())
        if not rows and not wps_progress:
            return
        if rows:
            self._log("[bold]Existing captures[/bold] in [cyan]captures/[/cyan]:")
        # Pad the label column so the dates line up.
        label_w = max((len(f"{label} ({n})") for label, (_cap, n) in rows), default=0)
        for i, (label, (cap, n)) in enumerate(rows):
            # The WPS progress leaf, if present, takes the └, so a saved row is the last leaf only when nothing follows.
            last = i == len(rows) - 1 and wps_progress is None
            line = treelog.leaf if last else treelog.branch
            pad = " " * (label_w - len(f"{label} ({n})"))
            head = f"[bold cyan]{label}[/bold cyan] [dim]({n})[/dim]{pad}"
            dt = datetime.fromtimestamp(cap.timestamp)
            if label == "WEP Key":
                self._log(line(f"{head}  {_wep_key_badge(cap.value)} "
                               f"[dim]{dt:%Y-%m-%d %H:%M}[/dim]"))
            elif label in ("WPS PIN", "WPS PBC"):
                creds = []
                if cap.value:
                    creds.append(treelog.on_cyan(escape(cap.value)))
                if cap.pin is not None:
                    creds.append(f"[dim]PIN[/dim] {escape(cap.pin or EMPTY_PIN_LABEL)}")
                joined = ("  ".join(creds) + "  ") if creds else ""
                self._log(line(f"{head}  {joined}[dim]{dt:%Y-%m-%d %H:%M}[/dim]"))
            else:
                self._log(line(f"{head}  {dt:%Y-%m-%d} "
                               f"[dim]{dt:%H:%M}[/dim]"))
        if wps_progress is not None:
            self._log(treelog.leaf(wps_progress) if rows else wps_progress)

    # ----- per-tick paint ----------------------------------------------------

    def _tick(self) -> None:
        if self._target_ap is None or not self.is_current:
            return
        ap = self._target_ap

        # WEP recovers its key while still running; WPS reaches a terminal phase while its
        # task drains. Ask them to stop so they reap (below) on a following tick.
        cur = self._controls.current
        if cur is not None and cur.check_auto_stop():
            self._controls.request_stop()
        elif (cur is not None and not isinstance(cur, WpsPbcCampaign) and not cur.stopped
              and self._target_wants_pbc(ap)):
            self._log(f"[bold cyan]WPS PBC[/bold cyan] window open: stopping {cur.idle_label}")
            self._controls.request_stop()

        # Reap a finished campaign: log/save its result, free the slot.
        finished = self._controls.reap()
        if finished is not None:
            handler = getattr(self, f"_finish_{finished.key}", None)
            if handler:
                handler(finished)
        # Clear the manual-stop suppression when the window closes; a fresh one re-arms.
        if not ap.wps_pbc_active:
            self._pbc_user_stopped = False
        if self._should_auto_invade_pbc(ap):
            self._start_pbc_capture(ap)

        status = self._status()
        if status != self._last_status:
            self._last_status = status
            self.query_one("#status", Static).update(self._render_status(status))
        self.query_one("#card", CardEndpoint).update(dynamic=fm.status_under_card())
        self._sync_card()
        self.query_one("#router", RouterEndpoint).update(**self._router_values())
        self.query_one("#clients", ClientsList).set_deauth_enabled(not fm.deauth_blocked(ap, self.app.array))
        self.refresh_buttons()
        self._balance_status()
        self._sync_bindings()
        self._refresh_status_footer()
        array = self.app.array
        self._drive_leds(ap, array)
        self._flush_eapol_bursts(ap)

    def _sync_clients(self) -> None:
        if self._target_ap is not None and self.is_current:
            self.query_one("#clients", ClientsList).sync(self._client_list(), self._target_ap.ssid)

    def _target_wants_pbc(self, ap) -> bool:
        if not ap.wps_pbc_active or self.app.pbc_ignore_reasons(ap):
            return False
        return not self._pbc_user_stopped

    def _should_auto_invade_pbc(self, ap) -> bool:
        if not self._target_wants_pbc(ap) or time.monotonic() < self._pbc_retry_after:
            return False
        return self._controls.current is None   # no other attack owns the radio

    def _distribute(self) -> None:
        """Compact the graph below 36 rows and give the reclaimed space to the bottom panels."""
        tracker = self.query_one(GlobalJobTracker)
        self._balance_status()
        topbar_height = self._topbar_height()
        chrome = _CHROME_H + int(bool(tracker.display))
        avail = max(1, self.size.height - topbar_height - chrome)
        if not self.has_class("-tall"):
            center = _COMPACT_CENTER_H
        else:
            center = min(_CENTER_MAX, max(_CENTER_MIN, avail - _BOTTOM_MIN))
        center = max(1, min(center, avail - 1))
        mid = self.query_one("#mid")
        mid.styles.height = center
        self.query_one("#bottom").styles.height = avail - center
        pad = max(0, round((self.size.width - _PAD_START) * _PAD_RATE))
        mid.styles.padding = (0, pad, 0, pad)

    def _topbar_height(self) -> int:
        if not self._status_below_actions:
            return _TOPBAR_H
        return (1 if self.has_class("-compact-height") else _TOPBAR_H) + _TOPBAR_H

    def _balance_status(self) -> None:
        """Center status beside actions, or place it below when symmetry no longer fits."""
        topbar = self.query_one("#topbar")
        topbar_w = self.size.width
        actions = self.query_one("#actions")
        visible_buttons = [button for button in actions.query(Button) if button.display]
        widest = max((Text.from_markup(s, emoji=False).cell_len
                      for s in (self._last_status or [])), default=0)
        inputs = (topbar_w, widest, self.has_class("-compact-height"),
                  tuple((str(button.label), tuple(button.classes)) for button in visible_buttons))
        if inputs == self._status_layout_inputs:
            return
        self._status_layout_inputs = inputs
        actions_w = sum(
            button.get_content_width(self.size, self.size) + button.styles.margin.width
            for button in visible_buttons
        )
        status_below = 2 * actions_w + widest > topbar_w
        layout_changed = self._status_below_actions != status_below
        self._status_below_actions = status_below
        topbar.styles.layout = "vertical" if status_below else "horizontal"
        topbar.styles.height = self._topbar_height()
        actions.styles.width = "100%" if status_below else "auto"
        action_height = 1 if self.has_class("-compact-height") else _TOPBAR_H
        actions.styles.height = action_height if status_below else "100%"
        status = self.query_one("#status", Static)
        status.styles.width = "100%" if status_below else "1fr"
        self.query_one("#rspacer", Static).display = not status_below
        if layout_changed:
            self.call_after_refresh(self._distribute)
        spacer = 0 if status_below else actions_w
        if spacer != self._rspacer_w:
            self._rspacer_w = spacer
            self.query_one("#rspacer", Static).styles.width = spacer

    def _refresh_status_footer(self) -> None:
        """Refresh status footer under sparklines."""
        ap = self._target_ap
        if ap is None:
            return
        array = self.app.array
        markups = tuple(fm.status_under_dash(ap, array, time.time()))
        if markups == self._last_footer_markups:
            return
        self._last_footer_markups = markups
        lines = [Text.from_markup(markup, emoji=False) for markup in markups]
        self.query_one("#dashboard", PacketDashboard).set_footer(lines)

    # ----- endpoint LED flicker (instrumentation) ----------------------------

    # Router LED = RX from the target; card LED = TX we send.
    _RX_KEYS = ("beacon", "data", "eapol", "wep_iv")
    _TX_KEYS = ("inject", "deauth")

    def _drive_leds(self, ap, array) -> None:
        """Flicker the endpoint LEDs on real traffic."""
        if array is None:
            return
        snap = array.packet_stats.snapshot(ap.bssid)
        prev, self._prev_stats = self._prev_stats, snap
        if prev is None:   # first frame after (re)acquire, no delta yet
            return
        if any(snap.get(k, 0) > prev.get(k, 0) for k in self._RX_KEYS):
            self.query_one("#router", RouterEndpoint).flicker()
        if any(snap.get(k, 0) > prev.get(k, 0) for k in self._TX_KEYS):
            self.query_one("#card", CardEndpoint).flicker()

    # ----- event log (capture pipeline) --------------------------------------

    def on_wifite_app_ap_event_detected(self, message: "WifiteApp.ApEventDetected") -> None:
        # EAPOL + handshake completions go through the aggregator (one tree per client); PMKID / decloak are immediate.
        ev = message.event
        if self._target_ap is None or ev.bssid != self._target_ap.bssid:
            return
        if isinstance(ev, EapolFrameSeen):
            self._eapol_agg.on_eapol(ev, time.time())
        elif isinstance(ev, HandshakeCaptured):
            self.query_one("#clients", ClientsList).add_handshake_mac(ev.client_mac)
            result = ev.save_result
            hint = _save_line(result) if result is not None else None
            badge = saved_psk_badge(result.matches_saved_psk) if result is not None else None
            self._emit_lines(self._eapol_agg.on_handshake(ev, save_hint=hint, psk_badge=badge))
        elif isinstance(ev, ChannelSwitchAnnounced):
            self._on_channel_switch_announced(ev)
        else:
            self._log_capture_event(ev)

    def _on_channel_switch_announced(self, ev: ChannelSwitchAnnounced) -> None:
        array = self.app.array
        if array is None or isinstance(Campaign.active, (EvilTwinCampaign, DeauthCampaign)):
            return    # both spoof CSA as the target
        title = "Channel Switch Announcement"
        name = f"[bold cyan]{escape(ev.ssid or ev.bssid)}[/bold cyan]"
        switch = f"{name} ([cyan]channel {ev.channel}[/cyan] → [cyan]{ev.new_channel}[/cyan])"
        self._log(f"[bold]{title}:[/bold] {switch}")
        self.notify(switch, title=title, timeout=TOAST_TIMEOUT_S)
        self.run_worker(self._tune_array_to(array, ev.new_channel), group="tune", exclusive=True)

    def _flush_eapol_bursts(self, ap) -> None:
        # Label real-but-uncrackable bursts.
        for lines in self._eapol_agg.tick(time.time(), label_for=lambda mac: self._uncrackable_reason(ap, mac)):
            self._emit_lines(lines)

    def _emit_lines(self, lines) -> None:
        for ln in lines:
            self._log(ln)

    def _uncrackable_reason(self, ap, mac: str) -> str | None:
        """The uncrackable-AKM badge (SAE/FT/EAP/OWE) for a client's handshake, else None."""
        hs = ap.handshakes.get(mac)
        return handshake_uncrackable_label(hs) if hs is not None else None

    def _log_capture_event(self, ev: ApEvent) -> None:
        if isinstance(ev, PmkidCaptured):
            self._log(
                treelog.on_green("✓ PMKID captured")
                + f" from [bold]{short_sta(ev.client_mac)}[/bold]"
            )
            result = ev.save_result
            if result is not None:
                badge = saved_psk_badge(result.matches_saved_psk)
                if badge:
                    self._log(treelog.branch(badge))
                self._log(treelog.leaf(_save_line(result)))
        elif isinstance(ev, ApDecloaked):
            method_label = DECLOAK_METHOD_LABELS.get(ev.method or "", ev.method or "?")
            ssid = ev.ssid
            if self._target_ap is not None:
                ssid = self._target_ap.ssid_displayable
            self._log(treelog.on_green(f"✓ Decloaked: {escape(ssid or '')}")
                      + f" [dim]{escape(ev.bssid)} (via {method_label})[/dim]")
        elif isinstance(ev, SaeCommitCaptured):
            ssid = ev.ssid
            if self._target_ap is not None:
                ssid = self._target_ap.ssid_displayable
            ssid_markup = f"[bold cyan]{escape(ssid or ev.bssid)}[/bold cyan]"
            result = ev.save_result
            if result is not None:
                self._log(treelog.on_green("✓ Crackable SAE Commit captured") + f" for {ssid_markup}")
                self._log(treelog.leaf(_save_line(result)))
            elif ev.ssid:
                self._log(f"[bold]SAE Commit[/bold] from {ssid_markup} " + treelog.on_red("Not crackable"))
                self._log(treelog.leaf("[dim](not vulnerable to [italic]SAEnguine[/italic])[/dim]"))

    def on_wifite_app_auto_crack_started(self, message: "WifiteApp.AutoCrackStarted") -> None:
        ap = self._target_ap
        if ap is None or self.app.vault.manager.job_bssid(message.job) != ap.bssid:
            return
        self._log(auto_crack_started_markup(message.tool_label, ap.ssid_displayable or ap.bssid))

    def on_wifite_app_job_finished(self, message: "WifiteApp.JobFinished") -> None:
        job = message.job
        if self._target_ap is None or self.app.vault.manager.job_bssid(job) != self._target_ap.bssid:
            return
        psk_status = self.app.vault.manager.key_status(job)
        self._log(job_finished_markup(job, message.tool_label, psk_status, None))

    def on_wifite_app_recording_started(self, message: "WifiteApp.RecordingStarted") -> None:
        self._log(" [red]⬤[/red] [bold]Recording[/bold] all traffic")

    def on_wifite_app_recording_stopped(self, message: "WifiteApp.RecordingStopped") -> None:
        self._log(f" [red]⬤[/red] [bold]Saved[/bold] [dim]{escape(message.recording.path.stem)}[/dim]")
        self._log(treelog.leaf(message.recording.stats))

    def _log(self, markup: str) -> None:
        ts = time.strftime("%H:%M:%S")
        try:
            log = self.query_one("#log", LogBand)
        except Exception:
            return
        log.write(Text.from_markup(f"[dim]{ts}[/dim]  {markup}", emoji=False))

    # ----- button dispatch ---------------------------------------------------

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid == "back":
            await self.action_go_back()
        elif bid == "deauth-all":
            self._start_deauth_broadcast()
        elif bid == "btn-deauth":
            self._toggle_deauth()
        elif bid == "btn-pmkid":
            self._toggle_pmkid()
        elif bid == "btn-decloak":
            self._toggle_decloak()
        elif bid == "btn-known-decloak":
            self._toggle_known_decloak()
        elif bid == "btn-wps-pin":
            self._toggle_wps_pin()
        elif bid == "btn-eviltwin":
            self._toggle_eviltwin()
        elif bid == "btn-saenguine":
            self._toggle_saenguine()
        elif bid == "btn-gen-ivs":
            self._toggle_generate_ivs()
        elif bid == "btn-chop":
            self._toggle_chop()
        elif bid == "btn-pbc":
            self._toggle_pbc()
        elif bid == "btn-verify":
            self._verify_pressed(event.button)

    def on_client_widget_deauth_requested(self, event: ClientWidget.DeauthRequested) -> None:
        self.run_worker(DeauthClientOnce(self.app.array, self._target_ap, event.mac, log=self._log).run(),
                        exclusive=True)

    def on_client_widget_renamed(self) -> None:
        self.app.persist_config()

    def on_client_widget_fingerprint_clicked(self, event: ClientWidget.FingerprintClicked) -> None:
        self.app.push_screen(
            FingerprintModal(event.mac, event.fingerprint, event.probed_ssids, offset=event.offset))

    def on_router_endpoint_identity_requested(self, event: RouterEndpoint.IdentityRequested) -> None:
        self._log_identity_details_text(event.details)

    def on_router_endpoint_probe_requested(self, event: RouterEndpoint.ProbeRequested) -> None:
        ap = self._target_ap
        if ap is None or not ap.wps:
            return
        if self._is_probing():
            return
        if self._any_campaign_active():
            self._log(treelog.leaf_fail("cannot probe while attacks are active"))
            return
        self._probe_task = asyncio.create_task(self._run_probe(ap))
        self.refresh_buttons()
        self._sync_bindings()
        self.query_one("#router", RouterEndpoint).update(**self._router_values())

    def on_router_endpoint_probe_cancel_requested(self, event: RouterEndpoint.ProbeCancelRequested) -> None:
        self._stop_probe()

    async def _run_probe(self, ap: AccessPoint) -> None:
        array = self.app.array
        if not array:
            self._log(treelog.leaf_fail("no active interface"))
            return
        label = escape(ap.ssid_displayable or ap.bssid)
        self._log(treelog.header(
            f"[bold]Identity probe[/bold] on [cyan]{label}[/cyan] [dim](CH {ap.channel})[/dim]"
        ))
        try:
            self._log_wps_implementation(await probe_wps_implementation(array, ap))
            result = await probe_ap(array, ap)
            if result.ok:
                self._log(treelog.leaf_ok(f"probe matched: [bold]{escape(ap.identity.summary)}[/bold]"))
                self._log_identity_details(ap)
            else:
                self._log(treelog.leaf_fail(
                    f"identity probe failed [dim]({escape(result.detail or 'no detail')})[/dim]"
                ))
        except asyncio.CancelledError:
            self._log(treelog.leaf_fail("identity probe cancelled"))
            raise
        except Exception as exc:
            logger.exception("Active probe failed")
            self._log(treelog.leaf_fail(f"identity probe error: {escape(str(exc))}"))
        finally:
            self._probe_task = None
            try:
                self.refresh_buttons()
                self._sync_bindings()
                self.query_one("#router", RouterEndpoint).update(**self._router_values())
            except Exception:
                pass

    def _log_wps_implementation(self, implementation: WpsImplementation) -> None:
        if implementation is WpsImplementation.BROADCOM_WPS_MONITOR:
            self._log(treelog.branch(
                "[cyan bold]broadcom-wps:[/cyan bold] " + treelog.on_green("may be vulnerable")
            ))
            self._log(treelog.branch("runs Broadcom wps_monitor"))
            self._log(treelog.branch(
                "[link=https://github.com/derv82/wifit3/discussions/135][cyan]derv82/wifit3 discussion#135[/cyan][/link]"
            ))
        elif implementation is WpsImplementation.HOSTAPD:
            self._log(treelog.branch("[dim][bold]broadcom-wps:[/bold] hostapd, unaffected[/dim]"))
        else:
            self._log(treelog.branch("[dim][bold]broadcom-wps:[/bold] inconclusive[/dim]"))

    def _log_identity_details(self, ap: AccessPoint) -> None:
        details = fm.router_identity_details(ap)
        if details:
            self._log_identity_details_text(details)

    def _log_identity_details_text(self, details: str) -> None:
        self._log("[bold]Router identity[/bold]")
        lines = [line for line in details.splitlines() if line]
        for i, line in enumerate(lines):
            connector = treelog.leaf if i == len(lines) - 1 else treelog.branch
            self._log(connector(line))

    # ----- command-bar (footer hotkeys) --------------------------------------

    def check_action(self, action: str, parameters: tuple) -> Optional[bool]:
        """Drive the footer keys off the same state as the buttons."""
        if self._is_probing():
            if action in ("campaign", "deauth_all", "wps_pbc_mode"):
                return False
        ap = self._target_ap
        if action == "campaign":
            if ap is None:
                return False
            key = parameters[0]
            if key == "chop":                      # WEP sub-action: enabled only while WEP runs (and not silenced)
                if not WepCampaign.visible(ap):
                    return False
                cur = self._controls.current
                running = cur is not None and cur.key == "wep"
                return None if (not running or Config.is_silenced(ap.bssid)) else True
            cls = fm.CAMPAIGN_BY_KEY.get(key)
            if cls is None or not cls.visible(ap):
                return False
            active = Campaign.active
            if active is not None and active.key == key and cls.stoppable:
                return True
            return None if fm.campaign_blocked(cls, ap, self.app.array) is not None else True
        if action == "deauth_all":
            if ap is None:
                return False
            return None if fm.deauth_blocked(ap, self.app.array) else True
        if action == "silence":
            return False if (ap is not None and Config.is_silenced(ap.bssid)) else True
        if action == "unsilence":
            return True if (ap is not None and Config.is_silenced(ap.bssid)) else False
        return True

    def _sync_bindings(self) -> None:
        """Repaint the footer only when a key's shown/greyed state changes."""
        ap = self._target_ap
        if ap is None:
            sig: Optional[tuple] = None
        else:
            active = Campaign.active
            probing = self._is_probing()

            def _disabled(cls) -> bool:
                if active is not None and active.key == cls.key and cls.stoppable:
                    return False
                return fm.campaign_blocked(cls, ap, self.app.array) is not None

            btn_sig = tuple((cls.key, cls.visible(ap), True if probing else _disabled(cls))
                            for cls in fm.BUTTON_CAMPAIGNS)
            sig = (btn_sig,
                   True if probing else fm.deauth_blocked(ap, self.app.array),
                   Config.is_silenced(ap.bssid),
                   probing)
        if sig != self._binding_sig:
            self._binding_sig = sig
            self.refresh_bindings()

    def action_campaign(self, camp_key: str) -> None:
        """Toggle a hotkey's campaign."""
        toggle = self._campaign_toggles.get(camp_key)
        if toggle is not None:
            toggle()
        self._sync_bindings()

    def action_deauth_all(self) -> None:
        """'d': one-shot broadcast deauth, matching the client-panel button."""
        self._start_deauth_broadcast()

    def action_wps_pbc_mode(self) -> None:
        """'w': toggle the shared WPS PBC auto-invade."""
        self.app.pbc_enabled = not self.app.pbc_enabled
        Config.wps_auto_pbc = self.app.pbc_enabled
        self.app.persist_config()
        self._log_pbc_status()

    def _log_pbc_status(self) -> None:
        if self.app.pbc_enabled:
            self._log("[bold]WPS PushButton Extraction[/bold] "
                      "[bold green]enabled[/bold green] [dim](press w to toggle)[/dim]")
        else:
            self._log("[bold]WPS PushButton Extraction[/bold] "
                      "[yellow]disabled[/yellow] [dim](press w to toggle)[/dim]")

    def action_silence(self) -> None:
        self._toggle_silence()

    def action_unsilence(self) -> None:
        self._toggle_silence()

    def action_set_nickname(self) -> None:
        if self._target_ap is None:
            return
        self.app.push_screen(NicknameModal(self._target_ap.ssid, self._target_ap.bssid))

    def _toggle_silence(self) -> None:
        """Flip the focused AP's silenced state (campaigns off, handshakes/PMKIDs ignored)."""
        if self._target_ap is None:
            return
        bssid = self._target_ap.bssid.lower()
        if bssid in Config.silenced_bssids:
            Config.silenced_bssids.remove(bssid)
            self._log("[green bold] ● AP [italic]Un[/italic]Silenced ✓[/]")
            self._log("[dim green]" + treelog.leaf("campaigns enabled, listening for handshakes") + "[/]")
        else:
            Config.silenced_bssids.append(bssid)
            self._log_silenced()
        self.app.persist_config()
        self.refresh_buttons()
        self._sync_bindings()

    def _log_silenced(self) -> None:
        self._log("[yellow bold] ● AP Silenced[/] [red]✗S[/]")
        self._log("[yellow dim]" + treelog.branch("campaigns disabled, handshakes ignored.") + "[/]")
        self._log("[yellow dim]" + treelog.leaf("press [bold]s[/bold] to unsilence.") + "[/]")

    # ----- deauth ------------------------------------------------------------

    def _start_deauth_broadcast(self) -> None:
        self.run_worker(DeauthBroadcastOnce(self.app.array, self._target_ap, log=self._log).run(),
                        exclusive=True)

    # ----- PMKID -------------------------------------------------------------

    def _toggle_decloak(self) -> None:
        cur = self._controls.current
        if cur is not None and cur.key == "decloak":
            self._controls.request_stop()
        else:
            self._start_decloak()
        self.refresh_buttons()

    def _start_decloak(self) -> None:
        ap = self._target_ap
        array = self.app.array
        if not ap or not array:
            self._log("[red]✗ No target / interface. Aborting decloak.[/red]")
            return
        self.app.push_screen(DecloakInputModal(ap.bssid, array.guessid(ap)),
                             self._on_decloak_input)

    def _on_decloak_input(self, chosen: Optional[DecloakInput]) -> None:
        """The modal's result. Re-checks the target, since it may have been revealed or the
        radio taken while the dialog was open."""
        if chosen is None:
            return
        ap = self._target_ap
        array = self.app.array
        if not ap or not array:
            self._log("[red]✗ No target / interface. Aborting decloak.[/red]")
            return
        if not ap.is_hidden:
            self._log(treelog.branch("SSID revealed while the dialog was open"))
            self.refresh_buttons()
            return
        self._log(f"Starting [bold]Decloak[/bold] campaign with [bold cyan]{escape(ap.bssid)}[/bold cyan]")
        started = self._controls.start(DecloakCampaign, array, ap, chosen, log=self._log)
        if started is None:
            self._log(treelog.leaf(treelog.on_red("Device busy") + " [dim](in use by another campaign)[/dim]"))
        self.refresh_buttons()

    def _toggle_known_decloak(self) -> None:
        cur = self._controls.current
        if cur is not None and cur.key == KnownDecloakCampaign.key:
            self._controls.request_stop()
            self.refresh_buttons()
            return
        ap = self._target_ap
        array = self.app.array
        if not ap or not array:
            self._log("[red]✗ No target / interface. Aborting decloak.[/red]")
            return
        self._log(f"Starting [bold]Decloak[/bold] campaign with [bold cyan]{escape(ap.bssid)}[/bold cyan]")
        started = self._controls.start(KnownDecloakCampaign, array, ap, log=self._log)
        if started is None:
            self._log(treelog.leaf(treelog.on_red("Device busy") + " [dim](in use by another campaign)[/dim]"))
        self.refresh_buttons()

    def _toggle_pmkid(self) -> None:
        cur = self._controls.current
        if cur is not None and cur.key == "pmkid":
            self._controls.request_stop()
        else:
            self._start_pmkid()
        self.refresh_buttons()

    def _start_pmkid(self) -> None:
        ap = self._target_ap
        array = self.app.array
        if not ap or not array:
            self._log("[red]✗ No target / interface. Aborting PMKID harvest.[/red]")
            return
        self._log(pmkid_log.header(escape(ap.ssid_displayable or ap.bssid)))
        self._controls.start(PmkidHarvestAttack, array, ap, log=self._log)

    def _finish_decloak(self, camp) -> None:
        """A reveal ends the run and the decloak event logs it; only a miss or a stop is logged here."""
        if camp.revealed:
            if Config.remember_decloak(camp.ap.bssid, camp.revealed):
                self.app.persist_config()
        elif camp.stopped:
            self._log(treelog.leaf(treelog.on_red("Decloak stopped") + f" [dim]({camp.sent} guesses)[/dim]"))
        else:
            self._log(treelog.leaf(treelog.on_red("No match") + f" [dim]({camp.sent} guesses)[/dim]"))

    _finish_known_decloak = _finish_decloak

    def _finish_pmkid(self, camp) -> None:
        """Handle a completed harvest."""
        if camp.pmkid:
            result = self.app.vault.save_pmkid(camp.ap, camp.client_mac)
            hint = _save_line(result) if result is not None else None
            badge = saved_psk_badge(result.matches_saved_psk) if result is not None else None
            self._emit_lines(pmkid_log.verdict_success(hint, badge))
            # Detector skips forged MACs, so toast the active-harvest win here too.
            name = camp.ap.ssid_displayable or camp.ap.bssid
            body = (f"[bold]{escape(name)}[/bold] on channel [bold]{camp.ap.channel}[/bold] "
                    f"[dim bold](BSSID: {escape(camp.ap.bssid)})[/dim bold]")
            self.notify(body, title="PMKID captured (M1)", timeout=6)
        elif getattr(camp, "stopped", False):
            self._log(treelog.leaf_fail("[bright_red bold]Stopped harvest[/]"))
        else:
            self._emit_lines(pmkid_log.verdict_failure(camp.fail_reason))

    def _toggle_saenguine(self) -> None:
        cur = self._controls.current
        if cur is not None and cur.key == "saenguine":
            self._controls.request_stop()
        else:
            self._start_saenguine()
        self.refresh_buttons()

    def _start_saenguine(self) -> None:
        ap = self._target_ap
        array = self.app.array
        if not ap or not array:
            self._log("[red]✗ No target / interface. Aborting SAEnguine.[/red]")
            return
        self._log(f"[bold]Harvesting SAE Commit[/bold] from [bold cyan]{escape(ap.ssid_displayable or ap.bssid)}[/bold cyan]")
        self._log(treelog.branch("[italic][bold]SAEnguine:[/bold] vulnerable APs use weak PRNG[/italic]"))
        self._controls.start(SaeCommitCampaign, array, ap, log=self._log)

    def _finish_saenguine(self, camp) -> None:
        """Save the Commit we elicited: the detector skips our forged MAC, so nothing else will."""
        name = escape(camp.ap.ssid_displayable or camp.ap.bssid)
        camp.recover_pwe()
        if camp.capture is not None:
            result = self.app.vault.save_sae_commit(camp.capture)
            self._log(treelog.branch(treelog.on_green("✓ Crackable SAE Commit")))
            self._log(treelog.leaf(_save_line(result)))
            self.notify(f"[bold]{name}[/bold] on channel [bold]{camp.ap.channel}[/bold]",
                        title="Crackable SAE Commit captured", timeout=6)
        elif camp.commit_key is not None:
            self._log(treelog.leaf(treelog.on_red("Not crackable") + " [dim](not vulnerable to SAEnguine)[/dim]"))
            self.notify(f"[bold]{name}[/bold]: not vulnerable to SAEnguine",
                        title="SAE Commit not crackable", severity="warning", timeout=6)
        elif camp.stopped:
            self._log(treelog.leaf("[bright_red bold]Stopped[/]"))
        else:
            if camp.refusal_status is not None:
                reason = status_description(camp.refusal_status)
            else:
                reason = "not a MediaTek SAE AP"
            self._log(treelog.leaf(f"[bright_red bold]No SAE Commit[/] [dim]({reason})[/dim]"))

    # ----- Deauth ------------------------------------------------------------

    def _toggle_deauth(self) -> None:
        cur = self._controls.current
        if cur is not None and cur.key == "deauth":
            self._controls.request_stop()
        else:
            self._start_deauth()
        self.refresh_buttons()

    def _start_deauth(self) -> None:
        ap = self._target_ap
        array = self.app.array
        if not ap or not array:
            self._log("[red]✗ No target / interface. Aborting Deauth.[/red]")
            return
        self.app.push_screen(AutoDeauthInputModal(ap, Config.auto_deauth), self._on_deauth_input)

    def _on_deauth_input(self, settings: Optional[AutoDeauthSettings]) -> None:
        if settings is None:
            return
        Config.auto_deauth = settings
        self.app.persist_config()
        ap = self._target_ap
        array = self.app.array
        if not ap or not array:
            self._log("[red]✗ No target / interface. Aborting Deauth.[/red]")
            return
        self._log(f"Starting [bold]AutoDeauth[/bold] campaign with "
                  f"[bold cyan]{escape(ap.ssid_displayable or ap.bssid)}[/bold cyan]")
        started = self._controls.start(DeauthCampaign, array, ap, settings, log=self._log)
        if started is None:
            self._log(treelog.leaf(treelog.on_red("Device busy") + " [dim](in use by another campaign)[/dim]"))
        self.refresh_buttons()

    def _finish_deauth(self, camp) -> None:
        """A capture ends the run and the capture path logs it; only a stop without one is logged here."""
        if not camp.captured:
            self._log(treelog.leaf(treelog.on_red("AutoDeauth stopped")))

    # ----- EvilTwin ----------------------------------------------------------

    def _toggle_eviltwin(self) -> None:
        cur = self._controls.current
        if cur is not None and cur.key == "eviltwin":
            self._controls.request_stop()
        else:
            self._start_eviltwin()
        self.refresh_buttons()

    def _start_eviltwin(self) -> None:
        ap = self._target_ap
        array = self.app.array
        if not ap or not array or not array.members:
            self._log(treelog.on_red("Can't start EvilTwin") + " [dim](no target or interface)[/dim]")
            return
        # Every member here is FAKE_MAC=NONE/UNIMPLEMENTED, so the modal's host Select
        # would be built empty and raise EmptySelectError at compose. Guarding on members
        # alone left the button live but the campaign unstartable -- a crash, not a no-op.
        if not any(_can_host(m) for m in array.members):
            self._log(treelog.on_red("Can't start EvilTwin")
                      + " [dim](no interface can spoof a MAC to host the twin)[/dim]")
            return
        self.app.push_screen(EvilTwinInputModal(ap, array.members), self._on_eviltwin_input)

    def _on_eviltwin_input(self, evil_input: Optional[EvilTwinInput]) -> None:
        """The modal's callback: build + run EvilTwin from its input (the one campaign
        with a pre-construction step, so it can't go through a plain toggle)."""
        if evil_input is None:
            return
        ap, array = self._target_ap, self.app.array
        if not ap or not array:
            return
        try:
            started = self._controls.start(EvilTwinCampaign, array, ap, evil_input, log=self._log)
        except Exception as exc:
            logger.exception("EvilTwin start failed")
            self._log(treelog.on_red("Can't start EvilTwin") + f" [dim]({escape(str(exc))})[/dim]")
            return
        if started is None:
            return
        self._log(f"Starting [bold]EvilTwin[/bold] campaign on [bold cyan]{escape(ap.ssid_displayable or ap.bssid)}[/bold cyan] "
                  f"[dim]({escape(ap.bssid)} on ch {ap.channel})[/dim]")
        if started.same_bssid:
            self._log(treelog.branch(f"Twin on channel {evil_input.twin_channel} with same BSSID"))
        else:
            self._log(treelog.branch(f"Twin on channel {evil_input.twin_channel} as {escape(evil_input.twin_bssid)}"))
        self.refresh_buttons()

    def _finish_eviltwin(self, camp) -> None:
        """Reap a finished EvilTwin (user-stopped, or captured and released the radio itself)."""
        if camp.error is not None:
            self._log(treelog.leaf(treelog.on_red("EvilTwin failed") + f" [dim]({escape(camp.error)})[/dim]"))
        elif camp.captured and not camp.same_bssid:
            # The capture path logs only the target's BSSID, so a twin on its own BSSID logs its capture here
            self._log(treelog.branch(treelog.on_green("✓ Handshake captured (M1+M2)")))
        elif not camp.captured:
            self._log(treelog.leaf(treelog.on_red("EvilTwin stopped")))
        array = self.app.array
        twin = None if camp.same_bssid or not array else array.access_points.get(camp.twin_bssid)
        for client_mac in list(twin.handshakes) if twin else ():
            result = self.app.vault.save_handshake(twin, client_mac)
            if result is not None:
                badge = saved_psk_badge(result.matches_saved_psk)
                if badge:
                    self._log(treelog.branch(badge))
                self._log(treelog.leaf(_save_line(result)))

    # ----- WEP: Generate IVs (Replay) + Chop ---------------------------------

    def _toggle_generate_ivs(self) -> None:
        cur = self._controls.current
        if cur is not None and cur.key == "wep":
            self._controls.request_stop()
        else:
            self._start_generate_ivs()
        self.refresh_buttons()

    def _start_generate_ivs(self) -> None:
        ap = self._target_ap
        array = self.app.array
        if not ap or not array:
            self._log("[red]✗ No target / interface. Cannot Generate IVs.[/red]")
            return
        self._log(f"Starting [bold]ARP Replay[/bold] campaign on "
                  f"[bold cyan]{escape(ap.ssid_displayable or ap.bssid)}[/bold cyan]")
        try:
            self._controls.start(WepCampaign, array, ap, log=self._log)
        except Exception as exc:
            logger.exception("Generate IVs start failed")
            self._log(f"[bold red]✗ Generate IVs failed to start:[/bold red] {escape(str(exc))}")

    def _finish_wep(self, camp) -> None:
        if camp.recovered_key is not None:
            result = self.app.vault.save_wep_key(camp.ap, camp.recovered_key)
            if result is not None:
                self._log(treelog.leaf(_save_line(result)))

    def _toggle_chop(self) -> None:
        camp = self._controls.current
        if camp is None or camp.key != "wep":
            self._log(treelog.on_orange("Start ARP Replay first") + " [dim](ChopChop feeds it an ARP)[/dim]")
            return
        if camp.chop_active:
            camp.stop_chop()
            self._log(treelog.branch("[cyan bold]ChopChop[/]: stopped [dim](back to ARP replay)[/dim]"))
        else:
            camp.start_chop()
        self.refresh_buttons()

    # ----- WPS PIN -----------------------------------------------------------

    def _toggle_wps_pin(self) -> None:
        cur = self._controls.current
        if cur is not None and cur.key == "wps":
            self._controls.request_stop()
        else:
            self._launch_wps_pin(self._target_ap, self.app.array)
        self.refresh_buttons()

    def _launch_wps_pin(self, ap, array) -> None:
        try:
            name = escape(ap.ssid_displayable or ap.bssid)
            self._log(f"Starting [bold]WPS PIN[/bold] campaign on [bold cyan]{name}[/bold cyan]")
            self._controls.start(WpsCampaign, array, ap,
                                 log=lambda m: self._log(treelog.branch(m)))
        except Exception as exc:
            logger.exception("WPS PIN start failed")
            self._log(f"[bold red]✗ WPS PIN failed to start:[/bold red] {escape(str(exc))}")

    def _finish_wps(self, camp) -> None:
        """Reap a finished WPS PIN sweep: log/save the found PIN, else the give-up reason."""
        if camp.state.found_pin is not None:
            camp.ap.wps_pin = camp.state.found_pin
            camp.ap.wps_pin_psk = camp.state.found_psk
            displayed_pin = camp.state.found_pin or EMPTY_PIN_LABEL
            self._log(treelog.branch(
                treelog.on_cyan(f"✓ WPS PIN: {escape(displayed_pin)}")))
            self._log(treelog.branch(
                treelog.on_green(f"✓ PSK: {escape(camp.state.found_psk or '')}")))
            try:
                result = self.app.vault.save_wps_pin(
                    camp.ap, camp.state.found_pin, camp.state.found_psk)
                if result is None:
                    self._log(treelog.leaf(treelog.on_red("Save failed")))
                else:
                    self._log(treelog.leaf(_save_line(result)))
            except Exception:
                self._log(treelog.leaf(treelog.on_red("Save failed")))
        elif getattr(camp, "fail_reason", None):
            self._log(treelog.leaf(treelog.on_red("Giving up") + f" [dim]({escape(camp.fail_reason)})[/dim]"))
        else:
            self._log(treelog.leaf(treelog.on_red("WPS PIN stopped") + f" [dim]({camp.state.tested} tested)[/dim]"))

    # ----- WPS PBC auto-capture ----------------------------------------------

    def _start_pbc_capture(self, ap) -> None:
        array = self.app.array
        if not array:
            return
        self._log(f"Starting [bold]WPS PBC[/bold] campaign with "
                  f"[bold cyan]{escape(ap.ssid_displayable or ap.bssid)}[/bold cyan] [dim](push-button window open)[/dim]")
        self._controls.start(WpsPbcCampaign, array, ap, log=self._log)

    def _finish_pbc(self, camp) -> None:
        """Handle a completed PBC attempt."""
        ap = camp.ap
        if getattr(camp, "stopped", False):
            self._log(treelog.leaf(treelog.on_red("PBC stopped") + " [dim](resumes on the next window)[/dim]"))
            return
        if camp.error is not None:
            self._log(treelog.leaf(treelog.on_red("PBC failed") + f" [dim]({escape(str(camp.error))})[/dim]"))
            return
        outcome = camp.outcome
        if outcome is None:
            return
        if outcome.result is PinResult.SUCCESS:
            ap.wps_pbc_psk = outcome.psk
            password = treelog.on_green(f"✓ PSK: {escape(outcome.psk)}")
            try:
                result = self.app.vault.save_wps_pbc(ap, outcome.psk)
            except Exception:
                result = None
            self._log(treelog.branch(password))
            if result is None:
                self._log(treelog.leaf(treelog.on_red("Save failed")))
            else:
                self._log(treelog.leaf(_save_line(result)))
        else:
            self._pbc_retry_after = time.monotonic() + _PBC_RETRY_COOLDOWN_S
            self._log(treelog.leaf(
                treelog.on_orange(outcome.result.value.replace("_", " ").capitalize())
                + f" [dim]{escape(outcome.detail)}, retrying in {_PBC_RETRY_COOLDOWN_S:.0f}s[/dim]"))

    def _toggle_pbc(self) -> None:
        cur = self._controls.current
        if cur is not None and cur.key == "pbc":
            self._pbc_user_stopped = True
            self._controls.request_stop()
        else:
            self._start_pbc_capture(self._target_ap)

    # ----- Verify ------------------------------------------------------------

    def _verify_pressed(self, button: Button) -> None:
        keys = self._verify_keys(self._target_ap)
        if len(keys) == 1:
            self._start_verify(keys[0])
        elif keys:
            self.app.push_screen(VerifyKeyMenu(keys, offset=(button.region.x, button.region.bottom)),
                                 self._start_verify)

    def _start_verify(self, key: Optional[Key]) -> None:
        ap = self._target_ap
        array = self.app.array
        if key is None or ap is None or array is None:
            return
        campaign = verify_campaign(key.type, ap)
        self._log(f"[bold]Verifying[/] {CREDENTIAL_NAMES[key.type]} [bold green]{escape(key_text(key))}[/] "
                  f"on [bold cyan]{escape(ap.ssid_displayable or ap.bssid)}[/]")
        started = self._controls.start(campaign, array, ap, key.value, log=self._log)
        if started is None:
            self._log(treelog.leaf(treelog.on_red("Device busy") + " [dim](in use by another campaign)[/dim]"))
            return
        self._verify_key = key
        self.refresh_buttons()

    def _finish_verify(self, camp: VerifyCampaign) -> None:
        if camp.stopped or camp.outcome is None:
            self._log(treelog.leaf(treelog.on_red("Verify stopped")))
            return
        name = CREDENTIAL_NAMES[self._verify_key.type]
        if camp.outcome is VerifyOutcome.VERIFIED:
            self._log(treelog.leaf(treelog.on_green(f"✓ {name} verified")))
        elif camp.outcome is VerifyOutcome.REJECTED:
            self._log(treelog.leaf(treelog.on_red(f"{name} rejected") + " [dim](marked stale)[/dim]"))
        else:
            self._log(treelog.leaf(treelog.on_orange("Verify failed") + f" [dim]({escape(camp.error or '')})[/dim]"))
            return
        self.app.vault.record_live_verification(self._verify_key, correct=camp.outcome is VerifyOutcome.VERIFIED)

    # ----- navigation --------------------------------------------------------

    async def action_go_back(self) -> None:
        # Tear down any running attack: Scanner doesn't own the AP's channel, and a forged daemon would keep injecting.
        campaign = self._controls.current
        self._controls.stop()
        if campaign is not None:
            await campaign.stop()      # teardown finishes before Scanner resumes hopping
        self._stop_probe()
        ap = self._target_ap
        logger.info("[FOCUS] leave: ssid=%r bssid=%s",
                    getattr(ap, "ssid", None), getattr(ap, "bssid", None))
        self.app.pop_screen()
