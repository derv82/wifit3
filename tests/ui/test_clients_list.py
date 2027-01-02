import time
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from textual import events
from textual.app import App, ComposeResult
from textual.widgets import Input, Label

from wifit3.ui.screens.focus_v2.clients_list import ClientSparkline, ClientsList, ClientWidget, FingerprintModal
from wifit3.id import Fingerprint
from wifit3.models.client import PACKET_INTERVAL_S
from wifit3.persist.config import Config

_MAC = "18:7f:88:aa:bb:cc"
_RING = Fingerprint("🔔", "Ring device")


def _client(mac=_MAC, power=-50, packets=3, fingerprint=None, probed_ssids=()):
    return SimpleNamespace(mac=mac, signal=power, packets=packets, packets_by_interval={}, fingerprint=fingerprint,
                           probed_ssids=set(probed_ssids))


def _composed(client) -> ClientWidget:
    """A ClientWidget with compose run so its label refs exist (no mount needed)."""
    w = ClientWidget(client)
    list(w.compose())
    return w


def _click(widget, x=5, y=3) -> events.Click:
    return events.Click(widget, x, y, 0, 0, button=1, shift=False, meta=False, ctrl=False,
                        screen_x=x, screen_y=y)


class _DemoApp(App):
    def __init__(self, clients):
        super().__init__()
        self._clients = clients

    def compose(self) -> ComposeResult:
        yield ClientsList(self._clients, id="clients")


# ----- badge column ---------------------------------------------------------

def test_fingerprinted_row_has_own_badge_column_and_tooltip():
    w = _composed(_client(fingerprint=_RING))
    assert w._fp_label.has_class("cl-fp") and str(w._fp_label.content) == "🔔"
    assert w._fp_label.tooltip == "Ring device"
    assert w._mac_label.has_class("cl-bssid") and str(w._mac_label.content) == _MAC


def test_unfingerprinted_row_has_a_blank_badge():
    w = _composed(_client(fingerprint=None))
    assert str(w._fp_label.content) == "" and w._fp_label.tooltip is None
    assert str(w._mac_label.content) == _MAC


# ----- name + signal --------------------------------------------------------

@pytest.mark.parametrize("mac, fingerprint, name", [
    (_MAC, _RING, "Ring device"),
    ("8e:11:22:33:44:55", None, "Random MAC"),
    ("fc:ff:ff:33:44:55", None, "Unknown vendor"),
])
async def test_row_names_the_vendor_or_says_why_it_cant(mac: str, fingerprint: Fingerprint | None, name: str):
    app = _DemoApp([_client(mac, fingerprint=fingerprint)])
    async with app.run_test():
        assert str(app.query_one(".cl-name", Label).content) == name


@pytest.mark.parametrize("dbm, text, lit", [
    (-60, "-60dBm", "▂▄▆"), (-61, "-61dBm", "▂▄"), (-76, "-76dBm", "▂"), (-100, "?", ""),
])
def test_row_shows_dbm_and_a_signal_bar(dbm: int, text: str, lit: str):
    w = _composed(_client(power=dbm))
    bar = w._bar_label.content
    assert str(w._pwr_label.content) == text
    assert bar.plain == "▂▄▆"
    assert bar.plain[:bar.spans[0].end if lit else 0] == lit


# ----- probe count ----------------------------------------------------------

def test_row_counts_probes_only_when_there_are_some():
    client = _client()
    w = _composed(client)
    assert str(w._probes_label.visual) == ""
    client.probed_ssids.add("Home")
    w.update_stats(client)
    assert str(w._probes_label.visual) == " (1 probe)"
    client.probed_ssids.add("Cafe")
    w.update_stats(client)
    assert str(w._probes_label.visual) == " (2 probes)"


async def test_probes_for_the_ap_the_client_is_on_are_left_out():
    client = _client(probed_ssids={"Home"})
    app = _DemoApp([])
    async with app.run_test() as pilot:
        clients = app.query_one("#clients", ClientsList)
        clients.sync([client], ap_ssid=None)                  # a hidden AP: nothing to leave out
        await pilot.pause()
        row = clients._rows[_MAC]
        assert str(row._probes_label.visual) == " (1 probe)"
        clients.sync([client], ap_ssid="Home")                # its SSID was revealed
        assert str(row._probes_label.visual) == ""
        client.probed_ssids.add("Cafe")
        client.packets += 1
        clients.sync([client], ap_ssid="Home")
        assert str(row._probes_label.visual) == " (1 probe)"
        row.post_message = Mock(wraps=row.post_message)
        row.on_click(_click(row._mac_label))
        assert row.post_message.call_args.args[0].probed_ssids == {"Cafe"}


# ----- rename ---------------------------------------------------------------

@pytest.fixture
def client_nicknames(monkeypatch) -> dict[str, str]:
    nicknames: dict[str, str] = {}
    monkeypatch.setattr(Config, "client_nicknames", nicknames)
    return nicknames


async def _rename(app: App, pilot, *keys: str) -> str:
    """Press the rename button, then ``keys``; the name the row shows after."""
    row = app.query_one(ClientWidget)
    row._rename_button.press()
    await pilot.pause()
    await pilot.press(*keys)
    await pilot.pause()
    return str(row._name_label.content)


async def test_typing_replaces_the_name_and_enter_saves_it(client_nicknames):
    app = _DemoApp([_client(fingerprint=_RING)])
    async with app.run_test() as pilot:
        assert await _rename(app, pilot, *"Den", "enter") == "Den"
        assert client_nicknames == {_MAC: "Den"}
        assert not app.query(Input)


async def test_an_empty_name_goes_back_to_the_vendor(client_nicknames):
    client_nicknames[_MAC] = "Den"
    app = _DemoApp([_client(fingerprint=_RING)])
    async with app.run_test() as pilot:
        assert await _rename(app, pilot, "delete", "enter") == "Ring device"
        assert client_nicknames == {}


async def test_enter_without_a_change_does_not_save_the_vendor_as_a_nickname(client_nicknames):
    app = _DemoApp([_client(fingerprint=_RING)])
    async with app.run_test() as pilot:
        assert await _rename(app, pilot, "enter") == "Ring device"
        assert client_nicknames == {}


async def test_escape_and_the_cancel_button_keep_the_old_name(client_nicknames):
    client_nicknames[_MAC] = "Den"
    app = _DemoApp([_client()])
    async with app.run_test() as pilot:
        assert await _rename(app, pilot, *"Attic", "escape") == "Den"
        await _rename(app, pilot, *"Attic")
        app.query_one(ClientWidget)._rename_button.press()
        await pilot.pause()
        assert not app.query(Input)
        assert client_nicknames == {_MAC: "Den"}


async def test_the_rename_button_does_not_deauth_and_stays_enabled_without_deauth():
    app = _DemoApp([_client()])
    async with app.run_test() as pilot:
        row = app.query_one(ClientWidget)
        row.post_message = Mock(wraps=row.post_message)
        app.query_one(ClientsList).set_deauth_enabled(False)
        await _rename(app, pilot, "escape")
        assert not any(isinstance(call.args[0], ClientWidget.DeauthRequested) for call in row.post_message.call_args_list)
        assert row._deauth.disabled and not row._rename_button.disabled


# ----- sparkline ------------------------------------------------------------

class _SparklineApp(App):
    CSS = ".cl-sparkline { width: 6; height: 1; }"

    def __init__(self, client):
        super().__init__()
        self._client = client

    def compose(self) -> ComposeResult:
        yield ClientSparkline(self._client)


@pytest.mark.parametrize("packets, bars", [(0, "▁▁▁▁▁"), (1, "▂▂▂▂▂"), (3, "▃▃▃▃▃"), (4, "▄▄▄▄▄"), (900, "█████")])
async def test_sparkline_steps_up_each_time_packets_double(packets: int, bars: str):
    client = _client()
    now = int(time.time() / PACKET_INTERVAL_S)
    client.packets_by_interval = {interval: packets for interval in range(now - 60, now + 60)}
    app = _SparklineApp(client)
    async with app.run_test():
        assert str(app.query_one(ClientSparkline).content) == " " + bars


async def test_one_timer_repaints_every_sparkline():
    app = _DemoApp([_client()])
    async with app.run_test() as pilot:
        clients = app.query_one("#clients", ClientsList)
        clients.sync([_client(), _client("aa:aa:aa:00:00:01")])     # one that shows up later
        await pilot.pause()
        sparklines = app.query(ClientSparkline)
        for sparkline in sparklines:
            sparkline.repaint = Mock()
        clients._repaint_sparklines()
        assert [sparkline.repaint.call_count for sparkline in sparklines] == [1, 1]


async def test_row_reads_the_new_client_after_its_ap_was_evicted():
    app = _DemoApp([_client()])
    async with app.run_test():
        clients = app.query_one("#clients", ClientsList)
        client = _client(packets=9, probed_ssids=["Home"])
        clients.sync([client])
        assert app.query_one(ClientSparkline).client is client
        assert clients._rows[_MAC]._other_probed_ssids() == {"Home"}


# ----- messages -------------------------------------------------------------

def test_deauth_button_posts_deauth_requested_with_mac():
    w = _composed(_client(fingerprint=_RING))
    w.post_message = Mock()
    event = Mock()
    w.on_button_pressed(event)
    event.stop.assert_called_once()
    msg = w.post_message.call_args.args[0]
    assert isinstance(msg, ClientWidget.DeauthRequested) and msg.mac == _MAC


def test_clicking_fingerprinted_badge_posts_fingerprint_clicked():
    w = _composed(_client(fingerprint=_RING))
    w.post_message = Mock()
    w.on_click(_click(w._fp_label))
    msg = w.post_message.call_args.args[0]
    assert isinstance(msg, ClientWidget.FingerprintClicked)
    assert msg.mac == _MAC and msg.fingerprint is _RING and msg.offset == (5, 3)


def test_clicking_the_mac_of_a_fingerprinted_row_also_posts():
    w = _composed(_client(fingerprint=_RING))
    w.post_message = Mock()
    w.on_click(_click(w._mac_label))
    assert isinstance(w.post_message.call_args.args[0], ClientWidget.FingerprintClicked)


def test_clicking_the_mac_of_an_unfingerprinted_row_also_posts():
    w = _composed(_client(fingerprint=None))
    w.post_message = Mock()
    w.on_click(_click(w._mac_label))
    assert w.post_message.call_args.args[0].fingerprint is None


def test_clicking_a_non_target_child_is_a_noop():
    w = _composed(_client(fingerprint=_RING))
    w.post_message = Mock()
    w.on_click(_click(w._pwr_label))   # power/packets are not fingerprint click targets
    w.post_message.assert_not_called()


# ----- live sync ------------------------------------------------------------

@pytest.mark.asyncio
async def test_sync_adds_updates_in_place_and_drops_by_mac():
    a_mac, b_mac = "aa:aa:aa:00:00:01", "bb:bb:bb:00:00:02"
    app = _DemoApp([_client(a_mac, power=-40, packets=1)])
    async with app.run_test() as pilot:
        cl = app.query_one("#clients", ClientsList)
        assert set(cl._rows) == {a_mac}

        cl.sync([_client(a_mac, power=-55, packets=9), _client(b_mac, power=-60, packets=2)])
        await pilot.pause()
        assert set(cl._rows) == {a_mac, b_mac}
        row_a = cl._rows[a_mac]
        assert str(row_a._pwr_label.content) == "-55dBm" and str(row_a._pkts_label.content) == "9"

        cl.sync([_client(b_mac, power=-60, packets=2)])
        await pilot.pause()
        assert set(cl._rows) == {b_mac}


@pytest.mark.asyncio
async def test_sync_skips_an_unchanged_client_snapshot():
    client = _client()
    app = _DemoApp([client])
    async with app.run_test():
        clients = app.query_one("#clients", ClientsList)
        clients.sync([client])
        clients._update_title = Mock(wraps=clients._update_title)

        clients.sync([client])

        clients._update_title.assert_not_called()


# ----- handshake badge -------------------------------------------------------

def _has_badge(clients: ClientsList, mac: str) -> bool:
    return clients._rows[mac]._handshake_label.visible


async def test_handshake_badge_marks_only_the_captured_client():
    a_mac, b_mac = "aa:aa:aa:00:00:01", "bb:bb:bb:00:00:02"
    app = _DemoApp([_client(a_mac), _client(b_mac)])
    async with app.run_test():
        clients = app.query_one("#clients", ClientsList)
        clients.add_handshake_mac(a_mac)
        assert _has_badge(clients, a_mac)
        assert not _has_badge(clients, b_mac)


async def test_handshake_badge_shows_on_a_client_listed_after_its_handshake():
    app = _DemoApp([])
    async with app.run_test() as pilot:
        clients = app.query_one("#clients", ClientsList)
        clients.add_handshake_mac(_MAC)
        clients.sync([_client()])
        await pilot.pause()
        assert _has_badge(clients, _MAC)


async def test_set_handshake_macs_clears_the_previous_targets_badges():
    app = _DemoApp([_client()])
    async with app.run_test():
        clients = app.query_one("#clients", ClientsList)
        clients.add_handshake_mac(_MAC)
        clients.set_handshake_macs(set())
        assert not _has_badge(clients, _MAC)


# ----- deauth state ---------------------------------------------------------

def test_repeated_deauth_state_does_not_rewrite_buttons():
    clients = ClientsList([])
    buttons = [Mock(), Mock()]
    clients.query = Mock(return_value=buttons)

    clients.set_deauth_enabled(False)
    assert all(button.disabled is True for button in buttons)
    assert clients.query.call_count == 1

    clients.set_deauth_enabled(False)
    assert clients.query.call_count == 1

    clients.set_deauth_enabled(True)
    assert all(button.disabled is False for button in buttons)
    assert clients.query.call_count == 2


# ----- detail popup ---------------------------------------------------------

@pytest.mark.parametrize("mac, fingerprint, probed_ssids, lines", [
    (_MAC, _RING, {"Home", "Cafe [5G]"},
     ["🔔 Ring device", "OUI: 18:7f:88", "Probed SSIDs (2):", "Cafe [5G]\nHome"]),
    ("8e:11:22:33:44:55", None, set(), ["Random MAC", "No probed SSIDs"]),
])
async def test_detail_popup_lists_the_vendor_and_probed_ssids(mac: str, fingerprint: Fingerprint | None,
                                                              probed_ssids: set[str], lines: list[str]):
    app = _DemoApp([])
    async with app.run_test() as pilot:
        await app.push_screen(FingerprintModal(mac, fingerprint, probed_ssids, offset=(1, 1)))
        await pilot.pause()
        assert [str(label.visual) for label in app.screen.query(Label)] == lines


def test_detail_popup_dismisses_on_backdrop_click_not_inner_content():
    popup = FingerprintModal(_MAC, _RING, offset=(1, 1))
    popup.dismiss = Mock()
    popup.on_click(_click(popup))                  # the transparent backdrop itself
    popup.dismiss.assert_called_once()
    popup.dismiss.reset_mock()
    popup.on_click(_click(Label("inside the box")))  # some inner widget
    popup.dismiss.assert_not_called()
