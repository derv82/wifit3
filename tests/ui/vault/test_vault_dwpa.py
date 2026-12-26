"""The Vault item pane's DWPA button, and the keys a Retrieve saves."""
from textual import events
from textual.app import ComposeResult
from textual.screen import Screen

from wifit3.persist.pcap import write_pcap
from wifit3.ui.app import WifiteApp
from wifit3.ui.screens.vault.item import VaultItemView, _ApStatePanel
from wifit3.ui.vault.modals.dwpa import DwpaConfigModal
from wifit3.vault.tools.dwpa_api import PotfileEntry, parse_potfile
from tests.persist.test_pcap import _BSSID, _SSID, _beacon, _m1_m2
from tests.ui.wait_until import wait_until

_EAPOL_LINE = ("WPA*02*" + "0" * 32 + "*aabbccddeeff*112233445566*5465737431*" + "a" * 64 + "*"
               + "00" * 99 + "*02\n")


class _VaultApp(WifiteApp):
    """WifiteApp without its splash or device watch; records each notification."""

    def __init__(self) -> None:
        super().__init__()
        self.notified: list[str] = []

    def on_mount(self, event: events.Mount) -> None:
        event.prevent_default()

    def notify(self, message, *args, **kwargs) -> None:
        self.notified.append(str(message))
        super().notify(message, *args, **kwargs)


class _ItemViewScreen(Screen):
    def compose(self) -> ComposeResult:
        yield VaultItemView()


async def _open_item_view(app, pilot, bssid: str) -> VaultItemView:
    """Show ``bssid`` in a VaultItemView alone, without the drawer's AP table, tabs and footer."""
    screen = _ItemViewScreen()
    await app.push_screen(screen)
    item = screen.query_one(VaultItemView)
    item.load(bssid, app.vault.ssid(bssid))
    await wait_until(pilot, lambda: bool(item.query_children(_ApStatePanel)))
    await pilot.pause(0)
    return item


def _write_handshake_pcap(tmp_path) -> None:
    """A HomeNet pcap holding one crackable M1+M2."""
    write_pcap(tmp_path / f"{_SSID}_{_BSSID.replace(':', '-')}_1000_handshake.pcap",
               [(_beacon(), 1000.0), *_m1_m2(1, 1000.0)])


async def test_the_dwpa_button_opens_the_modal_for_the_highlighted_handshake(tmp_path, mocker):
    _write_handshake_pcap(tmp_path)
    app = _VaultApp()
    async with app.run_test() as pilot:
        item = await _open_item_view(app, pilot, _BSSID)
        push = mocker.patch.object(app, "push_screen")
        panel = item.query_one(_ApStatePanel)

        panel._dwpa_button.press()
        await pilot.pause(0)

        modal = push.call_args.args[0]
        assert isinstance(modal, DwpaConfigModal)
        assert modal.handshake is panel._handshake_list.highlighted_handshake()
        assert (modal.bssid, modal.ssid) == (_BSSID, _SSID)


async def test_a_dwpa_upload_is_confirmed_when_the_modal_closes(tmp_path, mocker):
    _write_handshake_pcap(tmp_path)
    app = _VaultApp()
    async with app.run_test() as pilot:
        item = await _open_item_view(app, pilot, _BSSID)
        mocker.patch.object(app, "push_screen", side_effect=lambda modal, callback: callback(True))

        item.query_one(_ApStatePanel)._dwpa_button.press()
        await pilot.pause(0)

        assert "Uploaded the handshake to DWPA" in app.notified


async def test_dwpa_retrieved_keys_are_saved_as_the_aps_wpa_psk(tmp_path):
    (tmp_path / "HomeNet_aa-bb-cc-dd-ee-ff.hc22000").write_text(_EAPOL_LINE, encoding="utf-8")
    app = _VaultApp()
    async with app.run_test() as pilot:
        item = await _open_item_view(app, pilot, "aa:bb:cc:dd:ee:ff")
        panel = item.query_one(_ApStatePanel)
        network = PotfileEntry("aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66", "HomeNet", "88888888")

        panel._store_dwpa_keys([network])
        assert app.notified[-1] == "Retrieved 1 new key from DWPA"
        assert "88888888" in [key.value for key in app.vault.ap_state("aa:bb:cc:dd:ee:ff").keys]
        assert list(tmp_path.glob("HomeNet_aa-bb-cc-dd-ee-ff_*_wpa_psk.txt"))
        panel._store_dwpa_keys([network])
        assert app.notified[-1] == "1 key already in Vault"

        other = PotfileEntry("02:00:00:00:00:02", "02:00:00:00:00:03", "Elsewhere", "hunter22")
        panel._store_dwpa_keys([other])
        assert app.notified[-1] == "No DWPA keys for the Vault's APs"
        assert app.vault.persisted("02:00:00:00:00:02") == []


async def test_a_dwpa_key_for_an_ssid_with_a_colon_is_split_on_the_aps_ssid(tmp_path):
    (tmp_path / "My_Net_aa-bb-cc-dd-ee-ff.hc22000").write_text(
        _EAPOL_LINE.replace("5465737431", "My:Net".encode().hex()), encoding="utf-8")
    app = _VaultApp()
    async with app.run_test() as pilot:
        item = await _open_item_view(app, pilot, "aa:bb:cc:dd:ee:ff")

        item.query_one(_ApStatePanel)._store_dwpa_keys(
            parse_potfile("aabbccddeeff:112233445566:My:Net:password1"))

        assert [key.value for key in app.vault.ap_state("aa:bb:cc:dd:ee:ff").keys] == ["password1"]
