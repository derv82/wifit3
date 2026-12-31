"""TX-device picker: the pure row-state logic (disabled / warn / current) and the mounted widget's
open + select + pin flow. No hardware: real WlanInterfaces around mocked drivers."""
from textual.app import App

from wifit3.chips.driver import FakeMacSupport
from wifit3.chips.products import ALFA, Netgear
from wifit3.ui.screens.focus_v2.tx_picker import TxDevicePicker, build_rows
from tests.wlan_interface import wlan_interface


def _row_for(rows, iface):
    return next(r for r in rows if r.iface is iface)


# --- build_rows: disabled / warn / current ----------------------------------

def test_build_rows_disables_cards_that_cant_reach_the_band():
    two4 = wlan_interface("AR9271", products=(ALFA.AWUS036NHA,), supported_channels=[1, 6, 11], fake_mac=FakeMacSupport.SPOOFABLE)
    five = wlan_interface("MT7925AU", products=(Netgear.A9000,), supported_channels=[36, 44], fake_mac=FakeMacSupport.SPOOFABLE)
    rows = build_rows([two4, five], 44, five)          # target on ch44 (5 GHz)
    assert _row_for(rows, two4).disabled and not _row_for(rows, five).disabled
    assert "2.4 GHz" in _row_for(rows, two4).prompt.plain    # band tag says why it's out
    assert _row_for(rows, five).current and "✓" in _row_for(rows, five).prompt.plain


def test_build_rows_warns_a_less_capable_peer():
    strong = wlan_interface("MT7612U", products=(ALFA.AWUS036ACM,), supported_channels=[1, 6, 11], fake_mac=FakeMacSupport.SPOOFABLE)
    weak = wlan_interface("AR9271", supported_channels=[1, 6, 11], fake_mac=FakeMacSupport.NONE)
    rows = build_rows([strong, weak], 6, strong)
    assert _row_for(rows, strong).current and not _row_for(rows, strong).disabled
    assert _row_for(rows, weak).prompt.plain.startswith("! ")    # a SPOOFABLE peer exists
    assert not _row_for(rows, strong).prompt.plain.startswith("! ")


def test_build_rows_a_disabled_card_is_never_warned():
    # weak AND out-of-band: disabled wins, no ⚠ (the band mismatch is the salient reason).
    strong = wlan_interface("MT7612U", products=(ALFA.AWUS036ACM,), supported_channels=[36, 44], fake_mac=FakeMacSupport.SPOOFABLE)
    weak2g = wlan_interface("AR9271", supported_channels=[1, 6, 11], fake_mac=FakeMacSupport.NONE)
    rows = build_rows([strong, weak2g], 44, strong)
    weak_row = next(r for r in rows if r.iface is weak2g)
    assert weak_row.disabled and not weak_row.prompt.plain.startswith("! ")


def test_build_rows_no_target_disables_nothing():
    a = wlan_interface("MT7612U", products=(ALFA.AWUS036ACM,), supported_channels=[1, 6, 11], fake_mac=FakeMacSupport.SPOOFABLE)
    b = wlan_interface("MT7925AU", products=(Netgear.A9000,), supported_channels=[36, 44], fake_mac=FakeMacSupport.SPOOFABLE)
    rows = build_rows([a, b], None, a)
    assert not any(r.disabled for r in rows)


# --- mounted widget: single vs multi, open + select -------------------------

async def test_picker_single_card_is_a_plain_label():
    solo = wlan_interface("MT7612U", products=(ALFA.AWUS036ACM,), supported_channels=[1, 6, 11], fake_mac=FakeMacSupport.SPOOFABLE)

    class _Host(App):
        def compose(self):
            yield TxDevicePicker(id="p")

    async with _Host().run_test(size=(80, 24)) as pilot:
        p = pilot.app.query_one(TxDevicePicker)
        p.sync([solo], 6, solo, locked=False)
        await pilot.pause(0)
        assert p._text.plain == "ALFA AWUS036ACM"     # no caret
        assert p.can_focus is False             # nothing to open


async def test_picker_locked_during_campaign_wont_open():
    a = wlan_interface("MT7612U", products=(ALFA.AWUS036ACM,), supported_channels=[1, 6, 11], fake_mac=FakeMacSupport.SPOOFABLE)
    b = wlan_interface("AR9271", supported_channels=[1, 6, 11], fake_mac=FakeMacSupport.SPOOFABLE)

    class _Host(App):
        def compose(self):
            yield TxDevicePicker(id="p")

    async with _Host().run_test(size=(80, 24)) as pilot:
        p = pilot.app.query_one(TxDevicePicker)
        p.sync([a, b], 6, a, locked=True)
        await pilot.pause(0)
        assert p.can_focus is False and not p._text.plain.endswith("▼")
        p.action_open()
        await pilot.pause(0)
        assert p.query_one("#tx-overlay").display is False
