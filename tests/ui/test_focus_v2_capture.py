"""Logic-only tests for FocusViewV2 state derivations."""

import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from wifit3.persist.save import SaveResult
from wifit3.persist.vault import Vault
from tests.wlan.mocks import build_ap, mock_array
from wifit3.ui import focus_model as fm
from wifit3.campaigns.pmkid import PmkidHarvestAttack
from wifit3.campaigns.deauth import DeauthCampaign
from wifit3.campaigns.eviltwin import EvilTwinCampaign
from wifit3.campaigns.wep import WepCampaign
from wifit3.campaigns.campaign import Campaign
from wifit3.campaigns.pbc import WpsPbcCampaign
from wifit3.campaigns.pin import WpsCampaign
from wifit3.models import AccessPoint
from wifit3.ui.screens.focus_v2.screen import FocusViewV2, _save_line
from wifit3.watchers.ap_watcher import ChannelSwitchAnnounced, HandshakeCaptured


def test_recovered_wps_psk_shows_in_status():
    """After a WPS PBC/PIN win the recovered PSK lives on the AP; the status headline
    shows a terminal banner instead of decaying back to 'Listening'."""
    ap = build_ap()
    array = mock_array(cards=1)
    ap.wps_pbc_psk = "hunter2"  # as set by a successful PBC capture

    # We pass None for vault as it's unused in this branch of status_headlines
    lines = fm.status_headlines(ap, array, vault=Vault())
    status_text = "".join(lines)
    assert "PSK: hunter2" in status_text


def test_finish_wps_preserves_empty_pin():
    ap = AccessPoint(bssid="aa:bb:cc:dd:ee:ff", ssid="TestNet")
    vault = Vault()
    host = SimpleNamespace(app=SimpleNamespace(vault=vault), _log=MagicMock())
    camp = SimpleNamespace(
        ap=ap,
        bssid=ap.bssid,
        state=SimpleNamespace(found_pin="", found_psk="hunter2"),
    )

    FocusViewV2._finish_wps(host, camp)

    assert ap.wps_pin == ""
    assert vault.persisted(ap.bssid)[0].pin == ""


def test_pmf_required_disables_deauth():
    """A PMF-Required AP refuses unauthenticated deauth."""
    ap = build_ap()
    ap.pmf_required = True
    ap.pmf_capable = True            # a valid PMF-Required AP is MFPC=1 and MFPR=1

    # DeauthCampaign block reason should be non-empty (truthy) when blocked
    array = mock_array(cards=1)
    array.members[0].current_channel = ap.channel
    blocked = fm.deauth_blocked(ap, array)
    assert blocked is True, "PMF Required AP should block deauth"


def test_campaign_visibility_for_wpa2():
    """The attack buttons are encryption-conditional. For a WPA2 AP (no WPS, not WPA3): 
    PMKID + Deauth + EvilTwin apply. The rest hide."""
    ap = build_ap(encryption="WPA2")
    ap.wpa3 = False
    ap.wps = False

    # These should be visible
    assert PmkidHarvestAttack.visible(ap) is True
    assert DeauthCampaign.visible(ap) is True
    assert EvilTwinCampaign.visible(ap) is True

    # These should be hidden
    assert WepCampaign.visible(ap) is False
    assert WpsCampaign.visible(ap) is False


def test_save_line_joins_natively_instead_of_gluing_a_slash(monkeypatch):
    """The line used to be f'{captures_dir}/{name}', which mixed separators once the
    save directory was absolute."""
    from wifit3.persist.config import Config

    result = SaveResult(path=Path("ignored/AP_30-85-a9-a9-a9-a9_1700000000_pmkid.hc22000"),
                        was_new=True)

    monkeypatch.setattr(Config, "captures_dir", str(Path("/tmp/loot").resolve()))
    line = _save_line(result)
    assert "/" not in line.replace("[dim]", "").replace("[/dim]", "") or os.sep == "/"
    assert str(Path(Config.captures_dir)) in line

    monkeypatch.setattr(Config, "captures_dir", "captures")
    assert f"captures{os.sep}AP" in _save_line(result)


@pytest.mark.parametrize("filename, shown", [
    ("Coffee_Shop_Guest_30-85-a9-a9-a9-a9.hc22000", "Coffe…30-85-a9-a9-a9-a9.hc22000"),
    ("Coffee_Shop_Guest_30-85-a9-a9-a9-a9_1700000000_wps_pin.txt", "Coffe…30-85-a9-a9-a9-a9…wps_pin.txt"),
    ("AP_30-85-a9-a9-a9-a9.hc22000", "AP…30-85-a9-a9-a9-a9.hc22000"),
])
def test_save_line_cuts_the_ssid_and_the_timestamp(filename: str, shown: str):
    line = _save_line(SaveResult(path=Path(filename), was_new=True))
    assert line.endswith(f"{os.sep}{shown}[/dim]")


async def test_retarget_clears_the_previous_targets_pbc_stop_and_retry_wait():
    host = SimpleNamespace(
        app=SimpleNamespace(target_ap=None),
        _controls=SimpleNamespace(current=None, stop=MagicMock()),
        _stop_probe=MagicMock(),
        _pbc_user_stopped=True,
        _pbc_retry_after=1e12,
    )

    await FocusViewV2._enter_target(host)

    assert host._pbc_user_stopped is False
    assert host._pbc_retry_after == 0.0


def test_a_pbc_window_on_the_target_stops_the_running_non_pbc_campaign():
    host = MagicMock()
    deauth = MagicMock(stopped=False, idle_label="AutoDeauth")
    deauth.check_auto_stop.return_value = False
    host._controls.current = deauth
    host._controls.reap.return_value = None
    host._target_wants_pbc.return_value = True

    FocusViewV2._tick(host)

    host._controls.request_stop.assert_called_once()


def test_a_pbc_window_on_the_target_leaves_a_finished_unreaped_pbc_campaign_alone():
    host = MagicMock()
    pbc = MagicMock(spec=WpsPbcCampaign, stopped=False, done=True)
    pbc.check_auto_stop.return_value = False
    host._controls.current = pbc
    host._controls.reap.return_value = None
    host._pbc_busy.return_value = False
    host._target_wants_pbc.return_value = True

    FocusViewV2._tick(host)

    host._controls.request_stop.assert_not_called()


_SWITCH = ChannelSwitchAnnounced(bssid="aa:bb:cc:dd:ee:01", ssid="X", channel=6, new_channel=1, count=5)


def test_focus_follows_the_targets_channel_switch():
    host = MagicMock()

    FocusViewV2._on_channel_switch_announced(host, _SWITCH)

    host._tune_array_to.assert_called_once_with(host.app.array, 1)
    host.run_worker.assert_called_once()
    host.notify.assert_called_once()


def test_focus_follows_a_channel_switch_while_pmkid_runs():
    host = MagicMock()
    Campaign.active = MagicMock(spec=PmkidHarvestAttack)

    FocusViewV2._on_channel_switch_announced(host, _SWITCH)

    host._tune_array_to.assert_called_once_with(host.app.array, 1)


@pytest.mark.parametrize("campaign_type", [EvilTwinCampaign, DeauthCampaign])
def test_focus_ignores_a_channel_switch_while_a_csa_spoofing_campaign_runs(campaign_type):
    host = MagicMock()
    Campaign.active = MagicMock(spec=campaign_type)

    FocusViewV2._on_channel_switch_announced(host, _SWITCH)

    host.run_worker.assert_not_called()
    host.notify.assert_not_called()


@pytest.mark.parametrize("bssid, expected_calls", [("aa:bb:cc:dd:ee:01", 1), ("aa:bb:cc:dd:ee:02", 0)])
def test_a_captured_handshake_marks_its_client_only_on_the_focused_ap(bssid, expected_calls):
    host = MagicMock()
    host._target_ap = SimpleNamespace(bssid="aa:bb:cc:dd:ee:01")
    captured = HandshakeCaptured(bssid=bssid, ssid="X", channel=6, client_mac="02:00:00:00:00:01",
                                 messages_label="M1+M2", authorized=False)

    FocusViewV2.on_wifite_app_ap_event_detected(host, SimpleNamespace(event=captured))

    assert host.query_one.return_value.add_handshake_mac.call_count == expected_calls


async def test_returning_to_the_same_target_marks_handshakes_captured_meanwhile():
    target = SimpleNamespace(handshakes={"02:00:00:00:00:01": SimpleNamespace(is_complete=True),
                                         "02:00:00:00:00:02": SimpleNamespace(is_complete=False)})
    host = MagicMock()
    host._target_ap = host.app.target_ap = target

    await FocusViewV2.on_screen_resume(host)

    host.query_one.return_value.set_handshake_macs.assert_called_once_with({"02:00:00:00:00:01"})
