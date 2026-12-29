"""Tests for the shared Focus view-model (``ui.focus_model``).

Most exercise the campaign-value derivations directly with light stubs (no
Textual): the headline + status markup are pure functions that read the active
campaign off ``Campaign.active``. The button-matrix cases drive the real
``FocusViewV2.refresh_buttons`` against a headless screen, since button assembly
moved onto the screen (there is no ``derive_buttons`` any more)."""
import time
import types
from pathlib import Path

from unittest.mock import MagicMock

import pytest
import pytest_asyncio
from textual.app import App
from textual.widgets import Button, Label

from wifit3.campaigns.campaign import Campaign
from wifit3.campaigns.deauth import DeauthCampaign
from wifit3.campaigns.eviltwin import EvilTwinCampaign
from wifit3.campaigns.pbc import WpsPbcCampaign
from wifit3.campaigns.pin import WpsCampaign
from wifit3.campaigns.pmkid import PmkidHarvestAttack
from wifit3.campaigns.verify.psk import VerifyPskCampaign
from wifit3.campaigns.wep import WepCampaign
from wifit3.chips.driver import FakeMacSupport
from wifit3.crack.wep import CRACK_READY_THRESHOLD
from wifit3.dot11.eap import EAP_TYPE_IDENTITY, EAP_TYPE_PEAP
from wifit3.models import AccessPoint, CaptureType, Handshake, HandshakeMessage, IdKey, IdSource, PersistedCapture
from wifit3.persist.ap_state import Key
from wifit3.dot11.ie import SaePwe
from wifit3.dot11.sae import SaeCommitStatus
from wifit3.ui import focus_model as fm
from tests.wlan.mocks import build_ap, mock_array
from wifit3.ui.screens.focus_v2 import FocusViewV2
from wifit3.persist.config import Config
from wifit3.persist.vault import Vault
from wifit3.wlan.array import WlanArray
from wifit3.crack import wpa_psk
from wifit3.dot11.wpa import derive_pmk
from wifit3.ui.colors import PASSWORD_MISMATCH_COLOR
from tests.hashline_dates import write_hashline_dates
from tests.wlan_interface import wlan_interface


@pytest.fixture(autouse=True)
def _reset_active():
    """campaign_blocked/refresh_buttons/derive_headline read Campaign.active: reset per test."""
    Campaign.active = None
    yield
    Campaign.active = None


def _running(key, **extra):
    """A stand-in for the active campaign (only .key + any extra attrs are read)."""
    return types.SimpleNamespace(key=key, **extra)


# ----- fake active campaigns: real subclasses so derive_headline / card_dynamic's
# isinstance() checks fire, but with only the attributes those readers touch. -----


class _FakeWep(WepCampaign):
    def __init__(self, *, chop=False, cracker_samples=0, replay_state=None, recovered_key=None, target=None,
                 stopped=False):
        self.stopped = stopped
        self.chop = types.SimpleNamespace(is_active=chop)
        self.cracker = types.SimpleNamespace(sample_count=cracker_samples)
        self.replay = types.SimpleNamespace(state=replay_state)
        self.recovered_key = recovered_key
        self.ap = target or _wep_ap()

class _FakeWps(WpsCampaign):
    def __init__(self, *, found_pin=None, target=None):
        self.stopped = False
        self.state = types.SimpleNamespace(found_pin=found_pin)
        self.ap = target or _wpa_ap()

class _FakeDeauth(DeauthCampaign):
    def __init__(self, *, target=None):
        self.ap = target or _wpa_ap()
        self.stopped = False

class _FakeEvilTwin(EvilTwinCampaign):
    def __init__(self, *, captured=False, twin_channel=1, fakeap=None, target=None):
        self.stopped = False
        self.captured = captured
        self.twin_channel = twin_channel
        self.fakeap = fakeap
        self.ap = target or _rsn_ap()

class _FakePmkid(PmkidHarvestAttack):
    def __init__(self, *, target=None):
        self.ap = target or _wpa_ap()
        self.stopped = False
        self.source_mac = b"\x00\x11\x22\x33\x44\x55"
        self.fail_reason = None
        self.pmkid = None

class _FakePbc(WpsPbcCampaign):
    def __init__(self, *, target=None):
        self.ap = target or _wpa_ap()
        self.stopped = False


def _headline(ap):
    """Real Vault (over the tmp captures dir) fed to derive_headline."""
    return fm.status_headlines(ap, None, Vault())


def _seed_wep(d, bssid_dashed, ssid="Net", epoch=1700000000, key_hex="6162636465"):
    (d / f"{ssid}_{bssid_dashed}_{epoch}_wep_key.txt").write_text(
        f"SSID: {ssid}\nBSSID: x\nWEP key (hex):   {key_hex}\n", encoding="utf-8")


def _wep_ap(*, wep_key=None, unique_ivs=0):
    return types.SimpleNamespace(
        encryption="WEP", wep_key=wep_key,
        wep=types.SimpleNamespace(unique_ivs=unique_ivs),
        handshakes={}, wpa3=False, transition_mode=False, bssid="aa:bb:cc:dd:ee:ff",
        akm_suites=[], chipset=None,
    )


def _wpa_ap(*, wps_pbc_psk=None):
    return types.SimpleNamespace(
        encryption="WPA2", wep_key=None, wep=None, handshakes={},
        wpa3=False, transition_mode=False, bssid="aa:bb:cc:dd:ee:ff",
        wps_pbc_psk=wps_pbc_psk, wps_pin_psk=None, akm_suites=[], chipset=None,
    )


def test_headline_persisted_wep_idle_shows_recovered(tmp_path):
    """A prior-session WEP key on disk, no campaign → the recovered-key banner."""
    _seed_wep(tmp_path, "aa-bb-cc-dd-ee-ff")
    h = _headline(_wep_ap())
    assert 'WEP key: 6162636465 = "abcde"' in h[0]


def test_headline_active_campaign_outranks_recovered_key():
    """Re-running Replay on an already-cracked AP must show LIVE progress (with
    the IV count), not the frozen 'recovered' banner: an active attack is the
    dominant activity."""
    ap = _wep_ap(unique_ivs=1234)
    Campaign.active = _FakeWep(replay_state="replaying", target=ap)
    h = _headline(ap)
    joined = " ".join(h)
    assert "Replaying" in h[0]
    assert "recovered" not in joined.lower()
    assert "1,234" in joined


def _pmkid_ap(pmkid_akm):
    hs = Handshake(bssid="aa:bb:cc:dd:ee:01", client_mac="11:22:33:44:55:66",
                   pmkid=bytes(16), pmkid_akm=pmkid_akm, beacon_frame=b"x")
    ap = build_ap(encryption="WPA2", bssid="aa:bb:cc:dd:ee:ff", wpa3=False)
    ap.transition_mode = False
    ap.handshakes={"11:22:33:44:55:66": hs}
    return ap


def test_headline_sae_pmkid_is_not_a_captured_win():
    """A WPA3/SAE PMKID lands on the handshake but save_pmkid withholds it, so the
    headline must NOT claim 'Captured … saved' (the false-save bug)."""
    joined = " ".join(_headline(_pmkid_ap(pmkid_akm=8)))
    assert "Captured" not in joined and "PMKID ×" not in joined
    assert "saved to captures/" not in joined


def test_headline_psk_pmkid_is_a_captured_win():
    joined = " ".join(_headline(_pmkid_ap(pmkid_akm=2)))
    assert "Captured" in joined and "PMKID ×1" in joined


def test_headline_names_wpa3_enterprise_without_calling_it_sae():
    ap = build_ap(encryption="WPA3", bssid="aa:bb:cc:dd:ee:ff", wpa3=True)
    ap.akms = ["EAP-SHA256"]
    ap.akm_suites = [5]
    headline = " ".join(_headline(ap))
    assert "WPA3/Enterprise" in headline
    assert "SAE" not in headline
    assert "transition" not in headline


def test_headline_names_wpa3_sae_before_generic_unsupported_state():
    ap = build_ap(
        encryption="WPA3", wpa3=True, transition_mode=False,
        akms=["SAE"], akm_suites=[8],
    )
    headline = " ".join(_headline(ap))
    assert "WPA3/SAE" in headline
    assert "Not yet supported" not in headline


def test_headline_wpa2_enterprise_does_not_promise_a_psk_capture():
    ap = build_ap(encryption="WPA2", akms=["EAP"], akm_suites=[1])
    headline = " ".join(_headline(ap))
    assert "WPA2/Enterprise" in headline
    assert "Listening for handshake" not in headline
    assert "PMKID" not in headline


def test_headline_wpa1_enterprise_says_wpa_not_wpa2():
    ap = build_ap(encryption="WPA-EAP-TKIP", akms=["EAP"], akm_suites=[1], rsn_valid=False)
    headline = " ".join(_headline(ap))
    assert "WPA/Enterprise" in headline and "WPA2" not in headline
    assert "Listening for handshake" not in headline


def test_status_footer_wpa1_has_no_pmf():
    ap = build_ap(encryption="WPA-PSK-TKIP", akms=["PSK"], akm_suites=[2], rsn_valid=False,
                  pairwise_cipher="TKIP")
    lines = fm.status_under_dash(ap, None, 0)
    assert lines == ["[dim]Encryption:[/dim] [red]WPA[/red] [dim](PSK·TKIP)[/dim]"]


def test_wpa1_psk_shows_deauth_but_not_pmkid_and_disables_eviltwin():
    ap = build_ap(encryption="WPA-PSK-TKIP", akms=["PSK"], akm_suites=[2], rsn_valid=False)
    assert DeauthCampaign.visible(ap) is True
    assert PmkidHarvestAttack.visible(ap) is False
    assert EvilTwinCampaign.visible(ap) is True
    assert EvilTwinCampaign.ineligible_reason(ap) == "Needs a WPA2/WPA3 network"


def test_enterprise_headline_ignores_a_stale_known_psk():
    """A PSK AP reconfigured to Enterprise must show Enterprise, not a stale saved PSK
    (eap_only is checked before the known-PSK / captured-handshake branches)."""
    class _VaultWithStalePSK:
        def persisted(self, bssid):
            return []

        def known_psk(self, ap):
            return "stale-passphrase"

    ap = build_ap(encryption="WPA2", akms=["EAP"], akm_suites=[1])
    joined = " ".join(fm.status_headlines(ap, None, _VaultWithStalePSK()))
    assert "WPA2/Enterprise" in joined
    assert "stale-passphrase" not in joined and "PSK:" not in joined


def test_headline_enterprise_transition_does_not_promise_a_psk_capture():
    ap = build_ap(
        encryption="WPA2/WPA3-EAP+EAP-SHA256-CCMP", wpa3=True, transition_mode=True,
        akms=["EAP", "EAP-SHA256"], akm_suites=[1, 5],
    )
    headline = " ".join(_headline(ap))
    assert "WPA3/Enterprise transition" in headline
    assert "Listening for handshake" not in headline


def test_headline_enterprise_partial_eapol_does_not_ask_for_deauth():
    hs = Handshake(bssid="aa:bb:cc:dd:ee:ff", client_mac="11:22:33:44:55:66",
                   akm_offered=[1])
    hs.add_message(HandshakeMessage(
        raw=b"m1", msg_num=1, replay_hex="0000000000000001", nonce=b"\x11" * 32,
        mic=bytes(16), eapol_payload=bytes(99), akm=1,
    ))
    ap = build_ap(encryption="WPA2", akms=["EAP"], akm_suites=[1])
    ap.handshakes = {"11:22:33:44:55:66": hs}
    joined = " ".join(_headline(ap))
    assert "WPA2/Enterprise" in joined
    assert "deauth" not in joined.lower()


def test_status_footer_names_observed_eap_method():
    ap = build_ap(akms=["EAP"], akm_suites=[1], pmf_capable=True, pmf_required=True)
    ap.observed_eap_methods.update({EAP_TYPE_IDENTITY, EAP_TYPE_PEAP})
    lines = fm.status_under_dash(ap, None, 0)
    assert "PEAP" in lines[1]
    assert "Identity" not in lines[1]


def test_status_footer_hides_eap_when_only_identity_was_seen():
    ap = build_ap(akms=["PSK"], akm_suites=[2])     # a WPS exchange starts with an EAP Identity
    ap.observed_eap_methods.add(EAP_TYPE_IDENTITY)
    assert "EAP:" not in " ".join(fm.status_under_dash(ap, None, 0))


def test_headline_chop_and_crack_states():
    ap = _wep_ap()
    Campaign.active = _FakeWep(chop=True)
    chop = _headline(ap)
    assert "ChopChop" in chop[0]
    Campaign.active = _FakeWep(cracker_samples=CRACK_READY_THRESHOLD)
    cracking = _headline(ap)
    assert "Cracking" in cracking[0]


def test_headline_cracking_names_the_concurrent_tx_action():
    """While cracking, the headline names BOTH the live TX action and the crack
    (replay/chop run concurrently and the action can change mid-crack)."""
    ap = _wep_ap()
    crk = CRACK_READY_THRESHOLD
    Campaign.active = _FakeWep(cracker_samples=crk, replay_state="replaying")
    replaying = _headline(ap)
    assert "Replaying ARP" in replaying[0] and "Cracking" in replaying[0]
    Campaign.active = _FakeWep(cracker_samples=crk, replay_state="waiting-arp")
    waiting = _headline(ap)
    assert "Waiting for a packet" in waiting[0] and "Cracking" in waiting[0]
    Campaign.active = _FakeWep(chop=True, cracker_samples=crk)
    chopping = _headline(ap)
    assert "Chopping a packet" in chopping[0] and "Cracking" in chopping[0]





def test_headline_recovered_wps_psk_shows_banner():
    """A recovered WPS PSK (PBC or PIN, after the campaign is torn down) shows a
    terminal banner instead of decaying back to 'Listening'."""
    h = _headline(_wpa_ap(wps_pbc_psk="hunter2"))
    assert "PSK: hunter2" in h[0]


def test_headline_listening_when_no_psk():
    h = _headline(_wpa_ap())
    assert "Listening for handshake" in h[0]


def test_headline_owe_is_not_a_crackable_capture():
    joined = " ".join(_headline(build_ap(encryption="OWE", akms=["OWE"], akm_suites=[18])))
    assert "Listening for handshake" not in joined
    assert "nothing to crack" in joined


@pytest.mark.parametrize("suites", [[20], [19]])
def test_headline_sha384_psk_is_not_a_crackable_capture(suites):
    joined = " ".join(_headline(build_ap(encryption="WPA2", akms=["PSK-SHA384"], akm_suites=suites)))
    assert "Listening for handshake" not in joined
    assert "Not yet supported" in joined


def test_headline_unsupported_akm_partial_handshake_is_not_capturing():
    hs = Handshake(bssid="aa:bb:cc:dd:ee:ff", client_mac="11:22:33:44:55:66",
                   beacon_frame=b"B", akm_offered=[20])
    for msg in (1, 2):
        hs.add_message(HandshakeMessage(
            raw=bytes([msg]), msg_num=msg, replay_hex="0000000000000005",
            nonce=bytes([msg]) * 32, mic=b"\x11" * 16,
            eapol_payload=bytes(120), akm=20))
    ap = build_ap(encryption="WPA2", akms=["PSK-SHA384"], akm_suites=[20])
    ap.handshakes = {"11:22:33:44:55:66": hs}
    joined = " ".join(_headline(ap))
    assert "Capturing handshake" not in joined and "deauth" not in joined.lower()
    assert "Not yet supported" in joined


def _write_saved_psk(kind: str, psk: str) -> None:
    """A saved ``wpa_psk`` (cracked) or ``wps_pbc`` (from the AP) file for build_ap's AP."""
    (Path(Config.captures_dir) / f"TESTNET_aa-bb-cc-dd-ee-01_1700000000_{kind}.txt").write_text(
        f"SSID: TESTNET\nBSSID: aa:bb:cc:dd:ee:01\nPSK: {psk}\n", encoding="utf-8")


def test_headline_unsupported_akm_with_saved_psk_shows_psk_without_listening():
    _write_saved_psk("wpa_psk", "sha384-pass")
    ap = build_ap(encryption="WPA2", akms=["PSK-SHA384"], akm_suites=[20])
    joined = " ".join(fm.status_headlines(ap, None, Vault()))
    assert "PSK: sha384-pass" in joined
    assert "Listening for handshake" not in joined
    assert "Not yet supported" in joined


def test_a_psk_the_ap_gave_up_is_a_green_tick():
    _write_saved_psk("wps_pbc", "from-the-ap")
    assert fm.status_headlines(build_ap(akms=["PSK"], akm_suites=[2]), None, Vault())[0] == (
        "[black bold on #00ff00] ✓ PSK: from-the-ap [/black bold on #00ff00]")


def test_a_psk_nothing_confirms_reads_not_verified():
    _write_saved_psk("wpa_psk", "cracked")
    headline = fm.status_headlines(build_ap(akms=["PSK"], akm_suites=[2]), None, Vault())[0]
    assert "✓" not in headline and "PSK: cracked" in headline and "NOT VERIFIED" in headline


def test_a_psk_a_newer_capture_refutes_reads_stale_in_orange():
    _write_saved_psk("wps_pbc", "old-pass")
    pmkid = wpa_psk.pmkid(derive_pmk("new-pass", b"TESTNET"), bytes.fromhex("aabbccddee01"),
                          bytes.fromhex("021122334455"))
    line = f"WPA*01*{pmkid.hex()}*aabbccddee01*021122334455*{b'TESTNET'.hex()}***"
    (Path(Config.captures_dir) / "TESTNET_aa-bb-cc-dd-ee-01.hc22000").write_text(line + "\n", encoding="utf-8")
    write_hashline_dates("TESTNET", "aa:bb:cc:dd:ee:01", {line: 1700000500})

    headline = fm.status_headlines(build_ap(akms=["PSK"], akm_suites=[2]), None, Vault())[0]

    assert headline == ("[black bold on #ffaf00] PSK: old-pass [/black bold on #ffaf00] "
                        f"[bold {PASSWORD_MISMATCH_COLOR}]STALE PASSWORD[/]")


def test_headline_live_pbc_outranks_listening():
    Campaign.active = _FakePbc()
    h = _headline(_wpa_ap())
    assert "PushButton" in h[0] and "capturing" in h[0].lower()


def test_headline_wps_pin_found_while_held_then_psk_after_teardown():
    # Campaign still held with a found PIN → cracked banner.
    Campaign.active = _FakeWps(found_pin="12345670")
    held = _headline(_wpa_ap())
    assert "WPS PIN cracked" in held[0]
    # After teardown the PSK lives on the AP → recovered banner (not Listening).
    Campaign.active = None
    after = _headline(_wpa_ap(wps_pbc_psk="hunter2"))
    assert "PSK: hunter2" in after[0]


def _iface_with_usable(n):
    return types.SimpleNamespace(
        wep_store=types.SimpleNamespace(crack_sample_count=lambda bssid: n))


def test_wep_status_lines_idle_is_one_line_usable_only():
    """No campaign → a single usable-IVs line (red at 0), no fake-auth line."""
    ap = types.SimpleNamespace(bssid="aa:bb:cc:dd:ee:ff")
    lines = fm.wep_status_lines(ap, _iface_with_usable(0), None, 0)
    assert len(lines) == 1
    assert "Usable IVs:" in lines[0] and "[red]0[/red]" in lines[0]


def test_wep_status_lines_campaign_splits_fakeauth_and_ivs():
    """A running campaign → two separate lines (fake-auth, then usable IVs) so
    neither scrunches on a narrow terminal."""
    ap = types.SimpleNamespace(bssid="aa:bb:cc:dd:ee:ff")
    camp = types.SimpleNamespace(fake_auth=types.SimpleNamespace(
        state="associated", next_reauth_at=0, fail_reason=None))
    lines = fm.wep_status_lines(ap, _iface_with_usable(1234), camp, 0)
    assert len(lines) == 2
    assert "Fake-Auth:" in lines[0] and "Associated" in lines[0]
    assert "[cyan]1,234[/cyan]" in lines[1] and "Usable IVs:" in lines[1]


def test_wep_status_lines_drops_threshold_once_crossed():
    """/10k tags the goal while below it; once crossed the denominator is
    meaningless, so it's dropped and only the climbing count shows."""
    ap = types.SimpleNamespace(bssid="aa:bb:cc:dd:ee:ff")
    assert "/10k" in fm.wep_status_lines(ap, _iface_with_usable(9999), None, 0)[-1]
    crossed = fm.wep_status_lines(ap, _iface_with_usable(13982), None, 0)[-1]
    assert "/10k" not in crossed and "13,982" in crossed


# RSN AKM suite numbers (00-0F-AC:N), parallel to the human-readable `akms`.
_AKM_NUM = {"PSK": 2, "PSK-SHA256": 6, "SAE": 8, "802.1X": 1, "EAP": 1, "FT-PSK": 4}


def _rsn_ap(*, encryption: str = "WPA2", akms: tuple[str, ...] = ("PSK",), wpa3: bool = False,
            transition_mode: bool = False, pmf_required: bool = False, pmf_capable: bool = False,
            akm_suites: list[int] | None = None, ssid: str | None = "EvilNet",
            last_beacon_frame: bytes | None = b"\x80\x00beacon",
            wps: bool = False, wps_locked: bool = False, wps_version: str = "1.0") -> AccessPoint:
    if akm_suites is None:
        akm_suites = [_AKM_NUM[a] for a in akms if a in _AKM_NUM]
    return AccessPoint(
        bssid="aa:bb:cc:dd:ee:ff", encryption=encryption, akms=list(akms), akm_suites=akm_suites,
        rsn_valid=True, pairwise_cipher="CCMP", ssid=ssid, last_beacon_frame=last_beacon_frame,
        wpa3=wpa3, transition_mode=transition_mode,
        pmf_required=pmf_required, pmf_capable=pmf_capable,
        wps=wps, wps_locked=wps_locked, wps_version=wps_version)


def test_pmf_status_markup_gradient():
    assert fm.pmf_status_markup(_rsn_ap(pmf_required=True, pmf_capable=True)) == "[red]Required[/red]"
    assert "dark_orange" in fm.pmf_status_markup(_rsn_ap(pmf_capable=True))
    assert fm.pmf_status_markup(_rsn_ap()) == "[dim]Disabled[/dim]"
    # MFPR without MFPC is malformed, shown distinctly rather than as "Required".
    assert fm.pmf_status_markup(_rsn_ap(pmf_required=True, pmf_capable=False)) == "[red]Invalid[/red]"


def test_status_footer_wpa_shows_encryption_and_pmf():
    lines = fm.status_under_dash(_rsn_ap(pmf_required=True, pmf_capable=True), None, 0)
    assert len(lines) == 2
    assert "Encryption:" in lines[0] and "WPA2" in lines[0]
    assert "PMF:" in lines[1] and "Required" in lines[1]
    assert "Protected Mgmt Frames" not in lines[1]      # abbreviated


def test_status_footer_shows_advertised_and_seen_sae_for_an_sae_ap():
    ap = _rsn_ap(encryption="WPA3", akms=("SAE",), wpa3=True, pmf_required=True, pmf_capable=True)
    assert "[dim]PWE:[/dim] H&P" in fm.status_under_dash(ap, None, 0)[2]
    ap.sae_pwe = SaePwe.BOTH
    ap.observed_sae_methods.update({SaeCommitStatus.HASH_TO_ELEMENT_PUBLIC_KEY,
                                    SaeCommitStatus.HUNT_AND_PECK})
    assert "[dim]PWE:[/dim] H&P+H2E [dim](seen H&P/H2E+PK)[/dim]" in fm.status_under_dash(ap, None, 0)[2]


def test_status_footer_has_no_sae_item_without_an_sae_akm():
    assert "PWE:" not in " ".join(fm.status_under_dash(_rsn_ap(), None, 0))


def test_status_footer_combines_pmf_and_wps():
    """WPS rejoins the footer (it was dropped in v2) on the same row as PMF."""
    lines = fm.status_under_dash(_rsn_ap(wps=True, wps_version="1.0"), None, 0)
    assert len(lines) == 2
    assert "PMF:" in lines[1] and "WPS:" in lines[1] and "1.0" in lines[1]


def test_router_identity_details_shows_source_provenance():
    ap = AccessPoint(bssid="02:00:00:00:00:01")
    ap.identity.set(IdSource.WSC_BEACON, IdKey.MANUFACTURER, "MikroTik")
    ap.identity.set(IdSource.WSC_BEACON, IdKey.MODEL_NAME, "hAP ac²")
    details = fm.router_identity_details(ap)
    assert details is not None
    assert "[bold]MikroTik hAP ac²[/bold]" in details
    assert "[dim]Model:[/dim] hAP ac² [dim](WSC Beacon)[/dim]" in details
    assert "[dim]Manuf:[/dim] MikroTik [dim](WSC Beacon)[/dim]" in details


def test_router_identity_details_can_show_m1_and_oui_separately():
    ap = AccessPoint(bssid="00:03:93:11:22:33")
    ap.identity.set(IdSource.WSC_M1, IdKey.MANUFACTURER, "Cisco")
    ap.identity.set(IdSource.WSC_M1, IdKey.MODEL_NAME, "AP-500")

    details = fm.router_identity_details(ap)
    assert details is not None
    assert "[bold]Cisco AP-500[/bold]" in details
    assert "[dim]Model:[/dim] AP-500 [dim](WSC M1)[/dim]" in details
    assert "[dim]Manuf:[/dim] Cisco [dim](WSC M1)[/dim]" in details
    assert "[dim]IEEE OUI:[/dim] Apple" in details


def test_router_identity_details_asus_wsc_beacon():
    ap = AccessPoint(bssid="02:00:00:00:00:01")
    ap.identity.set(IdSource.OUI, IdKey.MANUFACTURER, "ASUSTek COMPUTER")
    ap.identity.set(IdSource.WSC_BEACON, IdKey.MANUFACTURER, "ASUSTeK Computer Inc.")
    ap.identity.set(IdSource.WSC_BEACON, IdKey.MODEL_NAME, "Wi-Fi Protected Setup Router")
    ap.identity.set(IdSource.WSC_BEACON, IdKey.DEVICE_NAME, "RT-AC66U")

    assert fm.router_identity_details(ap) == "\n".join([
        "[bold]ASUS RT-AC66U[/bold]",
        "[dim]Model:[/dim] RT-AC66U [dim](WSC Beacon)[/dim]",
        "[dim]Manuf:[/dim] ASUS [dim](WSC Beacon)[/dim]",
        "[dim]IEEE OUI:[/dim] ASUS",
    ])


def test_router_identity_details_netgear_wsc_m1():
    ap = AccessPoint(bssid="02:00:00:00:00:01")
    ap.identity.set(IdSource.OUI, IdKey.MANUFACTURER, "Netgear")
    ap.identity.set(IdSource.WSC_M1, IdKey.MANUFACTURER, "Netgear")
    ap.identity.set(IdSource.WSC_M1, IdKey.MODEL_NAME, "Netgear")
    ap.identity.set(IdSource.WSC_M1, IdKey.DEVICE_NAME, "C3700-100NAS")

    assert fm.router_identity_details(ap) == "\n".join([
        "[bold]Netgear C3700-100NAS[/bold]",
        "[dim]Model:[/dim] C3700-100NAS [dim](WSC M1)[/dim]",
        "[dim]Manuf:[/dim] Netgear [dim](WSC M1)[/dim]",
        "[dim]IEEE OUI:[/dim] Netgear",
    ])


def test_router_identity_details_odm_wsc_beacon_with_branded_oui():
    ap = AccessPoint(bssid="02:00:00:00:00:01")
    ap.identity.set(IdSource.OUI, IdKey.MANUFACTURER, "Jensen Scandinavia AS")
    ap.identity.set(IdSource.WSC_BEACON, IdKey.MANUFACTURER, "Ralink Technology, Corp.")
    ap.identity.set(IdSource.WSC_BEACON, IdKey.MODEL_NAME, "Ralink Wireless Access Point")
    ap.identity.set(IdSource.WSC_BEACON, IdKey.DEVICE_NAME, "Jensen of Scandinavia Air:Link 5000AC")

    assert fm.router_identity_details(ap) == "\n".join([
        "[bold]Jensen of Scandinavia Air:Link 5000AC[/bold]",
        "[dim]Model:[/dim] Jensen of Scandinavia Air:Link 5000AC [dim](WSC Beacon)[/dim]",
        "[dim]Manuf:[/dim] Jensen [dim](IEEE OUI)[/dim]",
        "[dim]Chipset:[/dim] Ralink [dim](WSC)[/dim]",
    ])


def test_router_identity_details_includes_device_type():
    ap = AccessPoint(bssid="02:00:00:00:00:01")
    ap.identity.set(IdSource.WSC_M1, IdKey.MANUFACTURER, "HP")
    ap.identity.set(IdSource.WSC_M1, IdKey.MODEL_NAME, "OfficeJet Pro")
    ap.identity.set(IdSource.WSC_M1, IdKey.DEVICE_TYPE, "printer")

    details = fm.router_identity_details(ap)
    assert details == "\n".join([
        "[bold]HP OfficeJet Pro (printer)[/bold]",
        "[dim]Model:[/dim] OfficeJet Pro [dim](WSC M1)[/dim]",
        "[dim]Manuf:[/dim] HP [dim](WSC M1)[/dim]",
        "[dim]Device Type:[/dim] printer [dim](WSC M1)[/dim]",
    ])


def test_router_identity_details_is_blank_without_evidence():
    assert fm.router_identity_details(AccessPoint(bssid="02:00:00:00:00:01")) is None


def test_status_footer_open_is_encryption_only():
    ap = AccessPoint(bssid="aa:bb:cc:dd:ee:ff", encryption="OPEN")
    lines = fm.status_under_dash(ap, None, 0)
    assert len(lines) == 1 and "Encryption:" in lines[0]


def test_status_footer_wep_is_fakeauth_and_usable_ivs():
    ap = types.SimpleNamespace(
        encryption="WEP", akms=[], pairwise_cipher=None, wpa3=False,
        transition_mode=False, wep=types.SimpleNamespace(unique_ivs=0), bssid="x")
    lines = fm.status_under_dash(ap, _iface_with_usable(5), 0)
    assert any("Usable IVs" in ln for ln in lines)
    assert not any("Encryption:" in ln for ln in lines)


def _wep_btn_ap() -> AccessPoint:
    return AccessPoint(bssid="aa:bb:cc:dd:ee:ff", encryption="WEP", ssid="WepNet",
                       last_beacon_frame=b"\x80\x00beacon")


def _wep_hidden_ap() -> AccessPoint:
    ap = _wep_btn_ap()
    ap.ssid = None
    ap.ssid_bytes = None
    return ap


def _array_on(channel: int = 1):
    array = mock_array(cards=1)
    array.members[0].current_channel = channel
    return array


# ----- button matrix: driven through the real FocusViewV2.refresh_buttons -----


class _ButtonHost(App):
    """Headless host that mounts FocusViewV2 with no target, so the button tests can
    point it at a stub AP and call refresh_buttons directly."""
    def __init__(self):
        super().__init__()
        self.array = _array_on()
        self.target_ap = None
        self.pbc_enabled = True
        self.vault = MagicMock()
        self.vault.ap_state.return_value.keys = ()

    def on_mount(self) -> None:
        self.push_screen(FocusViewV2())


@pytest_asyncio.fixture(loop_scope="module", scope="module")
async def buttons_screen():
    app = _ButtonHost()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause(0)
        app.screen._tick_timer.stop()
        yield app.screen


_BTN_IDS = ("btn-gen-ivs", "btn-chop", "btn-deauth", "btn-pmkid", "btn-wps-pin", "btn-eviltwin")


def _buttons(screen, ap):
    """Drive the real refresh_buttons for ``ap``; return ``{button_id: Button}``."""
    screen.app.target_ap = ap
    screen.refresh_buttons()
    return {bid: screen.query_one(f"#{bid}", Button) for bid in _BTN_IDS}


def _bs(b):
    """(visible, disabled, label, variant): compact button-state tuple."""
    return (b.display, b.disabled, str(b.label), b.variant)


@pytest.mark.asyncio(loop_scope="module")
async def test_derive_buttons_wep_labels_and_variants(buttons_screen):
    """Idle = ARP Replay (green) / ChopChop (blue, disabled until a campaign);
    running = Stop Replay (red) / Stop Chop (orange)."""
    idle = _buttons(buttons_screen, _wep_btn_ap())
    assert str(idle["btn-gen-ivs"].label) == "ARP Replay" and idle["btn-gen-ivs"].variant == "success"
    assert str(idle["btn-chop"].label) == "ChopChop" and idle["btn-chop"].disabled is True
    Campaign.active = _FakeWep(chop=True)
    run = _buttons(buttons_screen, _wep_btn_ap())
    assert str(run["btn-gen-ivs"].label) == "Stop Replay" and run["btn-gen-ivs"].variant == "error"
    assert str(run["btn-chop"].label) == "Stop Chop" and run["btn-chop"].variant == "warning"


@pytest.mark.asyncio(loop_scope="module")
async def test_buttons_wep_stopping_disables_replay_and_chop(buttons_screen):
    Campaign.active = _FakeWep(chop=True, stopped=True)
    b = _buttons(buttons_screen, _wep_btn_ap())
    assert _bs(b["btn-gen-ivs"]) == (True, True, "Stopping…", "error")
    assert b["btn-chop"].disabled is True


@pytest.mark.asyncio(loop_scope="module")
async def test_buttons_wpa2_psk_no_wps_pmkid_and_deauth_visible(buttons_screen):
    b = _buttons(buttons_screen, _rsn_ap(akms=("PSK",), wps=False))
    assert _bs(b["btn-pmkid"]) == (True, False, "PMKID", "primary")
    assert _bs(b["btn-deauth"]) == (True, False, "AutoDeauth", "primary")
    assert b["btn-wps-pin"].display is False
    assert b["btn-gen-ivs"].display is False and b["btn-chop"].display is False


@pytest.mark.asyncio(loop_scope="module")
async def test_buttons_deauth_shown_for_psk_hidden_for_sae_open_wep(buttons_screen):
    """Deauth shows for a confirmed PSK-family AKM, PMF-Required included (CSA only there):
    SAE-only, open and WEP hide it (no crackable PSK handshake to provoke)."""
    assert _buttons(buttons_screen, _rsn_ap(akms=("PSK",)))["btn-deauth"].display is True
    assert _buttons(buttons_screen, _rsn_ap(akms=("SAE",)))["btn-deauth"].display is False
    assert _buttons(buttons_screen, _rsn_ap(encryption="OPEN", akms=()))["btn-deauth"].display is False
    assert _buttons(buttons_screen, _wep_btn_ap())["btn-deauth"].display is False
    assert _buttons(buttons_screen, _rsn_ap(akms=("PSK",), pmf_required=True))["btn-deauth"].display is True


@pytest.mark.asyncio(loop_scope="module")
async def test_buttons_wpa2_wps_unlocked_pin_enabled(buttons_screen):
    b = _buttons(buttons_screen, _rsn_ap(wps=True, wps_locked=False))
    assert _bs(b["btn-wps-pin"]) == (True, False, "WPS PIN", "primary")
    assert b["btn-pmkid"].display is True and b["btn-pmkid"].disabled is False


@pytest.mark.asyncio(loop_scope="module")
async def test_buttons_wpa2_wps_locked_pin_visible_but_disabled(buttons_screen):
    b = _buttons(buttons_screen, _rsn_ap(wps=True, wps_locked=True))
    assert _bs(b["btn-wps-pin"]) == (True, True, "WPS PIN", "primary")


@pytest.mark.asyncio(loop_scope="module")
async def test_buttons_hidden_ssid_disables_assoc_attacks(buttons_screen):
    """A hidden AP (no known SSID) can't be associated, so every auth/assoc button is
    visible-but-disabled with a hidden-SSID reason: PMKID, WPS PIN, WEP fake-auth."""
    ap = _rsn_ap(akms=("PSK",), wps=True, ssid=None)
    b = _buttons(buttons_screen, ap)
    assert b["btn-pmkid"].disabled is True and "hidden" in fm.campaign_blocked(PmkidHarvestAttack, ap, _array_on())
    assert b["btn-wps-pin"].disabled is True and "hidden" in fm.campaign_blocked(WpsCampaign, ap, _array_on())
    wap = _wep_hidden_ap()
    wb = _buttons(buttons_screen, wap)
    assert wb["btn-gen-ivs"].disabled is True and "hidden" in fm.campaign_blocked(WepCampaign, wap, _array_on())


def _pbc_window_ap(*, ssid: str | None = "EvilNet") -> AccessPoint:
    ap = _rsn_ap(wps=True, ssid=ssid)
    ap.wps_selected_registrar = True
    ap.wps_device_password_id = 0x0004
    return ap


@pytest.mark.asyncio(loop_scope="module")
async def test_buttons_pbc_window_shows_start_pbc(buttons_screen):
    buttons_screen.app.target_ap = _pbc_window_ap()
    buttons_screen.refresh_buttons()
    assert _bs(buttons_screen.query_one("#btn-pbc", Button)) == (True, False, "Start PBC", "primary")


@pytest.mark.asyncio(loop_scope="module")
async def test_buttons_pbc_window_hidden_ssid_disables_start_pbc(buttons_screen):
    buttons_screen.app.target_ap = _pbc_window_ap(ssid=None)
    buttons_screen.refresh_buttons()
    btn = buttons_screen.query_one("#btn-pbc", Button)
    assert _bs(btn) == (True, True, "Start PBC", "primary")
    assert "hidden" in btn.tooltip


@pytest.mark.asyncio(loop_scope="module")
async def test_buttons_no_pbc_window_hides_pbc_button(buttons_screen):
    buttons_screen.app.target_ap = _rsn_ap(wps=True)
    buttons_screen.refresh_buttons()
    assert buttons_screen.query_one("#btn-pbc", Button).display is False


@pytest.mark.asyncio(loop_scope="module")
async def test_start_pbc_starts_capture_on_the_target(buttons_screen, monkeypatch):
    ap = _pbc_window_ap()
    started = []
    monkeypatch.setattr(buttons_screen, "_target_ap", ap)
    monkeypatch.setattr(buttons_screen, "_start_pbc_capture", started.append)
    buttons_screen._toggle_pbc()
    assert started == [ap]


@pytest.mark.asyncio(loop_scope="module")
async def test_buttons_hidden_leaves_deauth_enabled(buttons_screen):
    """Deauth spoofs addresses (no association), so a hidden SSID does not disable it."""
    b = _buttons(buttons_screen, _rsn_ap(akms=("PSK",), ssid=None))
    assert b["btn-deauth"].display is True and b["btn-deauth"].disabled is False


@pytest.mark.asyncio(loop_scope="module")
async def test_buttons_wpa3_transition_shows_pmkid_and_eviltwin(buttons_screen):
    b = _buttons(buttons_screen, _rsn_ap(wpa3=True, transition_mode=True))
    assert b["btn-pmkid"].display is True and b["btn-pmkid"].disabled is False
    assert b["btn-eviltwin"].display is True


@pytest.mark.asyncio(loop_scope="module")
async def test_buttons_wpa3_only_sae_shows_eviltwin(buttons_screen):
    """SAE-only: PMKID isn't crackable, no transition/WPS → those hide. EvilTwin still shows:
    it applies to any RSN incl. pure WPA3 (it herds SAE clients to a PSK twin)."""
    b = _buttons(buttons_screen,
                 _rsn_ap(encryption="WPA3", wpa3=True, transition_mode=False, akms=("SAE",)))
    assert all(not b[bid].display for bid in
               ("btn-gen-ivs", "btn-chop", "btn-pmkid", "btn-deauth", "btn-wps-pin"))
    assert b["btn-eviltwin"].display is True


@pytest.mark.asyncio(loop_scope="module")
async def test_buttons_mutex_running_wps_disables_siblings(buttons_screen):
    ap = _rsn_ap(wpa3=True, transition_mode=True, wps=True)
    Campaign.active = _FakeWps()
    b = _buttons(buttons_screen, ap)
    assert _bs(b["btn-wps-pin"]) == (True, False, "Stop PIN", "error")
    assert b["btn-pmkid"].disabled is True               # radio owned by WPS
    assert _bs(b["btn-eviltwin"]) == (True, True, "EvilTwin", "primary")


@pytest.mark.asyncio(loop_scope="module")
async def test_buttons_running_eviltwin_toggles_and_blocks_pmkid(buttons_screen):
    ap = _rsn_ap(wpa3=True, transition_mode=True)
    Campaign.active = _FakeEvilTwin()
    b = _buttons(buttons_screen, ap)
    assert _bs(b["btn-eviltwin"]) == (True, False, "Stop EvilTwin", "error")
    assert b["btn-pmkid"].disabled is True


@pytest.mark.asyncio(loop_scope="module")
async def test_buttons_running_pmkid_shows_stop_and_blocks_others(buttons_screen):
    """PMKID is now a stoppable, radio-owning campaign: while it runs it shows a
    Stop button AND (the flip) blocks the sibling attacks."""
    ap = _rsn_ap(wpa3=True, transition_mode=True, wps=True)
    Campaign.active = _FakePmkid()
    b = _buttons(buttons_screen, ap)
    assert _bs(b["btn-pmkid"]) == (True, False, "Stop PMKID", "error")
    assert b["btn-wps-pin"].disabled is True
    assert b["btn-eviltwin"].disabled is True


def test_other_long_running_tx_mutex_and_excludes():
    assert fm.other_long_running_tx() is False
    Campaign.active = _running("wep")
    assert fm.other_long_running_tx() is True
    assert fm.other_long_running_tx(exclude="wep") is False
    Campaign.active = _running("pbc")
    assert fm.other_long_running_tx() is True
    assert fm.other_long_running_tx(exclude="pbc") is False
    Campaign.active = _running("wps")
    assert fm.other_long_running_tx(exclude="wpa3down") is True


def test_deauth_blocked_by_mutex_or_pmf():
    assert fm.deauth_blocked(_rsn_ap(), _array_on()) is False
    assert fm.deauth_blocked(_rsn_ap(pmf_required=True, pmf_capable=True), _array_on()) is True
    assert fm.deauth_blocked(_rsn_ap(pmf_required=True, pmf_capable=False), _array_on()) is True
    Campaign.active = _running("wep")
    assert fm.deauth_blocked(_rsn_ap(), _array_on()) is True


def test_no_device_on_the_ap_channel_blocks_tx():
    ap = _rsn_ap(akms=("PSK",))
    off_channel = _array_on(channel=ap.channel + 5)
    assert fm.campaign_blocked(PmkidHarvestAttack, ap, off_channel) == f"No device on channel {ap.channel}"
    assert fm.deauth_blocked(ap, off_channel) is True


def test_no_array_after_the_last_device_is_lost_blocks_tx():
    ap = _rsn_ap(akms=("PSK",))
    assert fm.campaign_blocked(PmkidHarvestAttack, ap, None) == f"No device on channel {ap.channel}"
    assert fm.deauth_blocked(ap, None) is True


@pytest.mark.asyncio(loop_scope="module")
async def test_buttons_open_hides_pmkid(buttons_screen):
    """THE FIX: an open network has no PSK AKM → no PMKID button (was shown)."""
    b = _buttons(buttons_screen, _rsn_ap(encryption="OPEN", akms=()))
    assert b["btn-pmkid"].display is False
    assert all(not b[bid].display for bid in
               ("btn-gen-ivs", "btn-chop", "btn-deauth", "btn-wps-pin", "btn-eviltwin"))


@pytest.mark.asyncio(loop_scope="module")
async def test_buttons_unconfirmed_encryption_shows_pmkid_disabled_with_reason(buttons_screen):
    """A hidden AP heard without a beacon RSN (encryption 'Unknown', no AKM) shows
    PMKID *disabled with a reason* instead of a silently-missing button, so the user
    knows WHY. A confirmed-open AP still hides it (test_buttons_open_hides_pmkid)."""
    ap = _rsn_ap(encryption="Unknown", akms=())
    st = _buttons(buttons_screen, ap)["btn-pmkid"]
    assert st.display is True and st.disabled is True
    reason = fm.campaign_blocked(PmkidHarvestAttack, ap, _array_on())
    assert reason and "confirm" in reason.lower()
    # A confirmed-PSK AP is enabled with no reason.
    ok_ap = _rsn_ap(akms=("PSK",))
    ok = _buttons(buttons_screen, ok_ap)["btn-pmkid"]
    assert ok.disabled is False and fm.campaign_blocked(PmkidHarvestAttack, ok_ap, _array_on()) is None


@pytest.mark.asyncio(loop_scope="module")
async def test_buttons_enterprise_hides_psk_attacks(buttons_screen):
    """802.1X-only: no PSK to harvest or deauth for; EvilTwin shown disabled with the reason."""
    b = _buttons(buttons_screen, _rsn_ap(akms=("802.1X",)))
    assert b["btn-pmkid"].display is False
    assert b["btn-deauth"].display is False
    assert b["btn-eviltwin"].display is True and b["btn-eviltwin"].disabled is True
    assert b["btn-eviltwin"].tooltip == "Needs a PSK or SAE network"


@pytest.mark.asyncio(loop_scope="module")
async def test_buttons_mixed_psk_and_eap_keeps_psk_attacks(buttons_screen):
    b = _buttons(buttons_screen, _rsn_ap(akms=("PSK", "EAP")))
    assert b["btn-pmkid"].display is True
    assert b["btn-deauth"].display is True
    assert b["btn-eviltwin"].display is True


def test_card_dynamic_each_state():
    assert fm.status_under_card() == ""
    Campaign.active = _FakeWep()
    assert fm.status_under_card() == "● replaying"
    Campaign.active = _FakeWep(chop=True)
    assert fm.status_under_card() == "● chopping"
    Campaign.active = _FakeWps()
    assert fm.status_under_card() == "● WPS PIN"
    Campaign.active = _FakeDeauth()
    assert fm.status_under_card() == "● Deauth"
    Campaign.active = _FakeEvilTwin()
    assert fm.status_under_card() == "● EvilTwin"
    Campaign.active = _FakePbc()
    assert fm.status_under_card() == "● WPS PBC"


@pytest.mark.asyncio(loop_scope="module")
async def test_buttons_eviltwin_enabled_single_card(buttons_screen):
    ap = _rsn_ap(akms=("PSK",))
    st = _buttons(buttons_screen, ap)["btn-eviltwin"]
    assert st.display is True and st.disabled is False and fm.campaign_blocked(EvilTwinCampaign, ap, _array_on()) is None


def test_headline_eviltwin_active_and_captured():
    stats = types.SimpleNamespace(auth=2, assoc=1, m2=0, probes_direct=3, probes_wildcard=5)
    camp = _FakeEvilTwin(captured=False, twin_channel=1,
                         fakeap=types.SimpleNamespace(stats=stats))
    Campaign.active = camp
    active = _headline(_rsn_ap())
    assert "EvilTwin active" in active[0] and "CH 1" in active[0]
    assert "auth:2" in active[1] and "assoc:1" in active[1]
    assert "3 direct" in active[2] and "5 wildcard" in active[2]
    camp.captured = True
    assert "Handshake captured" in _headline(_rsn_ap())[0]


@pytest.mark.asyncio(loop_scope="module")
async def test_derive_buttons_all_disabled_when_silenced(buttons_screen, monkeypatch):
    """Silencing an AP disables every campaign button (deauth included)."""
    ap = _rsn_ap(akms=("PSK",))
    monkeypatch.setattr(Config, "silenced_bssids", [ap.bssid])
    btns = _buttons(buttons_screen, ap)
    for bid in ("btn-gen-ivs", "btn-pmkid", "btn-deauth", "btn-wps-pin",
                "btn-eviltwin", "btn-chop"):
        assert btns[bid].disabled is True
    assert fm.campaign_blocked(DeauthCampaign, ap, _array_on()) == "AP silenced"



def test_campaign_blocked_on_a_dfs_channel_once_the_ap_is_silent_for_60s():
    ap = _rsn_ap()
    ap.channel = 56
    ap.last_seen = time.time() - 30
    assert fm.campaign_blocked(DeauthCampaign, ap, _array_on(56)) is None
    ap.last_seen = time.time() - 61
    assert fm.campaign_blocked(DeauthCampaign, ap, _array_on(56)) == "DFS channel, AP silent >60s"
    ap.channel = 36
    assert fm.campaign_blocked(DeauthCampaign, ap, _array_on(36)) is None

def _stored_psk(value: str, saved_at: int) -> Key:
    capture = PersistedCapture(type=CaptureType.WPA_PSK, timestamp=saved_at, path=f"/tmp/{saved_at}",
                               bssid="aa:bb:cc:dd:ee:ff", value=value, ssid="x")
    return Key(type=CaptureType.WPA_PSK, value=value, captures=(capture,), hashline_ids=frozenset(),
               live_verifications=())


@pytest.mark.asyncio(loop_scope="module")
async def test_verify_button_follows_the_stored_credentials_and_the_running_campaign(buttons_screen):
    ap = _rsn_ap(akms=("PSK",))
    state = buttons_screen.app.vault.ap_state.return_value

    def verify_button():
        buttons_screen.app.target_ap = ap
        buttons_screen.refresh_buttons()
        button = buttons_screen.query_one("#btn-verify", Button)
        return button.display, button.disabled, str(button.label)

    try:
        assert verify_button()[0] is False
        state.keys = (_stored_psk("a", 10),)
        assert verify_button() == (True, False, "Verify")
        state.keys = (_stored_psk("a", 10), _stored_psk("b", 20))
        assert verify_button() == (True, False, "Verify ▾")
        buttons_screen._controls._campaign = VerifyPskCampaign(None, ap, "a")
        assert verify_button() == (True, True, "Verifying…")
        buttons_screen._controls._campaign = _FakeWep(chop=False)
        assert verify_button() == (True, True, "Verify ▾")
    finally:
        buttons_screen._controls._campaign = None
        state.keys = ()


def test_headline_silenced_outranks_listening(monkeypatch):
    ap = _wpa_ap()
    monkeypatch.setattr(Config, "silenced_bssids", [ap.bssid])
    assert "Silenced" in _headline(ap)[0]


# ----- MAC under the card art -----


async def _shown_macs(fake_mac_support: FakeMacSupport, *fake_macs: str | None) -> list[str]:
    """The MAC shown while idle, after each set_fake_mac, then after clear_fake_mac."""
    iface = wlan_interface("MT7612U", fake_mac=fake_mac_support, mac_address="02:00:00:00:00:01")
    iface.driver.enter_active_monitor.side_effect = lambda mac, bssid=None: mac
    app = _ButtonHost()
    app.array = WlanArray()
    app.array.attach(iface)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause(0)
        screen = app.screen
        screen._tick_timer.stop()
        label = screen.query_one("#card-bssid", Label)

        screen._sync_card()
        shown = [str(label.render())]
        for fake_mac in fake_macs:
            await iface.set_fake_mac(fake_mac)
            screen._sync_card()
            shown.append(str(label.render()))
        await iface.clear_fake_mac()
        screen._sync_card()
        shown.append(str(label.render()))
    return shown


async def test_card_shows_each_fake_mac_then_its_own():
    shown = await _shown_macs(FakeMacSupport.SPOOFABLE, "02:00:00:00:00:0a", "02:00:00:00:00:0b")
    assert shown == ["02:00:00:00:00:01", "02:00:00:00:00:0a", "02:00:00:00:00:0b", "02:00:00:00:00:01"]


async def test_fixed_mac_card_always_shows_its_own():
    assert await _shown_macs(FakeMacSupport.FIXED_MAC, None) == ["02:00:00:00:00:01"] * 3
