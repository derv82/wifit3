"""The Vault's UNCRACKED SAE COMMITS section, and a PSK checked against a Commit: what ApState carries and how a row and a launch behave."""
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from typing import Optional
from unittest.mock import MagicMock

import pytest

from wifit3.crack.sae import derive_pt, derive_pwe_from_pt, derive_pwe_hunting_and_pecking
from wifit3.crack.sae_recovery import SaeTarget
from wifit3.dot11.mac import str_to_mac
from wifit3.dot11.sae import SaeCommitStatus
from wifit3.dot11.wpa import psk_bytes
from wifit3.models import CaptureType, HashMode, ToolName
from wifit3.persist.ap_state import PasswordStatus, SaeCommitFile, load_ap_state
from wifit3.persist.config import Config
from wifit3.persist.exhaustion import (STATE_SEARCH_IDENTITY, STATE_SEARCH_NAME,
                                      record_exhausted, wordlist_identity)
from wifit3.persist.sae_capture import (SaeCapture, read_sae_capture, sae_capture_id, sae_hashline_path,
                                       write_sae_capture)
from wifit3.persist.vault import Vault
from wifit3.ui.screens.setup_error import SetupErrorDialog
from wifit3.ui.screens.vault.item import _ApStatePanel
from wifit3.ui.screens.vault.hashlines import CrackerButton, exhausted_count_text, exhausted_tooltip
from wifit3.ui.screens.vault.sae_commits import (PUBLIC_KEY_TOOLTIP, SaeCommitList, is_crackable,
                                                 pwe_tooltip, sae_commit_prompt)
from textual.app import App
from textual.widgets import Button, Checkbox, Label

from wifit3.ui.vault.modals.sae_crack import SaeCrackConfigModal
from wifit3.vault.tools.base import VaultTool
from wifit3.vault.tools.hashcat import HashcatTool
from wifit3.vault.tools.sae_crack import SaeCpuCrackTool

_BSSID = "aa:bb:cc:dd:ee:ff"
_CLIENT = "11:22:33:44:55:66"
_SCALAR = 0x1122334455667788991122334455667788991122334455667788991122334455


def _capture(method: SaeCommitStatus = SaeCommitStatus.HASH_TO_ELEMENT) -> SaeCapture:
    """A Commit saved without its PWE, as wifit3 did before the PWE was recovered at save time."""
    return SaeCapture(bssid=_BSSID, ssid="example", ssid_bytes=b"example", client_mac=_CLIENT,
                      method=method, group=19, captured_at=1765900000,
                      scalar=_SCALAR, element_x=0xaa, element_y=0xbb)


def _commit_file(status: int = 126, target: Optional[SaeTarget] = None,
                 state_search_failed: bool = False) -> SaeCommitFile:
    return SaeCommitFile(
        capture=SimpleNamespace(timestamp=1765900000, path="x_sae.json"),
        capture_id="0" * 16, method=SaeCommitStatus(status), client_mac=_CLIENT,
        state_search_failed=state_search_failed, target=target)


def _vault_with_hash_to_element_commit(passphrase: str) -> Vault:
    """A saved H2E Commit whose stored PWE is the one ``passphrase`` derives."""
    vault = Vault()
    capture = _capture()
    capture.pwe_x, capture.pwe_y = derive_pwe_from_pt(
        derive_pt(psk_bytes(passphrase), b"example"), str_to_mac(_BSSID), str_to_mac(_CLIENT))
    vault.save_sae_commit(capture)
    return vault


def _vault_with_hunting_and_pecking_commit(passphrase: str) -> Vault:
    """A saved H&P Commit whose stored PWE is the one ``passphrase`` derives."""
    vault = Vault()
    result = vault.save_sae_commit(_capture(method=SaeCommitStatus.HUNT_AND_PECK))
    capture = read_sae_capture(result.path)
    capture.pwe_x, capture.pwe_y = derive_pwe_hunting_and_pecking(
        psk_bytes(passphrase), str_to_mac(_BSSID), str_to_mac(_CLIENT))
    capture.mask, capture.lfsr_state = 7, 10
    write_sae_capture(capture, result.path)
    return vault


def test_ap_state_carries_the_saved_commits():
    vault = Vault()
    result = vault.save_sae_commit(_capture())
    state = load_ap_state(_BSSID, vault.persisted(_BSSID))
    assert len(state.sae_commits) == 1
    commit = state.sae_commits[0]
    assert commit.method == SaeCommitStatus.HASH_TO_ELEMENT and commit.client_mac == _CLIENT
    assert commit.target is None
    assert commit.capture.path == str(result.path)
    assert commit.capture.type == CaptureType.SAE


def test_ap_state_reports_a_commit_whose_pwe_is_stored():
    vault = Vault()
    result = vault.save_sae_commit(_capture(method=SaeCommitStatus.HUNT_AND_PECK))
    capture = read_sae_capture(result.path)
    capture.mask, capture.pwe_x, capture.pwe_y, capture.lfsr_state = 7, 8, 9, 10
    write_sae_capture(capture, result.path)
    state = load_ap_state(_BSSID, vault.persisted(_BSSID))
    assert state.sae_commits[0].target is not None


@pytest.mark.parametrize("vault_with_commit, hash_mode", [
    (_vault_with_hunting_and_pecking_commit, HashMode.SAE_HNP), (_vault_with_hash_to_element_commit, HashMode.SAE_H2E)])
def test_only_missing_sae_hashline_files_are_written_at_startup(vault_with_commit, hash_mode):
    old_commit = Path(vault_with_commit("password").persisted(_BSSID)[0].path)
    hashcat_path = sae_hashline_path(old_commit, hash_mode)
    line = hashcat_path.read_bytes()
    hashcat_path.unlink()
    Vault().write_missing_sae_hashline_files()
    assert hashcat_path.read_bytes() == line
    hashcat_path.write_text("edited", encoding="utf-8")
    Vault().write_missing_sae_hashline_files()
    assert hashcat_path.read_text(encoding="utf-8") == "edited"


def test_a_malformed_mac_does_not_stop_the_other_sae_hashline_files(caplog):
    good_commit = Path(_vault_with_hunting_and_pecking_commit("password").persisted(_BSSID)[0].path)
    sae_hashline_path(good_commit, HashMode.SAE_HNP).unlink()
    bad_commit = good_commit.with_name("example_aa-bb-cc-dd-ee-ff_1765900001_sae.json")
    bad_commit.write_text(good_commit.read_text(encoding="utf-8").replace(_CLIENT, "not a MAC"), encoding="utf-8")
    Vault().write_missing_sae_hashline_files()
    assert sae_hashline_path(good_commit, HashMode.SAE_HNP).exists() and not sae_hashline_path(bad_commit, HashMode.SAE_HNP).exists()
    assert sae_hashline_path(bad_commit, HashMode.SAE_HNP).name in caplog.text


@pytest.mark.parametrize("vault_with_commit, hash_mode", [
    (_vault_with_hunting_and_pecking_commit, HashMode.SAE_HNP), (_vault_with_hash_to_element_commit, HashMode.SAE_H2E)])
def test_the_vault_does_not_list_a_sae_hashline_file_and_deletes_it_with_its_ap(vault_with_commit, hash_mode):
    vault = vault_with_commit("password")
    hashcat_path = sae_hashline_path(Path(vault.persisted(_BSSID)[0].path), hash_mode)
    assert hashcat_path.exists()
    vault.refresh()
    assert [capture.type for capture in vault.persisted(_BSSID)] == [CaptureType.SAE]
    vault.delete_ap(_BSSID)
    assert not hashcat_path.exists()


def test_an_unreadable_commit_file_is_skipped():
    vault = Vault()
    result = vault.save_sae_commit(_capture())
    Path(result.path).write_text("{}", encoding="utf-8")
    assert load_ap_state(_BSSID, vault.persisted(_BSSID)).sae_commits == ()


def test_a_row_names_the_algorithm_and_the_pwe_state():
    hash_to_element = sae_commit_prompt(_commit_file(126), show_client=True, exhausted_count="", exhausted_width=0, algorithm_width=0).plain
    assert "H2E" in hash_to_element and "maybe crackable?" in hash_to_element
    assert "55:66" in hash_to_element
    target = SaeTarget(SaeCommitStatus.HUNT_AND_PECK, b"example", b"", b"", pwe_x=8)
    hunting = sae_commit_prompt(_commit_file(0, target=target), show_client=True, exhausted_count="", exhausted_width=0, algorithm_width=0).plain
    assert "H&P" in hunting and "crackable" in hunting and "maybe" not in hunting
    searched = sae_commit_prompt(_commit_file(126, state_search_failed=True), show_client=True, exhausted_count="", exhausted_width=0, algorithm_width=0).plain
    assert "uncrackable" in searched


def test_a_public_key_commit_is_never_crackable():
    target = SaeTarget(SaeCommitStatus.HASH_TO_ELEMENT_PUBLIC_KEY, b"example", b"", b"", pwe_x=8)
    commit = _commit_file(127, target=target)
    row = sae_commit_prompt(commit, show_client=True, exhausted_count="", exhausted_width=0,
                            algorithm_width=6).plain
    assert "H2E+PK" in row and "uncrackable" in row
    assert not is_crackable(commit)
    assert pwe_tooltip(commit) == PUBLIC_KEY_TOOLTIP


def test_a_commits_exhaustion_record_stays_out_of_the_hashline_lists():
    """The Vault's hashline widgets look exhaustion up by hashline id, so a Commit's record in the
    same .meta table is never theirs to render."""
    vault = Vault()
    vault.save_sae_commit(_capture())
    commit = read_sae_capture(Path(vault.persisted(_BSSID)[0].path))
    record_exhausted("example", _BSSID, STATE_SEARCH_IDENTITY, STATE_SEARCH_NAME,
                     [sae_capture_id(commit)])

    state = load_ap_state(_BSSID, vault.persisted(_BSSID))
    assert state.uncracked == () and dict(state.exhausted_wordlists) == {}
    assert state.sae_commits[0].state_search_failed is True


@pytest.mark.parametrize("psk", ["password", "$HEX[636166e931323334]"])
def test_a_psk_that_derives_a_commits_pwe_verifies_it_and_takes_it_out_of_uncracked(psk: str):
    vault = _vault_with_hunting_and_pecking_commit(psk)
    vault.save_wpa_psk("example", _BSSID, psk, manual=True, ssid_bytes=b"example")
    state = load_ap_state(_BSSID, vault.persisted(_BSSID))
    assert state.status is PasswordStatus.CURRENT
    assert state.status_key.sae_commit_ids == {state.sae_commits[0].capture_id}
    assert state.uncracked_sae_commits == ()


def test_a_psk_that_does_not_derive_a_commits_pwe_is_stale():
    vault = _vault_with_hunting_and_pecking_commit("password")
    vault.save_wpa_psk("example", _BSSID, "wrong-password", manual=True, ssid_bytes=b"example")
    state = load_ap_state(_BSSID, vault.persisted(_BSSID))
    assert state.status is PasswordStatus.STALE
    assert state.uncracked_sae_commits == state.sae_commits


def test_a_commit_without_its_pwe_leaves_a_psk_not_verified():
    vault = Vault()
    vault.save_sae_commit(_capture())
    vault.save_wpa_psk("example", _BSSID, "password", manual=True, ssid_bytes=b"example")
    state = load_ap_state(_BSSID, vault.persisted(_BSSID))
    assert state.status is PasswordStatus.NOT_VERIFIED
    assert state.uncracked_sae_commits == state.sae_commits


def test_a_commits_exhausted_wordlists_are_counted_but_not_its_state_search():
    vault = Vault()
    vault.save_sae_commit(_capture())
    capture_id = sae_capture_id(read_sae_capture(Path(vault.persisted(_BSSID)[0].path)))
    record_exhausted("example", _BSSID, "9:100", "rockyou.txt", [capture_id])
    record_exhausted("example", _BSSID, STATE_SEARCH_IDENTITY, STATE_SEARCH_NAME, [capture_id])

    state = load_ap_state(_BSSID, vault.persisted(_BSSID))
    assert exhausted_count_text([capture_id], state.exhausted_wordlists) == "1 wordlist exhausted"
    tooltip = exhausted_tooltip(pwe_tooltip(state.sae_commits[0]), [capture_id], state.exhausted_wordlists)
    assert "not crackable" in tooltip and "rockyou.txt" in tooltip


def test_the_section_is_hidden_without_commits():
    panel = SimpleNamespace(_sae_section=SimpleNamespace(display=None),
                            _sae_count_label=SimpleNamespace(update=lambda _: None),
                            _sae_list=SaeCommitList(classes="uncracked"), _show_sae_buttons=lambda: None)
    _ApStatePanel._show_sae_commits(panel, SimpleNamespace(sae_commits=(_commit_file(),), uncracked_sae_commits=(),
                                                           exhausted_wordlists={}))
    assert panel._sae_section.display is False
    _ApStatePanel._show_sae_commits(panel, SimpleNamespace(sae_commits=(_commit_file(),),
                                                           uncracked_sae_commits=(_commit_file(),),
                                                           exhausted_wordlists={}))
    assert panel._sae_section.display is True
    assert panel._sae_list.highlighted_commit() is not None


def _launch_panel(commit: SaeCommitFile) -> MagicMock:
    """A panel with ``commit`` highlighted, whose app runs the submit worker into ``panel.submitted``."""
    panel = MagicMock()
    panel._sae_list.highlighted_commit.return_value = commit
    panel._submit_sae_job = partial(_ApStatePanel._submit_sae_job, panel)
    panel.app.vault.add_probed_ssids.side_effect = lambda config: config
    return panel


@pytest.mark.parametrize("tool", [SaeCpuCrackTool(), HashcatTool()])
async def test_a_launch_submits_the_commits_hashline_and_hash_mode(tmp_path: Path, mocker, tool: VaultTool):
    has_hash_mode = mocker.patch.object(HashcatTool, "has_hash_mode", return_value=True)
    vault = _vault_with_hunting_and_pecking_commit("password")
    commit = load_ap_state(_BSSID, vault.persisted(_BSSID)).sae_commits[0]
    panel = _launch_panel(commit)
    hashcat_exe = tmp_path / "hashcat"
    hashcat_exe.touch()

    _ApStatePanel._launch_sae_tool(panel, tool)
    _, on_config = panel.app.push_screen.call_args.args
    config = {"wordlists": ["w"], "hashcat_exe": str(hashcat_exe)}
    on_config(config)
    await panel.app.run_worker.call_args.args[0]

    panel.app.vault.manager.submit_job.assert_called_once_with(
        tool.name, commit.capture, config, hashlines=[sae_hashline_path(Path(commit.capture.path), HashMode.SAE_HNP).read_text().strip()],
        hash_mode=HashMode.SAE_HNP)
    if tool.name == ToolName.HASHCAT:
        has_hash_mode.assert_called_once_with(str(hashcat_exe), HashMode.SAE_HNP)
    else:
        has_hash_mode.assert_not_called()


async def test_an_old_hashcat_gets_a_popup_and_no_job(tmp_path: Path, mocker):
    mocker.patch.object(HashcatTool, "has_hash_mode", return_value=False)
    vault = _vault_with_hunting_and_pecking_commit("password")
    commit = load_ap_state(_BSSID, vault.persisted(_BSSID)).sae_commits[0]
    panel = _launch_panel(commit)
    hashcat_exe = tmp_path / "hashcat"
    hashcat_exe.touch()

    await _ApStatePanel._submit_sae_job(panel, HashcatTool(), commit, {"hashcat_exe": str(hashcat_exe)})

    assert isinstance(panel.app.push_screen.call_args.args[0], SetupErrorDialog)
    panel.app.vault.manager.submit_job.assert_not_called()


def test_a_hashcat_button_launches_for_the_section_it_is_in():
    hashline_button, sae_button = CrackerButton(HashcatTool()), CrackerButton(HashcatTool())
    panel = MagicMock(_cracker_buttons=[hashline_button], _sae_buttons=[sae_button])

    _ApStatePanel._button_pressed(panel, Button.Pressed(hashline_button))
    panel._launch_tool.assert_called_once_with(hashline_button.tool)
    panel._launch_sae_tool.assert_not_called()

    _ApStatePanel._button_pressed(panel, Button.Pressed(sae_button))
    panel._launch_tool.assert_called_once()
    panel._launch_sae_tool.assert_called_once_with(sae_button.tool)


async def test_the_modal_composes_every_checkbox_its_launch_config_reads():
    """The crash this pins: omitting a password-source checkbox makes the base class's own
    query_one raise NoMatches the moment the modal opens or launches."""
    class _ModalApp(App):
        def compose(self):
            yield Label("host")

    app = _ModalApp()
    async with app.run_test() as pilot:
        modal = SaeCrackConfigModal(bssid=_BSSID, probed_ssids=("Probed1",))
        await app.push_screen(modal)
        await pilot.pause()
        assert modal._settings() is Config.cpu_crack
        for selector in ("#default-passwords", "#ap-ssid-passwords", "#probed-ssid-passwords"):
            assert modal.query_one(selector, Checkbox) is not None
        config = modal._launch_config()
        assert set(config) == {"wordlists", "default_passwords", "ap_ssid_passwords",
                               "probed_ssid_passwords"}


async def test_the_launch_modal_marks_a_wordlist_exhausted_on_this_commit(tmp_path: Path):
    """The Commit's capture id reaches read_exhaustion, so a wordlist already spent on it opens
    unticked, as it does for a hashline."""
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("one\n", encoding="utf-8")
    Config.cpu_crack.wordlists = [str(wordlist)]
    record_exhausted("example", _BSSID, wordlist_identity(wordlist), wordlist.name, ["0" * 16])

    class _ModalApp(App):
        def compose(self):
            yield Label("host")

    app = _ModalApp()
    async with app.run_test() as pilot:
        modal = SaeCrackConfigModal(bssid=_BSSID, probed_ssids=(), capture_ids=["0" * 16])
        await app.push_screen(modal)
        await pilot.pause()
        for _ in range(20):
            if modal._exhaustion:
                break
            await pilot.pause(0.05)
        assert list(modal._exhaustion) == [wordlist_identity(wordlist)]
