"""The Vault's SAE COMMITS section: what ApState carries and how a row and a launch behave."""
from pathlib import Path
from types import SimpleNamespace

from wifit3.dot11.mac import str_to_mac
from wifit3.dot11.sae import SaeCommit
from wifit3.models import AccessPoint, CaptureType
from wifit3.persist.ap_state import SaeCommitFile, load_ap_state
from wifit3.persist.config import Config
from wifit3.persist.sae_capture import read_sae_capture, write_sae_capture
from wifit3.persist.vault import Vault
from wifit3.ui.screens.vault.item import _ApStatePanel
from wifit3.ui.screens.vault.sae_commits import SaeCommitList, sae_commit_prompt
from wifit3.ui.vault.modals.sae_crack import SaeCrackConfigModal

_BSSID = "aa:bb:cc:dd:ee:ff"
_CLIENT = "11:22:33:44:55:66"
_SCALAR = 0x1122334455667788991122334455667788991122334455667788991122334455


def _ap_with_commit(status: int = 126) -> AccessPoint:
    ap = AccessPoint(bssid=_BSSID, ssid="example", channel=6, chipset="MediaTek")
    ap.ssid_bytes = b"example"
    ap.sae_commits[f"{_SCALAR:064x}"] = SaeCommit(
        sender=str_to_mac(_BSSID), receiver=str_to_mac(_CLIENT), status=status, group=19,
        scalar=_SCALAR, element_x=0xaa, element_y=0xbb)
    return ap


def _commit_file(status: int = 126, pwe_recovered: bool = False) -> SaeCommitFile:
    return SaeCommitFile(
        capture=SimpleNamespace(timestamp=1765900000, path="x_sae.json"),
        status=status, client_mac=_CLIENT, pwe_recovered=pwe_recovered)


def test_ap_state_carries_the_saved_commits():
    vault = Vault()
    result = vault.save_sae_commit(_ap_with_commit(), f"{_SCALAR:064x}")
    state = load_ap_state(_BSSID, vault.persisted(_BSSID))
    assert len(state.sae_commits) == 1
    commit = state.sae_commits[0]
    assert commit.status == 126 and commit.client_mac == _CLIENT
    assert commit.pwe_recovered is False
    assert commit.capture.path == str(result.path)
    assert commit.capture.type == CaptureType.SAE


def test_ap_state_reports_a_commit_whose_pwe_is_stored():
    vault = Vault()
    result = vault.save_sae_commit(_ap_with_commit(), f"{_SCALAR:064x}")
    capture = read_sae_capture(result.path)
    capture.mask, capture.pwe_x, capture.pwe_y, capture.lfsr_state = 7, 8, 9, 10
    write_sae_capture(capture, result.path)
    state = load_ap_state(_BSSID, vault.persisted(_BSSID))
    assert state.sae_commits[0].pwe_recovered is True


def test_an_unreadable_commit_file_is_skipped():
    vault = Vault()
    result = vault.save_sae_commit(_ap_with_commit(), f"{_SCALAR:064x}")
    Path(result.path).write_text("{}", encoding="utf-8")
    assert load_ap_state(_BSSID, vault.persisted(_BSSID)).sae_commits == ()


def test_a_row_names_the_algorithm_and_the_pwe_state():
    hash_to_element = sae_commit_prompt(_commit_file(126), show_client=True).plain
    assert "H2E" in hash_to_element and "needs PRNG seed" in hash_to_element
    assert "55:66" in hash_to_element
    hunting = sae_commit_prompt(_commit_file(0, pwe_recovered=True), show_client=True).plain
    assert "H&P" in hunting and "PWE ready" in hunting


def test_the_section_is_hidden_without_commits():
    panel = SimpleNamespace(_sae_section=SimpleNamespace(display=None),
                            _sae_count_label=SimpleNamespace(update=lambda _: None),
                            _sae_list=SaeCommitList(classes="uncracked"))
    _ApStatePanel._show_sae_commits(panel, SimpleNamespace(sae_commits=()))
    assert panel._sae_section.display is False
    _ApStatePanel._show_sae_commits(panel, SimpleNamespace(sae_commits=(_commit_file(),)))
    assert panel._sae_section.display is True
    assert panel._sae_list.highlighted_commit() is not None


def test_launching_files_the_job_under_the_commit_and_sends_no_hashlines():
    submitted = {}

    def submit_job(tool_name, capture, config, hashlines):
        submitted.update(tool_name=tool_name, capture=capture, hashlines=hashlines)
        return "job-1"

    commit = _commit_file()
    sae_list = SaeCommitList(classes="uncracked")
    sae_list.show((commit,), [sae_commit_prompt(commit, show_client=False)])
    panel = SimpleNamespace(
        _state=SimpleNamespace(bssid=_BSSID), _sae_list=sae_list,
        notify=lambda _: None,
        app=SimpleNamespace(vault=SimpleNamespace(manager=SimpleNamespace(submit_job=submit_job)),
                            push_screen=lambda screen, callback: callback({"wordlists": ["w"]})))
    tool = SimpleNamespace(name="sae_cpu_crack")
    _ApStatePanel._launch_sae_tool(panel, tool)
    assert submitted["capture"] is commit.capture
    assert submitted["hashlines"] == []


def test_the_modal_offers_wordlists_only_and_refuses_an_empty_choice(monkeypatch):
    modal = SaeCrackConfigModal.__new__(SaeCrackConfigModal)
    modal._wordlists = []
    modal._deselected = set()
    monkeypatch.setattr(SaeCrackConfigModal, "_checked", lambda self, selector: False)
    monkeypatch.setattr(SaeCrackConfigModal, "notify", lambda self, *a, **k: None)
    assert modal._launch_config() is None

    modal._wordlists = ["rockyou.txt"]
    assert modal._launch_config() == {"wordlists": ["rockyou.txt"], "default_passwords": False}
    assert modal._settings() is Config.sae_crack


def test_a_commit_names_an_ap_that_has_no_hashlines():
    vault = Vault()
    vault.save_sae_commit(_ap_with_commit(), f"{_SCALAR:064x}")
    state = load_ap_state(_BSSID, vault.persisted(_BSSID))
    assert state.hashlines == ()
    assert [s.ssid for s in state.ssids] == ["example"]
    assert state.ssid_bytes == b"example"
