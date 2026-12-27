"""SaeCommitDetector and the Vault write it drives."""
from __future__ import annotations

import threading
from concurrent.futures import wait
from dataclasses import replace
from typing import Optional

import pytest

from wifit3.crack import sae
from wifit3.crack.sae_recovery import recover_sae_capture, sae_hashline, store_recovered_state
from wifit3.crack.state_search import rand_and_mask, scalar_of
from wifit3.dot11.mac import str_to_mac
from wifit3.dot11.sae import SaeCommitStatus, SaeCommit, SaeGroup
from wifit3.models import AccessPoint, CaptureType, HashMode, ToolName
from wifit3.persist.capture_history import load_capture_index
from wifit3.persist.config import Config
from wifit3.persist.sae_capture import SAE_SUFFIX, SaeCapture, read_sae_capture
from wifit3.persist.vault import Vault
from wifit3.vault.tools.hashcat import HashcatTool
from wifit3.watchers.ap_watcher import (
    ApWatcher, CaptureEventDetector, SaeCommitCaptured, SaeCommitDetector,
)
from wifit3.wlan.array import WlanArray

_BSSID = "aa:bb:cc:dd:ee:ff"
_CLIENT = "11:22:33:44:55:66"
_STATE = 0x1E1BB039
_RAND, _MASK = rand_and_mask(_STATE)
_PWE = sae.derive_pwe_from_pt(sae.derive_pt(b"password", b"example"), str_to_mac(_BSSID), str_to_mac(_CLIENT))
_ELEMENT_X, _ELEMENT_Y = sae.point_negate(sae.point_multiply(_MASK, _PWE))
_SCALAR = scalar_of(_RAND, _MASK)
_SCALAR_HEX = f"{_SCALAR:064x}"


def _mediatek_ap(ssid: Optional[str] = "example", chipset: Optional[str] = "MediaTek") -> AccessPoint:
    ap = AccessPoint(bssid=_BSSID, ssid=ssid, channel=6, chipset=chipset)
    ap.ssid_bytes = b"example"
    ap.sae_commits[_SCALAR_HEX] = SaeCommit(
        sender=str_to_mac(_BSSID), receiver=str_to_mac(_CLIENT), method=SaeCommitStatus.HASH_TO_ELEMENT,
        group=19, scalar=_SCALAR, element_x=_ELEMENT_X, element_y=_ELEMENT_Y)
    return ap


def _sae_capture() -> SaeCapture:
    capture = SaeCapture(bssid=_BSSID, ssid="example", ssid_bytes=b"example", client_mac=_CLIENT,
                         method=SaeCommitStatus.HASH_TO_ELEMENT, group=19, captured_at=1765900000,
                         scalar=_SCALAR, element_x=_ELEMENT_X, element_y=_ELEMENT_Y)
    assert store_recovered_state(capture, _STATE)
    return capture


def test_a_commit_in_another_group_is_not_recovered():
    ap = _mediatek_ap()
    ap.sae_commits[_SCALAR_HEX] = replace(ap.sae_commits[_SCALAR_HEX], group=SaeGroup.P384)
    assert recover_sae_capture(ap, _SCALAR_HEX) is None


def test_a_mediatek_commit_is_reported_once():
    detector = SaeCommitDetector()
    ap = _mediatek_ap()
    events = detector.poll(ap, frozenset())
    assert [(e.method, e.scalar_hex, e.client_mac) for e in events] == [(SaeCommitStatus.HASH_TO_ELEMENT, _SCALAR_HEX, _CLIENT)]
    assert events[0].channel == 6 and events[0].ssid == "example"
    assert detector.poll(ap, frozenset()) == []


def test_a_commit_from_another_chipset_is_not_reported():
    detector = SaeCommitDetector()
    assert detector.poll(_mediatek_ap(chipset="Broadcom"), frozenset()) == []


def test_a_commit_is_reported_once_the_chipset_becomes_known():
    detector = SaeCommitDetector()
    ap = _mediatek_ap(chipset=None)
    assert detector.poll(ap, frozenset()) == []
    ap.chipset = "MediaTek"
    assert len(detector.poll(ap, frozenset())) == 1


def test_our_own_elicited_commit_is_marked_reported_but_not_announced():
    detector = SaeCommitDetector()
    ap = _mediatek_ap()
    assert detector.poll(ap, frozenset({_CLIENT})) == []
    assert detector.poll(ap, frozenset()) == []     # stays quiet once the MAC is released


def test_saving_a_commit_writes_the_file_and_indexes_it():
    vault = Vault()
    result = vault.save_sae_commit(_sae_capture())
    assert result.was_new
    assert result.path.name.endswith(SAE_SUFFIX)
    capture = read_sae_capture(result.path)
    assert capture is not None
    assert capture.scalar == _SCALAR and capture.method == SaeCommitStatus.HASH_TO_ELEMENT
    assert capture.client_mac == _CLIENT and capture.ssid_bytes == b"example"
    assert (capture.pwe_x, capture.pwe_y) == _PWE
    assert [c.type for c in vault.persisted(_BSSID)] == [CaptureType.SAE]


def test_saving_the_same_commit_twice_does_not_index_it_twice():
    vault = Vault()
    vault.save_sae_commit(_sae_capture())
    again = vault.save_sae_commit(_sae_capture())
    assert not again.was_new
    assert len(vault.persisted(_BSSID)) == 1


def test_a_saved_commit_is_found_by_the_capture_index():
    vault = Vault()
    vault.save_sae_commit(_sae_capture())
    captures = load_capture_index()[_BSSID]
    assert [c.type for c in captures] == [CaptureType.SAE]
    assert captures[0].ssid == "example" and captures[0].ssid_bytes == b"example"


def test_the_detector_is_wired_into_the_capture_event_detector():
    events = CaptureEventDetector().poll(_mediatek_ap(), frozenset())
    assert [type(e) for e in events] == [SaeCommitCaptured]


def test_the_watcher_saves_a_commit_and_reports_it_once():
    array = WlanArray()
    ap = _mediatek_ap()
    array.access_points[ap.bssid] = ap
    watcher = ApWatcher(Vault())

    reported = [e for e in watcher.poll(array) if isinstance(e, SaeCommitCaptured)]
    assert len(reported) == 1
    assert reported[0].save_result is not None and reported[0].save_result.was_new
    capture = read_sae_capture(reported[0].save_result.path)
    assert capture is not None and (capture.pwe_x, capture.pwe_y) == _PWE
    assert [e for e in watcher.poll(array) if isinstance(e, SaeCommitCaptured)] == []


def test_the_watcher_reports_an_unsaved_commit_while_the_ap_is_hidden():
    array = WlanArray()
    ap = _mediatek_ap(ssid=None)
    ap.ssid_bytes = None
    array.access_points[ap.bssid] = ap
    reported = [e for e in ApWatcher(Vault()).poll(array) if isinstance(e, SaeCommitCaptured)]
    assert len(reported) == 1 and reported[0].save_result is None


def test_a_new_commit_is_auto_cracked(mocker):
    vault = Vault()
    mocker.patch.object(vault.manager, "submit_job")
    vault.save_sae_commit(_sae_capture())
    tool_name, capture, config = vault.manager.submit_job.call_args.args
    assert tool_name is ToolName.SAE_CPU_CRACK and capture.type is CaptureType.SAE
    assert config["default_passwords"] and config["ap_ssid_passwords"]
    assert vault.manager.submit_job.call_args.kwargs == {
        "hashlines": [sae_hashline(_sae_capture())], "auto_crack": True, "hash_mode": HashMode.SAE_H2E}


@pytest.mark.parametrize("has_hash_mode, tool_name", [
    (True, ToolName.HASHCAT), (False, ToolName.SAE_CPU_CRACK)])
def test_auto_crack_with_hashcat_falls_back_to_sae_crack_when_it_lacks_the_mode(
        mocker, monkeypatch, has_hash_mode, tool_name):
    monkeypatch.setattr(Config, "auto_crack", ToolName.HASHCAT)
    monkeypatch.setattr(Config.hashcat, "path", "/usr/bin/hashcat")
    answer = threading.Event()

    def _has_hash_mode(hashcat_exe: str, hash_mode: HashMode) -> bool:
        answer.wait(timeout=10)
        return has_hash_mode

    check = mocker.patch.object(HashcatTool, "has_hash_mode", side_effect=_has_hash_mode)
    vault = Vault()
    mocker.patch.object(vault.manager, "submit_job")

    vault.save_sae_commit(_sae_capture())
    vault.submit_checked_auto_cracks()
    vault.manager.submit_job.assert_not_called()        # hashcat has not answered yet

    answer.set()
    wait([vault._hash_mode_checks[0].has_hash_mode], timeout=10)
    vault.submit_checked_auto_cracks()
    vault.submit_checked_auto_cracks()

    check.assert_called_once_with("/usr/bin/hashcat", HashMode.SAE_H2E)
    vault.manager.submit_job.assert_called_once()
    assert vault.manager.submit_job.call_args.args[0] is tool_name
    assert vault.manager.submit_job.call_args.kwargs == {
        "hashlines": [sae_hashline(_sae_capture())], "auto_crack": True, "hash_mode": HashMode.SAE_H2E}


def test_auto_crack_with_an_unconfigured_hashcat_uses_sae_crack(mocker, monkeypatch):
    monkeypatch.setattr(Config, "auto_crack", ToolName.HASHCAT)
    vault = Vault()
    mocker.patch.object(vault.manager, "submit_job")
    vault.save_sae_commit(_sae_capture())
    assert vault.manager.submit_job.call_args.args[0] is ToolName.SAE_CPU_CRACK


def test_a_public_key_commit_is_not_auto_cracked(mocker):
    vault = Vault()
    mocker.patch.object(vault.manager, "submit_job")
    vault.save_sae_commit(replace(_sae_capture(), method=SaeCommitStatus.HASH_TO_ELEMENT_PUBLIC_KEY))
    vault.manager.submit_job.assert_not_called()


def test_a_commit_is_not_auto_cracked_when_auto_crack_is_off(mocker, monkeypatch):
    monkeypatch.setattr(Config, "auto_crack", None)
    vault = Vault()
    mocker.patch.object(vault.manager, "submit_job")
    vault.save_sae_commit(_sae_capture())
    vault.manager.submit_job.assert_not_called()


def test_re_saving_a_commit_does_not_auto_crack_it_again(mocker):
    vault = Vault()
    vault.save_sae_commit(_sae_capture())
    mocker.patch.object(vault.manager, "submit_job")
    vault.save_sae_commit(_sae_capture())
    vault.manager.submit_job.assert_not_called()


def test_only_an_aps_first_commit_is_auto_cracked(mocker):
    vault = Vault()
    vault.save_sae_commit(_sae_capture())
    mocker.patch.object(vault.manager, "submit_job")
    assert vault.save_sae_commit(replace(_sae_capture(), scalar=_SCALAR + 1)).was_new
    vault.manager.submit_job.assert_not_called()
