"""SaeCpuCrackTool: the capture it accepts, and a job run against a capture whose PWE is stored."""
from pathlib import Path

import pytest

from wifit3.crack import sae
from wifit3.crack.passwords import all_ssid_variants
from wifit3.crack.sae_recovery import store_recovered_state
from wifit3.crack.state_search import rand_and_mask, scalar_of
from wifit3.dot11.mac import str_to_mac
from wifit3.dot11.sae import SaeCommitStatus
from wifit3.dot11.wpa import psk_bytes
from wifit3.models import CaptureType, PersistedCapture, ToolStatus
from wifit3.models.jobs import JobAction, JobState, ToolName
from wifit3.persist.exhaustion import read_exhaustion
from wifit3.persist.meta import read_bssid_metas
from wifit3.persist.sae_capture import (SaeCapture, read_sae_capture, sae_capture_id,
                                       write_sae_capture)
from wifit3.vault.tools.sae_crack import SaeCpuCrackTool, SaeCrackQueue

_STATE = 0x1e1bb039
_BSSID = "02:00:00:00:00:01"
_CLIENT = "02:00:00:00:00:02"
_SSID = b"example"
_PASSPHRASE = "password"


def _capture_with_pwe(status: int, passphrase: str = _PASSPHRASE) -> SaeCapture:
    rand, mask = rand_and_mask(_STATE)
    if status == 126:
        pwe = sae.derive_pwe_from_pt(sae.derive_pt(psk_bytes(passphrase), _SSID),
                                     str_to_mac(_BSSID), str_to_mac(_CLIENT))
    else:
        pwe = sae.derive_pwe_hunting_and_pecking(psk_bytes(passphrase), str_to_mac(_BSSID),
                                                 str_to_mac(_CLIENT))
    element_x, element_y = sae.point_negate(sae.point_multiply(mask, pwe))
    capture = SaeCapture(bssid=_BSSID, ssid="example", ssid_bytes=_SSID, client_mac=_CLIENT,
                         method=SaeCommitStatus(status), group=19, captured_at=1765900000,
                         scalar=scalar_of(rand, mask),
                         element_x=element_x, element_y=element_y)
    assert store_recovered_state(capture, _STATE)
    return capture


def _job_for(tmp_path: Path, status: int, words: list[str],
             passphrase: str = _PASSPHRASE) -> tuple[JobState, PersistedCapture]:
    capture_path = tmp_path / f"example_{_BSSID.replace(':', '-')}_1765900000_sae.json"
    write_sae_capture(_capture_with_pwe(status, passphrase), capture_path)
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("\n".join(words) + "\n", encoding="utf-8")
    job = JobState(job_id="sae_cpu_crack_example_1", tool_name=ToolName.SAE_CPU_CRACK,
                   capture_path=str(capture_path), hashlines_path="",
                   status=ToolStatus.QUEUED, progress_msg="",
                   config={"wordlists": [str(wordlist)], "processes": 1,
                           "ap_ssid_passwords": False})
    return job, PersistedCapture(type=CaptureType.SAE, timestamp=1765900000,
                                 path=str(capture_path), bssid=_BSSID, ssid="example")


def _run_to_completion(tool: SaeCpuCrackTool, job: JobState):
    """Poll as the manager does, so a queue of several entries runs through to its verdict."""
    for _ in range(10):
        run = tool._runs.get(job.job_id)
        if run is not None:
            run.thread.join(timeout=30)
        result = tool.poll_status(job)
        if result.status != ToolStatus.RUNNING:
            return result
    raise AssertionError("the job never settled")


def test_the_tool_is_never_offered_for_hashlines():
    tool = SaeCpuCrackTool()
    assert tool.capture_types == frozenset({CaptureType.SAE})
    assert tool.can_crack([]) is False


def test_it_is_registered_with_the_job_manager():
    from wifit3.persist.vault import Vault
    tools = Vault().manager.tools
    assert ToolName.SAE_CPU_CRACK in tools
    assert tools[ToolName.SAE_CPU_CRACK].capture_types == frozenset({CaptureType.SAE})


@pytest.mark.parametrize("status", [126, 0])
def test_a_stored_pwe_cracks(tmp_path: Path, status: int):
    tool = SaeCpuCrackTool()
    job, capture = _job_for(tmp_path, status, ["letmein11", "hunter222", _PASSPHRASE, "nope1234"])
    tool.launch(job, capture)
    result = _run_to_completion(tool, job)
    assert result.status == ToolStatus.SUCCESS
    assert result.keys == (_PASSPHRASE,)


def test_a_password_that_is_not_utf8_cracks(tmp_path: Path):
    psk = "$HEX[636166e931323334]"
    tool = SaeCpuCrackTool()
    job, capture = _job_for(tmp_path, 0, [psk], passphrase=psk)
    tool.launch(job, capture)
    assert _run_to_completion(tool, job).keys == (psk,)


def test_an_exhausted_wordlist_reports_not_found(tmp_path: Path):
    tool = SaeCpuCrackTool()
    job, capture = _job_for(tmp_path, 126, ["letmein11", "hunter222", "nope1234"])
    tool.launch(job, capture)
    result = _run_to_completion(tool, job)
    assert result.status == ToolStatus.FAILURE
    assert result.keys == ()


def test_an_old_capture_without_a_pwe_ends_with_an_error(tmp_path: Path):
    tool = SaeCpuCrackTool()
    job, capture = _job_for(tmp_path, 126, ["password"])
    stored = read_sae_capture(Path(job.capture_path))
    stored.lfsr_state = stored.mask = stored.pwe_x = stored.pwe_y = None
    write_sae_capture(stored, Path(job.capture_path))
    tool.launch(job, capture)
    result = _run_to_completion(tool, job)
    assert result.status == ToolStatus.ERROR
    assert result.value == "Commit may not be crackable: click check in the Vault"


def test_launching_on_a_file_that_is_not_a_capture_is_refused(tmp_path: Path):
    tool = SaeCpuCrackTool()
    job, capture = _job_for(tmp_path, 126, ["password"])
    Path(job.capture_path).write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="Not a readable SAE capture"):
        tool.launch(job, capture)


def test_a_running_crack_can_be_paused_and_skipped():
    tool = SaeCpuCrackTool()
    queue = SaeCrackQueue(wordlists=["a", "b"], identities=["", ""])
    cracking = tool._running_actions(queue, "Running (3.00%)")
    assert JobAction.PAUSE in cracking and JobAction.SKIP in cracking


def test_the_aps_own_ssid_variants_are_tried_without_any_wordlist(tmp_path: Path):
    variant = all_ssid_variants([(_SSID, _BSSID)])[0]
    capture_path = tmp_path / f"example_{_BSSID.replace(':', '-')}_1765900000_sae.json"
    write_sae_capture(_capture_with_pwe(0, passphrase=variant), capture_path)
    job = JobState(job_id="sae_variants_1", tool_name=ToolName.SAE_CPU_CRACK,
                   capture_path=str(capture_path), hashlines_path="",
                   status=ToolStatus.QUEUED, progress_msg="",
                   config={"wordlists": [], "processes": 1, "ap_ssid_passwords": True})
    capture = PersistedCapture(type=CaptureType.SAE, timestamp=1765900000,
                               path=str(capture_path), bssid=_BSSID, ssid="example")
    tool = SaeCpuCrackTool()
    tool.launch(job, capture)
    result = _run_to_completion(tool, job)
    assert result.status == ToolStatus.SUCCESS
    assert result.keys == (variant,)


def test_an_eap_identity_cracks_the_commit(tmp_path: Path):
    tool = SaeCpuCrackTool()
    job, capture = _job_for(tmp_path, 0, [], passphrase="3A94D2B4FC")
    job.config = {"wordlists": [], "processes": 1, "ap_ssid_passwords": False, "eap_identities": ["3A94D2B4FC"]}
    tool.launch(job, capture)
    assert _run_to_completion(tool, job).keys == ("3A94D2B4FC",)


def test_no_wordlist_and_no_password_source_is_refused(tmp_path: Path):
    tool = SaeCpuCrackTool()
    job, capture = _job_for(tmp_path, 126, ["password"])
    job.config = {"wordlists": [], "ap_ssid_passwords": False}
    with pytest.raises(ValueError, match="No passwords to try"):
        tool.launch(job, capture)


def test_an_exhausted_wordlist_is_recorded_against_the_commit(tmp_path: Path):
    """The .meta record keys on the Commit's capture id, so a second run can read it back and the
    hashline lists, which look up hashline ids, never see it."""
    tool = SaeCpuCrackTool()
    job, capture = _job_for(tmp_path, 126, ["letmein11", "hunter222"])
    tool.launch(job, capture)
    assert _run_to_completion(tool, job).status == ToolStatus.FAILURE

    stored = read_sae_capture(Path(job.capture_path))
    exhausted = read_exhaustion(read_bssid_metas(_BSSID), [sae_capture_id(stored)])
    assert [e.exhausted_hashlines for e in exhausted.values()] == [1]
    assert read_exhaustion(read_bssid_metas(_BSSID), ["0" * 16]) == {}

