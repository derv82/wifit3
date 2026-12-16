"""Unit tests for ui/capture_log.py: short_sta and the job-end log line. The per-field EAPOL
markup moved out and is covered via the EAPOL aggregator."""
from rich.text import Text

from wifit3.models.jobs import JobState, ToolStatus
from wifit3.persist.ap_state import PasswordStatus
from wifit3.ui.capture_log import job_finished_markup, short_sta
from wifit3.vault.tools.sae_crack import NO_STATE_ERROR


def test_short_sta_trims_to_last_three_octets():
    assert short_sta("11:22:33:44:55:66") == "…44:55:66"
    assert short_sta("") == "…"


def _job(status: ToolStatus, progress_msg: str = "", key=None, auto_crack: bool = False) -> JobState:
    return JobState(job_id="j", tool_name="sae_cpu_crack", capture_path="c", hashlines_path="h",
                    status=status, progress_msg=progress_msg, key=key, auto_crack=auto_crack)


def test_an_auto_crack_success_names_auto_crack_and_the_ap():
    line = job_finished_markup(_job(ToolStatus.SUCCESS, key="hunter22", auto_crack=True), "SAE Crack",
                               PasswordStatus.CURRENT, "MyAP")
    assert Text.from_markup(line).plain == "Auto-crack SAE Crack recovered MyAP  ✓ PSK: hunter22 "


def test_a_stale_success_says_stale():
    line = job_finished_markup(_job(ToolStatus.SUCCESS, key="hunter22"), "CPU Crack", PasswordStatus.STALE, None)
    assert Text.from_markup(line).plain == "CPU Crack recovered  ✓ PSK: hunter22 (stale) "


def test_a_failure_names_what_was_exhausted():
    line = job_finished_markup(_job(ToolStatus.FAILURE, "3 wordlists"), "CPU Crack", None, "MyAP")
    assert Text.from_markup(line).plain == "CPU Crack exhausted 3 wordlists for MyAP  Key not in wordlist "


def test_an_sae_commit_without_bad_prng_is_not_crackable():
    line = job_finished_markup(_job(ToolStatus.ERROR, NO_STATE_ERROR), "SAE Crack", None, "MyAP")
    assert Text.from_markup(line).plain == f"SAE Crack on MyAP  ✗ Capture not crackable  {NO_STATE_ERROR}"


def test_an_error_without_an_ap_shows_the_message():
    line = job_finished_markup(_job(ToolStatus.ERROR, "hashcat exited with code 255"), "Hashcat", None, None)
    assert Text.from_markup(line).plain == "Hashcat error: hashcat exited with code 255"
