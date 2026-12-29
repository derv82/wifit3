import threading
from pathlib import Path

import pytest

from wifit3.crack import wpa_psk
from wifit3.crack.hc22000_format import parse_hc22000, pmkid_hashline
from wifit3.crack.passwords import ssid_passwords
from wifit3.dot11 import wpa
from wifit3.dot11.eapol import eapol_key
from wifit3.dot11.wpa import (
    KCK_LEN,
    derive_ptk,
    derive_ptk_sha256,
    eapol_mic,
    eapol_mic_aes_cmac,
    eapol_mic_hmac_md5,
)
from wifit3.models import Handshake, PersistedCapture, ToolResult, ToolStatus
from wifit3.models.access_point import CaptureType
from wifit3.models.jobs import JobAction, JobState
from wifit3.persist.config import Config
from wifit3.persist.meta import read_bssid_metas
from wifit3.persist.exhaustion import (capture_hashline_ids, read_exhaustion,
                                       wordlist_identity)
from wifit3.vault.tools.cpu_crack import CpuCrackTool

# hashcat wiki example_hashes, mode 22000 (password "hashcat!", essid "hashcat-essid").
_HASHCAT_PMKID_LINE = (
    "WPA*01*4d4fe7aac3a2cecab195321ceb99a7d0*fc690c158264*f4747f87f9f4"
    "*686173686361742d6573736964***")
_UNCRACKABLE_PMKID_LINE = (
    "WPA*01*00000000000000000000000000000000*fc690c158264*f4747f87f9f4"
    "*686173686361742d6573736964***")
# ESSID "ab": too short for any numbered SSID variant, so it has only a few dozen.
_UNCRACKABLE_SHORT_ESSID_LINE = (
    "WPA*01*00000000000000000000000000000000*fc690c158264*f4747f87f9f4*6162***")
_JOIN_SECONDS = 10.0


@pytest.fixture
def tool() -> CpuCrackTool:
    return CpuCrackTool()


def _write(path: Path, lines: list[str]) -> str:
    path.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
    return str(path)


def _launch(tool: CpuCrackTool, tmp_path: Path, hashlines: list[str],
            wordlists: list[list[str]], job_id: str = "job",
            extra_passwords: list[str] | None = None, ap_ssid_passwords: bool = False) -> JobState:
    capture_path = _write(tmp_path / f"{job_id}.hc22000", hashlines)
    paths = [_write(tmp_path / f"{job_id}_words{i}.txt", words) for i, words in enumerate(wordlists)]
    config: dict = {"wordlists": paths, "ap_ssid_passwords": ap_ssid_passwords}
    if extra_passwords is not None:
        config["extra_passwords"] = extra_passwords
    job = JobState(job_id=job_id, tool_name="cpu_crack", capture_path=capture_path, hashlines_path=capture_path,
                   status=ToolStatus.RUNNING, progress_msg="", config=config)
    tool.launch(job, PersistedCapture(type=CaptureType.PMKID, timestamp=0, path=capture_path,
                                      bssid="fc:69:0c:15:82:64"))
    return job


def _join(tool: CpuCrackTool, job: JobState) -> None:
    thread = tool._runs[job.job_id].thread
    thread.join(timeout=_JOIN_SECONDS)
    assert not thread.is_alive()


def _poll_finished(tool: CpuCrackTool, job: JobState) -> ToolResult:
    _join(tool, job)
    return tool.poll_status(job)


def _gate_pmk(mocker) -> tuple[threading.Event, threading.Event]:
    """Patch ``wpa.derive_pmk`` so the worker blocks inside its first PMK until released."""
    entered, release = threading.Event(), threading.Event()
    real_pmk = wpa.derive_pmk

    def gated(psk: str, ssid: bytes) -> bytes:
        entered.set()
        release.wait(_JOIN_SECONDS)
        return real_pmk(psk, ssid)

    mocker.patch("wifit3.dot11.wpa.derive_pmk", side_effect=gated)
    return entered, release


def test_cpu_crack_can_crack_any_hashlines_but_not_none(tool):
    assert tool.can_crack([parse_hc22000(_HASHCAT_PMKID_LINE)])
    assert not tool.can_crack([])


@pytest.mark.parametrize("key_descriptor_version", [1, 2, 3])
def test_cpu_crack_corrects_an_anonce_for_every_key_version(
        tool, tmp_path, key_descriptor_version):
    ssid = b"nonce-net"
    password = "nonce-secret"
    pmk = wpa.derive_pmk(password, ssid)
    mac_ap, mac_sta = bytes.fromhex("112233445566"), bytes.fromhex("aabbccddeeff")
    snonce = bytes.fromhex("5b" * 32)
    true = bytes.fromhex("a0" * 28) + (1000).to_bytes(4, "big")
    stored = bytes.fromhex("a0" * 28) + (1001).to_bytes(4, "big")
    frame = eapol_key(key_info=0x0108 | key_descriptor_version, key_len=0, replay=1,
                      nonce=snonce)
    if key_descriptor_version == 1:
        kck = derive_ptk(pmk, mac_ap, mac_sta, true, snonce, KCK_LEN)
        mic = eapol_mic_hmac_md5(kck, frame)
    elif key_descriptor_version == 2:
        kck = derive_ptk(pmk, mac_ap, mac_sta, true, snonce, KCK_LEN)
        mic = eapol_mic(kck, frame)
    else:
        kck = derive_ptk_sha256(pmk, mac_ap, mac_sta, true, snonce, KCK_LEN)
        mic = eapol_mic_aes_cmac(kck, frame)
    line = (f"WPA*02*{mic.hex()}*{mac_ap.hex()}*{mac_sta.hex()}*{ssid.hex()}"
            f"*{stored.hex()}*{frame.hex()}*80")

    job = _launch(tool, tmp_path, [line], [["wrong-password", password]])

    assert _poll_finished(tool, job).keys == (password,)


def test_cpu_crack_finds_a_stored_psk_sha256_pmkid(tool, tmp_path):
    ssid = "sha256-net"
    pmk = wpa.derive_pmk("sha256-secret", ssid.encode())
    hs = Handshake(bssid="11:22:33:44:55:66", client_mac="aa:bb:cc:dd:ee:ff",
                   pmkid=wpa_psk.sha256_pmkid(pmk, bytes.fromhex("112233445566"),
                                              bytes.fromhex("aabbccddeeff")))
    hs.pmkid_akm = 6
    line = pmkid_hashline(ssid.encode("utf-8"), hs)
    assert line is not None and line.endswith("***03")

    job = _launch(tool, tmp_path, [line], [["nope", "sha256-secret"]])

    assert _poll_finished(tool, job).keys == ("sha256-secret",)


def test_cpu_crack_finds_the_hashcat_example_key(tool, tmp_path):
    job = _launch(tool, tmp_path, [_HASHCAT_PMKID_LINE], [["wrongpass1", "hashcat!"]])

    result = _poll_finished(tool, job)

    assert result.status == ToolStatus.SUCCESS
    assert result.value == "Cracked! Keys: hashcat!"
    assert (result.keys, result.percent) == (("hashcat!",), 100.0)


def test_cpu_crack_reports_not_found_once_the_wordlist_is_exhausted(tool, tmp_path):
    job = _launch(tool, tmp_path, [_HASHCAT_PMKID_LINE], [["wrongpass1", "wrongpass2"]])

    result = _poll_finished(tool, job)

    assert result.status == ToolStatus.FAILURE
    assert result.value == "job_words0.txt"
    assert result.percent == 100.0


def test_cpu_crack_moves_on_to_the_next_wordlist(tool, tmp_path):
    job = _launch(tool, tmp_path, [_HASHCAT_PMKID_LINE], [["wrongpass1"], ["hashcat!"]])

    moved_on = _poll_finished(tool, job)
    assert moved_on.status == ToolStatus.RUNNING
    assert moved_on.value.endswith(" · job_words1.txt (2/2)")
    assert (moved_on.percent, moved_on.detail) == (None, "job_words1.txt (2/2)")

    assert _poll_finished(tool, job).status == ToolStatus.SUCCESS


def test_cpu_crack_tries_probed_ssid_variants_before_the_wordlist(tool, tmp_path, mocker):
    probed_ssid, psk = "CafeGuest", "CafeGuest123"
    mac_ap, mac_sta = bytes.fromhex("fc690c158264"), bytes.fromhex("f4747f87f9f4")
    essid = b"hashcat-essid"
    pmkid = wpa_psk.pmkid(wpa.derive_pmk(psk, essid), mac_ap, mac_sta)
    line = f"WPA*01*{pmkid.hex()}*{mac_ap.hex()}*{mac_sta.hex()}*{essid.hex()}***"
    pmk_spy = mocker.patch("wifit3.dot11.wpa.derive_pmk", wraps=wpa.derive_pmk)

    job = _launch(tool, tmp_path, [line], [["wrongpass1"]], extra_passwords=[probed_ssid])
    result = _poll_finished(tool, job)

    assert result.value == f"Cracked! Keys: {psk}"
    tried = [call.args[0] for call in pmk_spy.call_args_list]
    expected = ssid_passwords([probed_ssid])
    assert tried == expected[:expected.index(psk) + 1]


def test_an_eap_identity_cracks_the_hashline(tool, tmp_path):
    job = _launch_with(tool, tmp_path, [_HASHCAT_PMKID_LINE], eap_identities=["hashcat!@corp.example"],
                       ap_ssid_passwords=False)
    assert _poll_finished(tool, job).value == "Cracked! Keys: hashcat!"


def test_cpu_crack_derives_one_pmk_per_password_and_essid(tool, tmp_path, mocker):
    pmk_spy = mocker.patch("wifit3.dot11.wpa.derive_pmk", wraps=wpa.derive_pmk)

    first = _launch(tool, tmp_path, [_HASHCAT_PMKID_LINE, _UNCRACKABLE_PMKID_LINE],
                    [["wrongpass1"]], job_id="first")
    assert _poll_finished(tool, first).status == ToolStatus.FAILURE
    assert pmk_spy.call_count == len({call.args for call in pmk_spy.call_args_list})


def test_cpu_crack_stop_ends_the_job_as_stopped(tool, tmp_path, mocker):
    entered, release = _gate_pmk(mocker)
    job = _launch(tool, tmp_path, [_HASHCAT_PMKID_LINE], [["wrongpass1", "hashcat!"]])
    assert entered.wait(_JOIN_SECONDS)

    assert tool.apply(JobAction.STOP, job) is True
    assert tool.poll_status(job).actions == JobAction.STOP
    release.set()

    result = _poll_finished(tool, job)
    assert result.status == ToolStatus.STOPPED


def test_cpu_crack_refuses_pause_once_the_worker_has_ended(tool, tmp_path):
    job = _launch(tool, tmp_path, [_HASHCAT_PMKID_LINE], [["wrongpass1"]])
    _join(tool, job)

    assert tool.apply(JobAction.PAUSE, job) is False


def test_cpu_crack_launch_rejects_a_capture_without_hashlines(tool, tmp_path):
    with pytest.raises(ValueError):
        _launch(tool, tmp_path, ["not a hashline"], [["wrongpass1"]])


def test_auto_crack_config_uses_the_saved_cpu_crack_wordlists():
    Config.cpu_crack.wordlists = ["/dicts/small.txt"]
    Config.hashcat.wordlists = ["/dicts/rockyou.txt"]
    Config.cpu_crack.default_passwords = False
    assert CpuCrackTool().auto_crack_config() == {
        "wordlists": ["/dicts/small.txt"], "default_passwords": False,
        "ap_ssid_passwords": True, "probed_ssid_passwords": True}


def test_auto_crack_config_is_none_without_a_wordlist_or_password_source():
    Config.cpu_crack.wordlists = []
    Config.cpu_crack.default_passwords = False
    Config.cpu_crack.ap_ssid_passwords = False
    Config.cpu_crack.probed_ssid_passwords = False
    assert CpuCrackTool().auto_crack_config() is None


def _launch_with(tool: CpuCrackTool, tmp_path: Path, hashlines: list[str], **config) -> JobState:
    capture_path = _write(tmp_path / "sources.hc22000", hashlines)
    job = JobState(job_id="sources", tool_name="cpu_crack", capture_path=capture_path, hashlines_path=capture_path,
                   status=ToolStatus.RUNNING, progress_msg="", config={"wordlists": [], **config})
    tool.launch(job, PersistedCapture(type=CaptureType.PMKID, timestamp=0, path=capture_path,
                                      bssid="fc:69:0c:15:82:64"))
    return job


def test_a_job_without_wordlist_files_cracks_from_the_ssid_passwords(tool, tmp_path):
    job = _launch_with(tool, tmp_path, [_HASHCAT_PMKID_LINE], extra_passwords=["hashcat!"],
                       ap_ssid_passwords=False)
    result = _poll_finished(tool, job)
    assert result.status == ToolStatus.SUCCESS and result.keys == ("hashcat!",)


@pytest.mark.parametrize("ticked", [True, False])
def test_default_passwords_box_runs_the_default_list_before_the_wordlists(tool, tmp_path, mocker,
                                                                         ticked):
    default = tmp_path / "default_passwords.txt"
    default.write_text("hashcat!\n", encoding="utf-8")
    mocker.patch("wifit3.vault.tools.cpu_crack.DEFAULT_PASSWORDS_PATH", default)
    wordlist = _write(tmp_path / "words.txt", ["unrelated"])
    job = _launch_with(tool, tmp_path, [_HASHCAT_PMKID_LINE], wordlists=[wordlist],
                       default_passwords=ticked, ap_ssid_passwords=False)
    result = _poll_finished(tool, job)
    assert (result.status == ToolStatus.SUCCESS) is ticked


def test_a_job_with_no_password_source_refuses_to_launch(tool, tmp_path):
    with pytest.raises(ValueError, match="No passwords to try"):
        _launch_with(tool, tmp_path, [_HASHCAT_PMKID_LINE], default_passwords=False,
                     ap_ssid_passwords=False)


def _capture_exhaustion(job: JobState) -> set[str]:
    return set(read_exhaustion(read_bssid_metas("fc:69:0c:15:82:64"), capture_hashline_ids(job.capture_path)))


def test_skip_moves_from_the_ssid_passwords_to_the_wordlist_without_recording_them(tool, tmp_path,
                                                                                  mocker):
    entered, release = _gate_pmk(mocker)
    wordlist = _write(tmp_path / "words.txt", ["unrelated"])
    job = _launch_with(tool, tmp_path, [_UNCRACKABLE_SHORT_ESSID_LINE], wordlists=[wordlist],
                       ap_ssid_passwords=True)
    assert entered.wait(_JOIN_SECONDS)
    running = tool.poll_status(job)
    assert running.detail == "SSID passwords (1/2)"
    assert running.actions == JobAction.STOP | JobAction.SKIP | JobAction.PAUSE

    assert tool.apply(JobAction.SKIP, job) is True
    release.set()
    skipped = _poll_finished(tool, job)
    assert (skipped.status, skipped.detail) == (ToolStatus.RUNNING, "words.txt (2/2)")
    assert _capture_exhaustion(job) == set()

    assert _poll_finished(tool, job).value == "words.txt"
    assert _capture_exhaustion(job) == {wordlist_identity(wordlist)}


def test_exhausted_probed_ssid_passwords_alone_record_nothing(tool, tmp_path):
    wordlist = _write(tmp_path / "words.txt", ["unrelated"])
    job = _launch_with(tool, tmp_path, [_UNCRACKABLE_SHORT_ESSID_LINE], wordlists=[wordlist],
                       ap_ssid_passwords=False, extra_passwords=["CafeGuest"])

    assert _poll_finished(tool, job).detail == "words.txt (2/2)"
    assert _capture_exhaustion(job) == set()
    assert _poll_finished(tool, job).status == ToolStatus.FAILURE
    assert _capture_exhaustion(job) == {wordlist_identity(wordlist)}
