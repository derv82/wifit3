import email.message
import io
import json
import time
import urllib.error
from unittest.mock import MagicMock

import pytest

from wifit3.crack.hc22000_format import parse_hc22000
from wifit3.models import CaptureType, JobAction, JobState, PersistedCapture, ToolStatus
from wifit3.persist.config import Config
from wifit3.vault.manager import JobManager
from wifit3.vault.tools import flamejob as fj
from wifit3.vault.tools import flamejob_api as api_module
from wifit3.vault.tools.flamejob_api import (FlamejobApi, FlamejobError, FlamejobUnreachable,
                                             JobStatus, ServerWordlist, server_base)

_ESSID = "test".encode().hex()
_PMKID = f"WPA*01*{'11' * 16}*020000000a01*020000000b02*{_ESSID}***"
_EAPOL = f"WPA*02*{'22' * 16}*020000000a01*020000000b02*{_ESSID}*{'33' * 32}*{'44' * 60}*00"
_FT_PMKID = f"WPA*03*{'55' * 16}*020000000a01*020000000b02*{_ESSID}****a1b2*{'66' * 6}*{'77' * 6}"
_HASHLIST_ID = "6f1c0d3a-0000-4000-8000-000000000040"
_JOB_ID = "6f1c0d3a-0000-4000-8000-000000000050"
_WORDLIST_ID = "6f1c0d3a-0000-4000-8000-000000000001"


class FakeApi:
    """Scripted server: ``status`` and ``cracked`` are what the next poll sees."""

    def __init__(self) -> None:
        self.uploaded: list[str] = []
        self.hashlists: list[tuple[str, bool]] = []
        self.jobs: list[tuple[str, str, str]] = []
        self.cancelled: list[str] = []
        self.status = JobStatus(state="queued", progress=0.0, cracked=0, total=1)
        self.cracked: list[str] = []
        self.poll_error: Exception | None = None
        self.setup_error: Exception | None = None

    def create_hashlist(self, name, sensitive) -> str:
        if self.setup_error:
            raise self.setup_error
        self.hashlists.append((name, sensitive))
        return _HASHLIST_ID

    def upload_hashes(self, hashlist_id, hashlines) -> None:
        self.uploaded = hashlines

    def create_job(self, name, hashlist_id, wordlist_id) -> str:
        self.jobs.append((name, hashlist_id, wordlist_id))
        return _JOB_ID

    def job_status(self, job_id) -> JobStatus:
        if self.poll_error:
            raise self.poll_error
        return self.status

    def cracked_keys(self, hashlist_id) -> list[str]:
        return self.cracked

    def cancel_job(self, job_id) -> None:
        self.cancelled.append(job_id)


@pytest.fixture
def server(monkeypatch):
    fake = FakeApi()
    monkeypatch.setattr(fj, "FlamejobApi", lambda url, api_key, ca_bundle: fake)
    monkeypatch.setattr(fj, "POLL_SECONDS", 0.01)
    monkeypatch.setattr(Config.flamejob, "url", "http://server:8443")
    monkeypatch.setattr(Config.flamejob, "api_key", "fj_key")
    monkeypatch.setattr(Config.flamejob, "wordlist_id", None)
    monkeypatch.setattr(Config.flamejob, "wordlist_name", None)
    monkeypatch.setattr(Config.flamejob, "sensitive", True)
    return fake


def _capture(tmp_path, *lines: str) -> PersistedCapture:
    path = tmp_path / "test.hc22000"
    path.write_text("\n".join(lines) + "\n")
    return PersistedCapture(type=CaptureType.HS, timestamp=0, path=str(path),
                            bssid="aa:bb:cc:dd:ee:ff", ssid="test")


def _job(capture: PersistedCapture, sensitive: bool = True) -> JobState:
    return JobState(job_id="job", tool_name="flamejob", capture_path=capture.path,
                    hashlines_path=capture.path, status=ToolStatus.RUNNING, progress_msg="",
                    config={"wordlist_id": _WORDLIST_ID, "wordlist_name": "rockyou.txt",
                            "sensitive": sensitive})


def _launched(server, tmp_path, *lines: str, sensitive: bool = True):
    tool, capture = fj.FlamejobTool(), _capture(tmp_path, *(lines or (_PMKID,)))
    job = _job(capture, sensitive)
    tool.launch(job, capture)
    return tool, job


def _poll_until(tool, job, predicate):
    deadline = time.monotonic() + 5
    result = None
    while time.monotonic() < deadline:
        result = tool.poll_status(job)
        if predicate(result):
            return result
        time.sleep(0.01)
    raise AssertionError(f"last result: {result}")


def _finished(result) -> bool:
    return result.status != ToolStatus.RUNNING


def test_launch_creates_a_sensitive_hashlist_and_a_straight_job_on_the_wordlist(server, tmp_path):
    tool, job = _launched(server, tmp_path)
    _poll_until(tool, job, lambda r: r.value == "Waiting for an agent")

    assert server.hashlists == [("wifit3 test", True)]
    assert server.jobs == [("wifit3 test", _HASHLIST_ID, _WORDLIST_ID)]
    assert (job.api_id, job.tool_state["hashlist_id"]) == (_JOB_ID, _HASHLIST_ID)


def test_sensitive_can_be_turned_off_per_job(server, tmp_path):
    tool, job = _launched(server, tmp_path, sensitive=False)
    _poll_until(tool, job, lambda r: r.value == "Waiting for an agent")

    assert server.hashlists == [("wifit3 test", False)]


def test_only_wpa01_and_wpa02_lines_are_uploaded_once_each(server, tmp_path):
    tool, job = _launched(server, tmp_path, _PMKID, _FT_PMKID, _EAPOL, _PMKID)
    _poll_until(tool, job, lambda r: r.value == "Waiting for an agent")

    assert server.uploaded == [_PMKID, _EAPOL]


def test_ft_only_hashlines_are_not_crackable(server):
    assert not fj.FlamejobTool().can_crack([parse_hc22000(_FT_PMKID)])
    assert fj.FlamejobTool().can_crack([parse_hc22000(_FT_PMKID), parse_hc22000(_EAPOL)])


def test_running_job_reports_its_progress(server, tmp_path):
    tool, job = _launched(server, tmp_path)
    server.status = JobStatus(state="running", progress=0.25, cracked=0, total=1)

    result = _poll_until(tool, job, lambda r: r.percent is not None)

    assert (result.value, result.percent, result.detail, result.actions) == (
        "Running (25.00%)", 25.0, "rockyou.txt", JobAction.STOP)


def test_completed_job_succeeds_with_its_key(server, tmp_path):
    tool, job = _launched(server, tmp_path)
    server.status = JobStatus(state="completed", progress=1.0, cracked=1, total=1)
    server.cracked = ["secret-psk"]

    result = _poll_until(tool, job, _finished)

    assert (result.status, result.keys) == (ToolStatus.SUCCESS, ("secret-psk",))


def test_exhausted_job_with_a_key_succeeds(server, tmp_path):
    """An M1+M2 line can hold a client's wrong password, so a cracked AP often ends exhausted."""
    tool, job = _launched(server, tmp_path, _PMKID, _EAPOL)
    server.status = JobStatus(state="exhausted", progress=1.0, cracked=1, total=2)
    server.cracked = ["secret-psk"]

    assert _poll_until(tool, job, _finished).status == ToolStatus.SUCCESS


def test_exhausted_job_without_a_key_fails_naming_the_wordlist(server, tmp_path):
    tool, job = _launched(server, tmp_path)
    server.status = JobStatus(state="exhausted", progress=1.0, cracked=0, total=1)

    result = _poll_until(tool, job, _finished)

    assert (result.status, result.value) == (ToolStatus.FAILURE, "rockyou.txt")


def test_completed_job_whose_keys_cannot_be_read_is_an_error(server, tmp_path):
    tool, job = _launched(server, tmp_path)
    server.status = JobStatus(state="completed", progress=1.0, cracked=1, total=1)

    assert _poll_until(tool, job, _finished).status == ToolStatus.ERROR


@pytest.mark.parametrize("state, status", [("cancelled", ToolStatus.STOPPED),
                                           ("error", ToolStatus.ERROR)])
def test_job_ended_on_the_server(server, tmp_path, state, status):
    tool, job = _launched(server, tmp_path)
    server.status = JobStatus(state=state, progress=0.5, cracked=0, total=1)

    assert _poll_until(tool, job, _finished).status == status


def test_server_error_ends_the_job_with_its_message(server, tmp_path):
    server.setup_error = FlamejobError("HTTP 403 from http://server:8443: forbidden")
    tool, job = _launched(server, tmp_path)

    result = _poll_until(tool, job, _finished)

    assert (result.status, result.value) == (ToolStatus.ERROR,
                                             "HTTP 403 from http://server:8443: forbidden")


def test_unreachable_server_while_polling_keeps_the_job_running(server, tmp_path):
    server.poll_error = FlamejobUnreachable("Cannot reach http://server:8443: refused")
    tool, job = _launched(server, tmp_path)

    assert _poll_until(tool, job, lambda r: r.value.startswith("Cannot reach")).status \
        == ToolStatus.RUNNING
    server.poll_error = None
    server.status = JobStatus(state="completed", progress=1.0, cracked=1, total=1)
    server.cracked = ["secret-psk"]
    assert _poll_until(tool, job, _finished).keys == ("secret-psk",)


def test_stop_cancels_the_server_job(server, tmp_path):
    tool, job = _launched(server, tmp_path)
    _poll_until(tool, job, lambda r: r.value == "Waiting for an agent")

    assert tool.apply(JobAction.STOP, job)
    assert _poll_until(tool, job, _finished).status == ToolStatus.STOPPED
    assert server.cancelled == [_JOB_ID]


def test_relaunched_app_polls_the_existing_job(server, tmp_path):
    job = _job(_capture(tmp_path, _PMKID))
    job.api_id = _JOB_ID
    job.tool_state.update(hashlist_id=_HASHLIST_ID, server="http://server:8443")
    server.status = JobStatus(state="completed", progress=1.0, cracked=1, total=1)
    server.cracked = ["secret-psk"]

    result = _poll_until(fj.FlamejobTool(), job, _finished)

    assert result.keys == ("secret-psk",)
    assert server.jobs == []


def test_job_on_another_server_is_not_adopted(server, tmp_path):
    job = _job(_capture(tmp_path, _PMKID))
    job.api_id = _JOB_ID
    job.tool_state.update(hashlist_id=_HASHLIST_ID, server="http://old-server:8443")

    result = fj.FlamejobTool().poll_status(job)

    assert (result.status, result.value) == (
        ToolStatus.ERROR, "flamejob URL changed since this job started on http://old-server:8443")


def test_job_without_a_server_job_cannot_be_adopted(server, tmp_path):
    assert fj.FlamejobTool().poll_status(_job(_capture(tmp_path, _PMKID))).status \
        == ToolStatus.ERROR


def test_launch_records_the_server_but_not_the_api_key(server, tmp_path, monkeypatch):
    monkeypatch.setattr(Config.flamejob, "api_key", "fj_SECRET")
    tool, job = _launched(server, tmp_path)
    _poll_until(tool, job, lambda r: r.value == "Waiting for an agent")

    assert job.tool_state["server"] == "http://server:8443"
    assert "fj_SECRET" not in json.dumps(job.to_dict())


def test_manager_adopts_a_running_flamejob_job(server, tmp_path, mocker):
    mocker.patch("wifit3.vault.manager.JobManager._save")
    mocker.patch("wifit3.vault.manager.JobManager._load")
    manager = JobManager(MagicMock())
    job = _job(_capture(tmp_path, _PMKID))
    job.api_id = _JOB_ID
    job.tool_state.update(hashlist_id=_HASHLIST_ID, server="http://server:8443")
    manager.jobs[job.job_id] = job

    manager.reconcile_on_startup()

    assert job.status == ToolStatus.RUNNING


def test_manager_offers_the_flamejob_tool(mocker):
    mocker.patch("wifit3.vault.manager.JobManager._load")
    assert JobManager(MagicMock()).tools["flamejob"].label == "Flamejob"


def test_auto_crack_config_needs_server_key_and_wordlist(server, monkeypatch):
    assert fj.FlamejobTool().auto_crack_config() is None
    monkeypatch.setattr(Config.flamejob, "wordlist_id", _WORDLIST_ID)
    monkeypatch.setattr(Config.flamejob, "wordlist_name", "rockyou.txt")

    assert fj.FlamejobTool().auto_crack_config() == {
        "wordlist_id": _WORDLIST_ID, "wordlist_name": "rockyou.txt", "sensitive": True}


# ----- REST client ------------------------------------------------------------


def _answer(monkeypatch, *responses):
    """Each urlopen call returns the next response; returns the requests sent."""
    sent = []
    queue = list(responses)

    def urlopen(request, timeout, context=None):
        sent.append(request)
        response = queue.pop(0)
        if isinstance(response, Exception):
            raise response
        return io.BytesIO(response if isinstance(response, bytes) else json.dumps(response).encode())

    monkeypatch.setattr(api_module.urllib.request, "urlopen", urlopen)
    return sent


def _problem(code: int, detail: str) -> urllib.error.HTTPError:
    body = json.dumps({"type": "https://flamejob/errors/x", "title": "x", "status": code,
                       "detail": detail}).encode()
    return urllib.error.HTTPError("http://server:8443/x", code, "x", email.message.Message(),
                                  io.BytesIO(body))


def test_every_request_sends_the_key_as_a_bearer_token(monkeypatch):
    sent = _answer(monkeypatch, {"id": "u", "username": "nick", "roles": ["operator"]})

    assert FlamejobApi("server:8443", "Bearer fj_key").check_access() == "nick"
    assert sent[0].full_url == "http://server:8443/auth/me"
    assert sent[0].get_header("Authorization") == "Bearer fj_key"


def test_wordlists_are_the_files_of_kind_wordlist(monkeypatch):
    _answer(monkeypatch, [
        {"id": "a", "name": "rockyou.txt", "kind": "wordlist", "size_bytes": 1, "sha256": ""},
        {"id": "b", "name": "best64.rule", "kind": "rule", "size_bytes": 1, "sha256": ""}])

    assert FlamejobApi("http://server:8443", "k").wordlists() == [ServerWordlist("a", "rockyou.txt")]


def test_create_hashlist_is_mode_22000(monkeypatch):
    sent = _answer(monkeypatch, {"id": _HASHLIST_ID, "name": "n", "hash_type": 22000, "total": 0,
                                 "cracked": 0, "sensitive": True})

    assert FlamejobApi("http://server:8443", "k").create_hashlist("n", True) == _HASHLIST_ID
    assert json.loads(sent[0].data) == {"name": "n", "hash_type": 22000, "sensitive": True}


def test_upload_hashes_posts_one_line_each_as_plain_text(monkeypatch):
    sent = _answer(monkeypatch, {})

    FlamejobApi("http://server:8443", "k").upload_hashes(_HASHLIST_ID, [_PMKID, _EAPOL])

    assert sent[0].full_url == f"http://server:8443/hashlists/{_HASHLIST_ID}/hashes"
    assert sent[0].get_header("Content-type") == "text/plain"
    assert sent[0].data == f"{_PMKID}\n{_EAPOL}\n".encode()


def test_create_job_is_a_straight_attack_on_the_wordlist(monkeypatch):
    sent = _answer(monkeypatch, {"id": _JOB_ID})

    assert FlamejobApi("http://server:8443", "k").create_job("n", _HASHLIST_ID, _WORDLIST_ID) \
        == _JOB_ID
    body = json.loads(sent[0].data)
    assert (body["hashlist_id"], body["attack_mode"], body["config"]["wordlist_file_id"]) == (
        _HASHLIST_ID, 0, _WORDLIST_ID)


def test_job_status(monkeypatch):
    _answer(monkeypatch, {"id": _JOB_ID, "state": "running", "progress": 0.5, "cracked": 0,
                          "total": 2})

    assert FlamejobApi("http://server:8443", "k").job_status(_JOB_ID) == JobStatus(
        state="running", progress=0.5, cracked=0, total=2)


def test_cracked_keys_decode_hashcat_hex(monkeypatch):
    _answer(monkeypatch, [{"hash": _PMKID, "salt": None, "plain": "secret-psk"},
                          {"hash": _EAPOL, "salt": None, "plain": "$HEX[613a62]"}])

    assert FlamejobApi("http://server:8443", "k").cracked_keys(_HASHLIST_ID) == ["secret-psk", "a:b"]


def test_problem_detail_is_the_error_message(monkeypatch):
    _answer(monkeypatch, _problem(401, "invalid api key"))

    with pytest.raises(FlamejobError, match="HTTP 401 from http://server:8443: invalid api key"):
        FlamejobApi("http://server:8443", "k").check_access()


def test_gateway_errors_and_refused_connections_are_unreachable(monkeypatch):
    _answer(monkeypatch, _problem(503, "starting"), urllib.error.URLError("refused"),
            b"<html>not the API</html>")
    api = FlamejobApi("http://server:8443", "k")

    for _ in range(3):
        with pytest.raises(FlamejobUnreachable):
            api.check_access()


def test_malformed_reply_is_a_flamejob_error(monkeypatch):
    _answer(monkeypatch, {"unexpected": True})

    with pytest.raises(FlamejobError, match="Unexpected reply to /jobs"):
        FlamejobApi("http://server:8443", "k").create_job("n", _HASHLIST_ID, _WORDLIST_ID)


@pytest.mark.parametrize("url", ["server:8443", "http://server:8443/", " http://server:8443 "])
def test_server_base(url):
    assert server_base(url) == "http://server:8443"
