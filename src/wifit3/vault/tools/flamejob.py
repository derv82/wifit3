import logging
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from wifit3.crack.hc22000_format import Hc22000Line
from wifit3.models import HASHLINE_CAPTURE_TYPES, PersistedCapture, ToolCapability, ToolResult, ToolStatus
from wifit3.models.jobs import JobAction, JobState, ToolName
from wifit3.persist.config import Config
from wifit3.vault.tools.base import (SERVER_CRACKABLE_KINDS, VaultTool, require_hashlines,
                                     server_crackable_hashlines)
from wifit3.vault.tools.flamejob_api import FlamejobApi, FlamejobUnreachable, server_base


logger = logging.getLogger(__name__)

POLL_SECONDS = 5.0
_WAITING_STATES = ("queued", "assigned")


@dataclass
class _ServerRun:
    api: FlamejobApi
    wordlist_id: str
    wordlist_name: str
    hashlist_id: Optional[str] = None
    server_job_id: Optional[str] = None
    result: ToolResult = field(default_factory=lambda: ToolResult(
        status=ToolStatus.RUNNING, value="Uploading hashes...", actions=JobAction.STOP))
    stop_requested: threading.Event = field(default_factory=threading.Event)
    thread: threading.Thread = field(init=False)


class FlamejobTool(VaultTool):
    name = ToolName.FLAMEJOB
    label = "Flamejob"
    description = "Crack on a flamejob server (WPA/WPA2/PMKID)"
    # ADOPTABLE: the job runs on the server, so a relaunched wifit3 goes back to polling it.
    capabilities = ToolCapability.ADOPTABLE
    capture_types = HASHLINE_CAPTURE_TYPES

    def __init__(self) -> None:
        self._runs: Dict[str, _ServerRun] = {}

    def can_crack(self, lines: Sequence[Hc22000Line]) -> bool:
        return any(line.kind in SERVER_CRACKABLE_KINDS for line in lines)

    def auto_crack_config(self) -> Optional[dict[str, Any]]:
        settings = Config.flamejob
        if not (settings.url and settings.api_key and settings.wordlist_id):
            return None
        return {"wordlist_id": settings.wordlist_id, "wordlist_name": settings.wordlist_name or "",
                "sensitive": settings.sensitive}

    def launch(self, job: JobState, capture: PersistedCapture) -> None:
        if not (Config.flamejob.url and Config.flamejob.api_key):
            raise ValueError("flamejob server URL and API key are not set")
        hashlines = server_crackable_hashlines(require_hashlines(job.hashlines_path))
        if not hashlines:
            raise ValueError(f"No WPA*01/WPA*02 hashlines in {job.hashlines_path}")
        job.tool_state["server"] = _configured_server()
        run = self._new_run(job)
        name = f"wifit3 {capture.ssid or Path(capture.path).stem}"
        self._start(job, run, name, hashlines, bool(job.config.get("sensitive", True)))

    def poll_status(self, job: JobState, assume_dead: bool = False) -> ToolResult:
        run = self._runs.get(job.job_id)
        if run is None:
            if not (job.api_id and job.tool_state.get("hashlist_id")):
                return ToolResult(status=ToolStatus.ERROR,
                                  value="wifit3 closed before the flamejob job was created")
            started_on = job.tool_state.get("server")
            if started_on != _configured_server():
                return ToolResult(status=ToolStatus.ERROR,
                                  value=f"flamejob URL changed since this job started on {started_on}")
            run = self._new_run(job)
            run.hashlist_id = str(job.tool_state["hashlist_id"])
            run.server_job_id = job.api_id
            run.result = ToolResult(status=ToolStatus.RUNNING, value="Reconnecting...",
                                    actions=JobAction.STOP)
            self._start(job, run, "", [], True)
        if run.server_job_id is not None:
            job.api_id = run.server_job_id
            job.tool_state["hashlist_id"] = run.hashlist_id
        result = run.result
        if result.status != ToolStatus.RUNNING:
            del self._runs[job.job_id]
        return result

    def apply(self, action: JobAction, job: JobState) -> bool:
        run = self._runs.get(job.job_id)
        if action is not JobAction.STOP or run is None or not run.thread.is_alive():
            return False
        run.stop_requested.set()
        return True

    def _new_run(self, job: JobState) -> _ServerRun:
        settings = Config.flamejob
        api = FlamejobApi(str(settings.url), str(settings.api_key), settings.ca_bundle or None)
        return _ServerRun(api=api, wordlist_id=str(job.config["wordlist_id"]),
                          wordlist_name=str(job.config.get("wordlist_name") or ""))

    def _start(self, job: JobState, run: _ServerRun, name: str, hashlines: list[str],
               sensitive: bool) -> None:
        run.thread = threading.Thread(target=self._work, args=(run, name, hashlines, sensitive),
                                      daemon=True, name=f"flamejob {job.job_id}")
        self._runs[job.job_id] = run
        run.thread.start()

    def _work(self, run: _ServerRun, name: str, hashlines: list[str], sensitive: bool) -> None:
        try:
            if run.server_job_id is None:
                hashlist_id = run.api.create_hashlist(name, sensitive)
                run.api.upload_hashes(hashlist_id, hashlines)
                run.server_job_id = run.api.create_job(name, hashlist_id, run.wordlist_id)
                run.hashlist_id = hashlist_id
                logger.info(f"flamejob job {run.server_job_id} on hashlist {hashlist_id}")
            while True:
                if run.stop_requested.is_set():
                    run.api.cancel_job(run.server_job_id)
                    run.result = ToolResult(status=ToolStatus.STOPPED, value="Stopped by user")
                    return
                try:
                    run.result = self._job_result(run)
                except FlamejobUnreachable as e:
                    run.result = ToolResult(status=ToolStatus.RUNNING, value=str(e),
                                            actions=JobAction.STOP)
                if run.result.status != ToolStatus.RUNNING:
                    return
                run.stop_requested.wait(POLL_SECONDS)
        except Exception as e:
            logger.exception("flamejob job failed")
            run.result = ToolResult(status=ToolStatus.ERROR, value=str(e))

    @staticmethod
    def _job_result(run: _ServerRun) -> ToolResult:
        assert run.hashlist_id is not None and run.server_job_id is not None
        status = run.api.job_status(run.server_job_id)
        keys = tuple(dict.fromkeys(run.api.cracked_keys(run.hashlist_id))) if status.cracked else ()
        percent = min(status.progress * 100, 100.0)
        if keys and status.state in ("completed", "exhausted", "cancelled"):
            return ToolResult(status=ToolStatus.SUCCESS, value=f"Cracked! Keys: {', '.join(keys)}",
                              percent=100.0, keys=keys)
        if status.state == "completed":
            return ToolResult(status=ToolStatus.ERROR,
                              value="Cracked on the server, but this API key can't read the keys")
        if status.state == "exhausted":
            return ToolResult(status=ToolStatus.FAILURE, value=run.wordlist_name, percent=100.0)
        if status.state == "cancelled":
            return ToolResult(status=ToolStatus.STOPPED, value="Cancelled on the flamejob server")
        if status.state == "error":
            return ToolResult(status=ToolStatus.ERROR,
                              value="flamejob job failed; see its diagnosis on the server")
        if status.state in _WAITING_STATES:
            return ToolResult(status=ToolStatus.RUNNING, value="Waiting for an agent",
                              detail=run.wordlist_name, actions=JobAction.STOP, keys=keys)
        verb = "Paused" if status.state == "paused" else "Running"
        return ToolResult(status=ToolStatus.RUNNING, value=f"{verb} ({percent:.2f}%)",
                          percent=percent, detail=run.wordlist_name, actions=JobAction.STOP, keys=keys)


def _configured_server() -> Optional[str]:
    return server_base(Config.flamejob.url) if Config.flamejob.url else None
