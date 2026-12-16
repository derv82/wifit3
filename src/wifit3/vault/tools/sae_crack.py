"""The built-in SAE cracker: recover the AP's PWE from its Commit, once per capture (a 2^32 LFSR
search), then try passphrases against it. H2E compares a candidate's PT, H&P compares PWE.x."""
import logging
import threading
from dataclasses import dataclass, field, replace
from itertools import islice
from pathlib import Path
from typing import Any, Dict, Iterator, Optional, Sequence

from wifit3.crack.hc22000_format import Hc22000Line
from wifit3.crack.passwords import (DEFAULT_PASSWORDS_PATH, all_ssid_variants, expand_wordlists,
                                    read_passwords, ssid_passwords)
from wifit3.crack.sae_recovery import (SaeTarget, passphrase_matches, sae_target,
                                       store_recovered_state)
from wifit3.crack.state_search import recover_state, worker_processes
from wifit3.models import CaptureType, PersistedCapture, ToolCapability, ToolResult, ToolStatus
from wifit3.persist.config import Config
from wifit3.models.jobs import JobAction, JobState, ToolName
from wifit3.persist.exhaustion import (SSID_VARIANTS_IDENTITY, STATE_SEARCH_IDENTITY,
                                      STATE_SEARCH_NAME, record_exhausted,
                                      state_search_failed, wordlist_identity)
from wifit3.persist.sae_capture import (SaeCapture, read_sae_capture, sae_capture_id,
                                       write_sae_capture)
from wifit3.vault.tools.cracker import CrackerTool, SsidPasswordsQueue

logger = logging.getLogger(__name__)

_SEARCH_STATE = "Recovering PWE"
_NO_STATE_ERROR = "No LFSR state matches this Commit: its AP may not be MediaTek"


@dataclass
class SaeCrackQueue(SsidPasswordsQueue):
    keys: list[str] = field(default_factory=list)   # recovered by the job's earlier wordlists
    passwords_tried: int = 0                        # in the current entry
    passwords_total: int = 0                        # in the current entry; 0 until counted


@dataclass
class _SaeRun:
    capture_path: str
    wordlist: Optional[Path]           # None while trying the SSID passwords
    ssid_passwords: list[str]
    processes: int
    search_percent: float = 0.0
    search_done: bool = False
    passwords_tried: int = 0
    passwords_total: int = 0
    keys: list[str] = field(default_factory=list)
    exhausted: bool = False
    error: Optional[str] = None
    stop_requested: threading.Event = field(default_factory=threading.Event)
    unpaused: threading.Event = field(default_factory=threading.Event)
    thread: threading.Thread = field(init=False)

    def request_stop(self) -> None:
        self.stop_requested.set()
        self.unpaused.set()


def _ap_ssid_variants(job: JobState, capture: SaeCapture) -> list[str]:
    """The capture's own SSID and BSSID variants: an SAE capture has no hashlines to read them
    from, so they come from the file itself."""
    if not job.config.get("ap_ssid_passwords", True) or capture.ssid_bytes is None:
        return []
    return all_ssid_variants([(capture.ssid_bytes, capture.bssid)])


def _ssid_passwords(job: JobState, ap_ssid_variants: list[str]) -> list[str]:
    probed = ssid_passwords(job.config.get("extra_passwords", []))
    return list(dict.fromkeys(ap_ssid_variants + probed))


class SaeCpuCrackTool(CrackerTool[SaeCrackQueue]):
    name = ToolName.SAE_CPU_CRACK
    label = "SAE Crack"
    description = "Built-in CPU cracker (SAE / WPA3)"
    capabilities = ToolCapability.KILLABLE | ToolCapability.SINGLETON | ToolCapability.ADOPTABLE
    capture_types = frozenset({CaptureType.SAE})
    queue_type = SaeCrackQueue

    def __init__(self) -> None:
        self._runs: Dict[str, _SaeRun] = {}

    def can_crack(self, lines: Sequence[Hc22000Line]) -> bool:
        """Never: an SAE Commit is not a hashline, so this tool is offered by ``capture_types``."""
        return False

    def auto_crack_config(self) -> Optional[dict[str, Any]]:
        settings = Config.cpu_crack
        if not (settings.wordlists or settings.default_passwords or settings.ap_ssid_passwords
                or settings.probed_ssid_passwords):
            return None
        return {"wordlists": list(settings.wordlists),
                "default_passwords": settings.default_passwords,
                "ap_ssid_passwords": settings.ap_ssid_passwords,
                "probed_ssid_passwords": settings.probed_ssid_passwords}

    def launch(self, job: JobState, capture: PersistedCapture) -> None:
        requested = job.config.get("wordlists") or []
        wordlists = expand_wordlists(requested)
        if requested and not wordlists:
            raise ValueError(f"Wordlist not found: {', '.join(requested)}")
        if job.config.get("default_passwords"):
            wordlists.insert(0, str(DEFAULT_PASSWORDS_PATH.resolve()))
        wordlists = list(dict.fromkeys(wordlists))
        stored = read_sae_capture(Path(capture.path))
        if stored is None:
            raise ValueError(f"Not a readable SAE capture: {capture.path}")
        queue = SaeCrackQueue(wordlists=wordlists, ssid=capture.ssid or "", bssid=capture.bssid,
                              capture_ids=[sae_capture_id(stored)],
                              identities=[wordlist_identity(path) for path in wordlists])
        ap_ssid_variants = _ap_ssid_variants(job, stored)
        if _ssid_passwords(job, ap_ssid_variants):
            queue.ssid_passwords_index = 1 if job.config.get("default_passwords") else 0
            queue.identities.insert(queue.ssid_passwords_index,
                                    SSID_VARIANTS_IDENTITY if ap_ssid_variants else "")
        if not queue.entry_count:
            raise ValueError("No passwords to try: choose a wordlist or a password source")
        self._start_wordlist(job, queue)

    def _start_wordlist(self, job: JobState, queue: SaeCrackQueue, paused: bool = False) -> None:
        run = _SaeRun(capture_path=job.capture_path,
                      wordlist=Path(queue.current) if queue.current else None,
                      ssid_passwords=self._ssid_passwords_for(job, queue),
                      processes=job.config.get("processes") or worker_processes(),
                      passwords_tried=queue.passwords_tried,
                      passwords_total=queue.passwords_total)
        if not paused:
            run.unpaused.set()
        run.thread = threading.Thread(target=self._crack, args=(run,), daemon=True,
                                      name=f"sae_crack {queue.label}")
        self._runs[job.job_id] = run
        queue.write_to(job)
        run.thread.start()
        logger.info(f"sae_crack running for {queue.label}")

    def _crack(self, run: _SaeRun) -> None:
        try:
            run.unpaused.wait()
            if run.stop_requested.is_set():
                return
            target = self._recovered_target(run)
            if target is None:
                return
            if not run.passwords_total:
                run.passwords_total = sum(1 for _ in self._passwords(run))
            for passphrase in islice(self._passwords(run), run.passwords_tried, None):
                run.unpaused.wait()
                if run.stop_requested.is_set():
                    return
                if passphrase_matches(target, passphrase.encode()):
                    run.keys.append(passphrase)
                    return
                run.passwords_tried += 1
            run.exhausted = True
        except Exception as exc:
            logger.exception(f"sae_crack failed on {run.wordlist}")
            run.error = str(exc)

    def _recovered_target(self, run: _SaeRun) -> Optional[SaeTarget]:
        """The capture's dictionary target, searching for the LFSR state when the file carries none
        and storing the PWE back into it so a later job starts at the wordlist."""
        path = Path(run.capture_path)
        capture = read_sae_capture(path)
        if capture is None:
            run.error = f"Not a readable SAE capture: {path.name}"
            return None

        def note_search(done: int, total: int) -> None:
            run.search_percent = done / total * 100

        if capture.mask is None:
            if state_search_failed(capture):
                run.error = _NO_STATE_ERROR
                return None
            state = recover_state(capture.scalar, run.processes, note_search,
                                  run.stop_requested.is_set)
            if run.stop_requested.is_set():
                return None
            if state is None or not store_recovered_state(capture, state):
                record_exhausted(capture.ssid, capture.bssid, STATE_SEARCH_IDENTITY,
                                 STATE_SEARCH_NAME, [sae_capture_id(capture)])
                run.error = _NO_STATE_ERROR
                return None
            write_sae_capture(capture, path)
            logger.info(f"sae_crack recovered state 0x{state:08x} for {path.name}")
        run.search_done = True
        target = sae_target(capture)
        if target is None:
            run.error = "The capture has no SSID to build a target from"
        return target

    @staticmethod
    def _ssid_passwords_for(job: JobState, queue: SaeCrackQueue) -> list[str]:
        if not queue.on_ssid_passwords:
            return []
        stored = read_sae_capture(Path(job.capture_path))
        if stored is None:
            return []
        return _ssid_passwords(job, _ap_ssid_variants(job, stored))

    @staticmethod
    def _passwords(run: _SaeRun) -> Iterator[str]:
        if run.wordlist is not None:
            return read_passwords(run.wordlist)
        return iter(run.ssid_passwords)

    def poll_status(self, job: JobState, assume_dead: bool = False) -> ToolResult:
        queue = SaeCrackQueue.from_job(job)
        run = self._runs.get(job.job_id)
        keys = tuple(dict.fromkeys([*queue.keys, *(run.keys if run is not None else [])]))
        if run is not None and not assume_dead and run.thread.is_alive():
            if not run.search_done:
                return replace(self._running(self._progress_msg(_SEARCH_STATE, run.search_percent),
                                             run.search_percent, queue), keys=keys)
            queue.passwords_tried = run.passwords_tried
            queue.passwords_total = run.passwords_total
            queue.keys = list(keys)
            queue.write_to(job)
            percent = run.passwords_tried / run.passwords_total * 100 if run.passwords_total else 0.0
            state = "Running" if run.unpaused.is_set() else "Paused"
            return replace(self._running(self._progress_msg(state, percent), percent, queue), keys=keys)

        if run is None and not assume_dead and not queue.stopped:
            wordlist = queue.current
            if wordlist is not None and (not Path(wordlist).is_file()
                                         or wordlist_identity(wordlist) != queue.identities[queue.index]):
                return ToolResult(status=ToolStatus.ERROR, value=f"Wordlist changed or missing: {wordlist}")
            percent = queue.passwords_tried / queue.passwords_total * 100 if queue.passwords_total else 0.0
            self._start_wordlist(job, queue, paused=True)
            return self._running(self._progress_msg("Paused", percent), percent, queue)

        self._runs.pop(job.job_id, None)
        queue.keys = list(keys)
        queue.write_to(job)
        if keys:
            return self._cracked(keys)
        ended = self._wordlist_ended(job, queue, exhausted=run is not None and run.exhausted)
        if ended is not None:
            return ended
        reason = run.error if run is not None else None
        return ToolResult(status=ToolStatus.ERROR, value=reason or "sae_crack ended without recovering the key")

    def _start_next_wordlist(self, job: JobState, queue: SaeCrackQueue) -> None:
        queue.passwords_tried = 0
        queue.passwords_total = 0
        super()._start_next_wordlist(job, queue)

    def _running_actions(self, queue: SaeCrackQueue, progress_msg: str) -> JobAction:
        """The state search can be stopped but not paused or skipped: it owns a process pool."""
        if progress_msg.startswith(_SEARCH_STATE):
            return JobAction.STOP
        return self._queue_actions(queue) | self._pause_action(progress_msg)

    def _live_run(self, job: JobState) -> Optional[_SaeRun]:
        run = self._runs.get(job.job_id)
        return run if run is not None and run.thread.is_alive() else None

    def _request_stop(self, job: JobState, queue: SaeCrackQueue) -> bool:
        run = self._live_run(job)
        if run is None:
            return False
        run.request_stop()
        return True

    def _request_pause(self, job: JobState, queue: SaeCrackQueue) -> bool:
        run = self._live_run(job)
        if run is None or not run.search_done:
            return False
        run.unpaused.clear()
        return True

    def _request_resume(self, job: JobState, queue: SaeCrackQueue) -> bool:
        run = self._live_run(job)
        if run is None:
            return False
        run.unpaused.set()
        return True

    def _kill(self, job: JobState) -> None:
        run = self._runs.get(job.job_id)
        if run is not None:
            run.request_stop()
            run.thread.join()
