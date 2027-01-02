import asyncio
import logging
import os
import signal
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path
from typing import Any, List, Optional, Set

from textual import events, work
from textual.app import App
from textual.binding import Binding
from textual.message import Message
from textual.reactive import reactive
from textual.timer import Timer
from textual.widgets import Header
from textual.widgets._header import HeaderClock, HeaderIcon, HeaderTitle
from textual.worker import get_current_worker

from wifit3 import __version__
from wifit3.chips import log_trace
from wifit3.models.jobs import JobState, ToolStatus
from wifit3.persist.ap_state import PasswordStatus
from wifit3.persist.config import Config, ConfigError
from wifit3.persist.append_only_wordlist import EAP_IDS_FILE_NAME, PROBED_SSIDS_FILE_NAME, AppendOnlyWordlist
from wifit3.persist.vault import Vault
from wifit3.errors import WifiteDeviceLostError, WifiteFatalError
from wifit3.device.manager import DeviceManager, Status
from wifit3.device.watch import DeviceWatch
from wifit3.wlan.array import WlanArray
from wifit3.models import AccessPoint
from wifit3.watchers.ap_watcher import ApDecloaked, ApEvent, ApWatcher, PbcWindowOpened

from .screens.splash import SplashView
from .screens.scanner import ScannerView
from .screens.focus_v2 import FocusViewV2
from .screens.error_modals import FatalErrorModal, RecoverableErrorModal
from .screens.new_device import NewDeviceDialog
from .screens.vault.drawer import VaultDrawer
from .clipboard import copy_copyq_text, copy_macos_text, copy_windows_text
from .pref import PreferencesModal
from .recording import Recording
from .themes import register_app_themes
from .toasts import Toasts

logger = logging.getLogger(__name__)

Header.ALLOW_SELECT = False
HeaderTitle.ALLOW_SELECT = False
HeaderIcon.ALLOW_SELECT = False
HeaderClock.ALLOW_SELECT = False

VAULT_TABLE_RELOAD_DELAY_S = 0.2


class WifiteApp(App):
    """wifit3 TUI Main App."""

    TITLE = f"wifit3 v{__version__} - derv82"

    ENABLE_COMMAND_PALETTE = False
    BINDINGS = [
        Binding("v", "toggle_vault", "Vault"),
        Binding("ctrl+p", "preferences", "Prefs"),
        Binding("q", "quit", "Quit"),
    ]

    CSS = """
    Footer FooterKey:last-child { dock: right; }

    /* Force single-line header to avoid Textual's "click to expand" behavior */
    Header {
        height: 1 !important;
        layers: title controls;
    }
    Header HeaderTitle {
        layer: title;
        width: 100%;
    }
    Header HeaderIcon {
        layer: controls;
        dock: left;
    }
    Header HeaderClock {
        layer: controls;
        dock: right;
    }

    #ascii-art {
        content-align: center middle;
        margin-bottom: 2;
    }
    #device-row {
        width: auto;
        height: auto;
        align: center middle;
        margin-top: 1;
    }
    #button-col {
        width: auto;
        height: auto;
        margin-left: 2;
    }
    #button-col Button {
        width: 13;
        height: 3;
    }
    #button-col Button:focus {
        text-style: bold reverse;   /* clear cue when Tab lands on START / Uninstall */
    }
    #start-btn {
        text-style: bold;
    }
    #uninstall-btn {
        margin-top: 1;              /* stacked under START */
    }
    #status-label {
        content-align: center middle;
        margin-bottom: 1;
    }
    ListView, #device-select {
        width: 52;                  /* fits the longest card name */
        height: auto;
        max-height: 12;
    }
    DataTable {
        width: 100%;
        height: 1fr;
    }
    RichLog, SelectableRichLog {
        height: 10;
        border-top: solid $primary;
    }
    Button {
        margin-right: 1;
        min-width: 12;
    }
    JobTrackerPane.-compact-actions .job-pause-btn,
    JobTrackerPane.-compact-actions .job-skip-btn,
    JobTrackerPane.-compact-actions .job-action-btn { min-width: 0; width: auto; }
    JobTrackerPane.-hide-progress .job-bar { display: none; }
    JobTrackerPane.-compact-name .job-name { width: 13; }
    /* App CSS outranks a widget's DEFAULT_CSS, so lower the global min-width for the
       EvilTwin modal's compact BSSID buttons from here, not the modal. */
    EvilTwinInputModal #bssid-btns Button { min-width: 4; }
    /* File/path picker buttons are 1 space each side. */
    PathInput Button { min-width: 6; margin-right: 0; }
    PathPickerModal #picker-roots Button { min-width: 0; margin-right: 1; }
    """

    class AutoCrackStarted(Message):
        """Auto-crack submitted a job; posted to every screen on the stack."""

        def __init__(self, job: JobState, tool_label: str) -> None:
            super().__init__()
            self.job = job
            self.tool_label = tool_label

    class JobFinished(Message):
        """A job ended in SUCCESS, FAILURE or ERROR (not STOPPED); posted to every screen on the stack."""

        def __init__(self, job: JobState, tool_label: str) -> None:
            super().__init__()
            self.job = job
            self.tool_label = tool_label

    class ApEventDetected(Message):
        """An ApWatcher event; posted to every screen on the stack."""

        def __init__(self, event: ApEvent) -> None:
            super().__init__()
            self.event = event

    class RecordingStarted(Message):
        """A recording started; posted to the screen on top."""

        def __init__(self, path: Path) -> None:
            super().__init__()
            self.path = path

    class RecordingStopped(Message):
        """A recording was stopped and saved; posted to the screen on top."""

        def __init__(self, recording: Recording) -> None:
            super().__init__()
            self.recording = recording

    active_jobs: reactive[List[JobState]] = reactive([], always_update=True, repaint=False)
    vault_open: reactive[bool] = reactive(False)


    def __init__(self, cli_log_level=None):
        super().__init__()
        self._config_error: Optional[str] = None
        try:
            Config.load()
        except ConfigError as e:
            self._config_error = str(e)
        _configure_file_logging(cli_log_level)
        self.array: Optional[WlanArray] = None
        self.recording: Optional[Recording] = None
        self.device_manager = DeviceManager(self)
        self.device_watch = DeviceWatch(device_manager=self.device_manager,
                                        on_change=self._on_devices_changed,
                                        on_fatal=self._on_usb_fatal)
        self.target_ap: Optional[AccessPoint] = None
        self.splash_view = SplashView()
        self.scanner_view = ScannerView()
        self.focus_view = FocusViewV2()
        self.vault = Vault()
        if self._config_error is None:
            try:
                self.vault.move_nicknames_to_config()
            except ConfigError as e:
                self._config_error = str(e)
        self.vault.write_missing_hc49800_files()
        self._vault_notices_lock = threading.Lock()
        self._vault_refresh_pending = False     # a table refresh is scheduled for the notices so far
        self._vault_last_notice = 0.0
        self.vault.subscribe(self._vault_changed)
        self.vault.set_probed_ssids_source(self._probed_ssids)
        self.vault.set_eap_identities_source(self._eap_identities)

        def _on_wordlist_write_error(path: Path, error: OSError) -> None:
            self.notify(str(error), title=f"Can't save to {path}", severity="error")

        self.probed_ssids_file = AppendOnlyWordlist(PROBED_SSIDS_FILE_NAME, on_error=_on_wordlist_write_error)
        self.eap_ids_file = AppendOnlyWordlist(EAP_IDS_FILE_NAME, on_error=_on_wordlist_write_error)
        self.ap_watcher = ApWatcher(self.vault)
        self._device_timer: Optional[Timer] = None
        self._handlers_before_mount: dict[signal.Signals, Any] = {}
        self.toasts = Toasts(self)
        self._job_status: dict[str, ToolStatus] = {}
        self.pbc_enabled: bool = Config.wps_auto_pbc
        register_app_themes(self)
        self.theme = Config.theme

    def _probed_ssids(self) -> Set[str]:
        return self.array.probed_ssids if self.array is not None else set()

    def _eap_identities(self) -> Set[str]:
        return self.array.eap_identities if self.array is not None else set()

    def copy_to_clipboard(self, text: str) -> None:
        """Copy through native or terminal APIs and mirror to CopyQ when available."""
        copy_copyq_text(text)
        if not copy_windows_text(text) and not copy_macos_text(text):
            super().copy_to_clipboard(text)

    def on_text_selected(self, event: events.TextSelected) -> None:
        selected = self.screen.get_selected_text()
        if not selected:
            return
        self.copy_to_clipboard(selected)
        chars = len(selected)
        noun = "char" if chars == 1 else "chars"
        self.notify(f"Copied {chars} {noun} to clipboard")

    def persist_config(self) -> None:
        try:
            Config.save()
        except ConfigError as e:
            self.notify(str(e), severity="error", title="Config")

    def _handle_exception(self, error: Exception) -> None:
        logger.critical("Unhandled exception, exiting", exc_info=error)
        super()._handle_exception(error)

    def on_mount(self) -> None:
        """Register screens, push the splash, and start the always-on device watch."""
        if self._config_error:
            self.notify(self._config_error, severity="error", title="Config")
        for msg in self.vault.errors:
            self.notify(msg, severity="warning", title="Vault")
        self.install_screen(self.splash_view, name="splash")
        self.install_screen(self.scanner_view, name="scanner")
        self.install_screen(self.focus_view, name="focus")
        
        self.push_screen(self.splash_view)
        self._device_timer = self.set_interval(0.5, self.device_watch.poll)
        self.set_interval(2.0, self._poll_jobs)
        self.set_interval(1 / 15, self._poll_ap_events)
        self.call_after_refresh(self.device_watch.poll)
        self.call_after_refresh(self._poll_jobs)
        self._quit_on_termination_signals()

    def preload_vault_states(self) -> None:
        """Begin ordered Vault state loading once the drawer is visibly opening."""
        bssids = sorted(
            {capture.bssid for capture in self.vault.all_captures()},
            key=lambda bssid: ((self.vault.ssid(bssid) or "").lower(), bssid),
        )
        self._load_ap_states(bssids)

    @work(thread=True, exit_on_error=False)
    def _load_ap_states(self, bssids: list[str]) -> None:
        """Cache AP state in Vault display order, after its first item is usable."""
        worker = get_current_worker()
        for bssid in bssids:
            if worker.is_cancelled:
                return
            if self.vault.cached_ap_state(bssid) is None:
                self.vault.ap_state(bssid)
        if self.is_running:
            self.call_from_thread(self._refresh_vault_table)

    def _quit_on_termination_signals(self) -> None:
        if sys.platform == "win32":
            return
        loop = asyncio.get_running_loop()
        signals = (signal.SIGTERM, signal.SIGHUP)

        def quit_on_signal(signum: int, _frame) -> None:
            # Not loop.add_signal_handler: a dead terminal blocks Textual's loop, which would then
            # swallow every signal. Restoring the defaults here lets the next one kill.
            for s in signals:
                signal.signal(s, signal.SIG_DFL)
            loop.call_soon_threadsafe(self._quit_after_signal, signal.Signals(signum))

        self._handlers_before_mount = {sig: signal.signal(sig, quit_on_signal) for sig in signals}

    async def on_unmount(self) -> None:
        for sig, handler in self._handlers_before_mount.items():
            signal.signal(sig, handler)
        self.vault.manager.kill_all_running()
        if self.recording is not None:
            try:
                self.recording.stop()
            except OSError as error:
                logger.error("Recording stopped: %s", error)
        if self.array:
            await self.array.close()

    def _quit_after_signal(self, sig: signal.Signals) -> None:
        logger.info("Received %s, closing the cards before exit", sig.name)
        self.call_later(self.action_quit)

    def _poll_jobs(self) -> None:
        self.vault.manager.poll_jobs()
        self.active_jobs = self.vault.manager.get_active_jobs()
        self._notify_completions()

    def _poll_ap_events(self) -> None:
        if self.array is None:
            return
        self.probed_ssids_file.sync(self.array.probed_ssids)
        self.eap_ids_file.sync(self.array.eap_identities)
        for event in self.ap_watcher.poll(self.array):
            if isinstance(event, ApDecloaked):
                if Config.remember_decloak(event.bssid, event.ssid or ""):
                    self.persist_config()
            ap = self.array.access_points.get(event.bssid)
            guessid = ""
            if ap is not None and ap.is_hidden:
                guessid = self.guessid(ap)
            pbc_ignore_reasons = []
            if isinstance(event, PbcWindowOpened) and ap is not None:
                pbc_ignore_reasons = self.pbc_ignore_reasons(ap)
            toast_event = event
            if ap is not None:
                toast_event = replace(event, ssid=ap.ssid_displayable)
            self.toasts.ap_event(toast_event, guessid, pbc_ignore_reasons)
            for screen in self.screen_stack:
                screen.post_message(self.ApEventDetected(event))

    def pbc_ignore_reasons(self, ap: AccessPoint) -> List[str]:
        """Why a PBC window on ``ap`` won't be acted on; empty when it will."""
        reasons = []
        if Config.is_silenced(ap.bssid):
            reasons.append("AP silenced")
        if ap.is_hidden:
            reasons.append("hidden SSID")
        if self.vault.ap_state(ap.bssid).status is PasswordStatus.CURRENT:
            reasons.append("PSK already current")
        if not self.pbc_enabled:
            reasons.append("PBC disabled (press [bold]w[/bold])")
        return reasons

    def guessid(self, ap: AccessPoint) -> str:
        """The SSID this AP revealed in an earlier session, else its first named sibling's."""
        return Config.decloaked_ssid(ap.bssid) or self.array.guessid(ap)

    def _notify_completions(self) -> None:
        """Tell every screen about each new auto-crack job, and toast each job the first time it
        finishes this session; jobs already terminal when the app started are recorded silently."""
        terminal = (
            ToolStatus.SUCCESS, ToolStatus.FAILURE, ToolStatus.ERROR, ToolStatus.STOPPED,
        )
        for job in self.active_jobs:
            prev = self._job_status.get(job.job_id)
            tool = self.vault.manager.tools.get(job.tool_name)
            tool_label = tool.label if tool is not None else job.tool_name
            if prev is None and job.auto_crack and job.status not in terminal:
                for screen in self.screen_stack:
                    screen.post_message(self.AutoCrackStarted(job, tool_label))
            if job.status in terminal and prev is not None and prev not in terminal:
                self._toast_job(job)
                if job.status != ToolStatus.STOPPED:
                    for screen in self.screen_stack:
                        screen.post_message(self.JobFinished(job, tool_label))
            self._job_status[job.job_id] = job.status
        live = {job.job_id for job in self.active_jobs}
        self._job_status = {k: v for k, v in self._job_status.items() if k in live}

    def _vault_changed(self, bssid: Optional[str]) -> None:
        """Any thread: the table reloads once notices stop for VAULT_TABLE_RELOAD_DELAY_S. Nothing while the
        app isn't running (a save before it starts, or a PSK propagation finishing after quit)."""
        if not self.is_running:
            return
        with self._vault_notices_lock:
            self._vault_last_notice = time.monotonic()
            if self._vault_refresh_pending:
                return
            self._vault_refresh_pending = True
        if threading.current_thread() is threading.main_thread():    # the app runs on the main thread
            self.set_timer(VAULT_TABLE_RELOAD_DELAY_S, self._refresh_vault_table)
        else:
            self.call_from_thread(self.set_timer, VAULT_TABLE_RELOAD_DELAY_S, self._refresh_vault_table)

    def _refresh_vault_table(self) -> None:
        """Reload the vault table if its drawer is open, under a modal too; wait again if a notice came in meanwhile."""
        with self._vault_notices_lock:
            quiet_for = time.monotonic() - self._vault_last_notice
            if quiet_for < VAULT_TABLE_RELOAD_DELAY_S:
                self.set_timer(VAULT_TABLE_RELOAD_DELAY_S - quiet_for, self._refresh_vault_table)
                return
            self._vault_refresh_pending = False
        for screen in self.screen_stack:
            if isinstance(screen, VaultDrawer):
                try:
                    screen.vault_changed()
                except Exception:
                    logger.debug("Vault table refresh skipped", exc_info=True)

    def _toast_job(self, job: JobState) -> None:
        if job.status == ToolStatus.SUCCESS:
            status = self.vault.manager.key_status(job) or PasswordStatus.CURRENT
            if status is PasswordStatus.CURRENT:
                self.notify(f"SUCCESS  PSK: {job.key}", title=job.display_name, severity="information")
            else:
                self.notify(f"SUCCESS  PSK: {job.key} ({status.value})", title=job.display_name,
                            severity="warning")
        elif job.status == ToolStatus.FAILURE:
            self.notify(f"NOT FOUND  {job.progress_msg}", title=job.display_name, severity="warning")
        elif job.status == ToolStatus.STOPPED:
            self.notify("STOPPED  by user", title=job.display_name, severity="information")
        else:
            self.notify(f"ERROR  {job.progress_msg}", title=job.display_name, severity="error")

    def stop_job(self, job_id: str) -> bool:
        """Stop a running job, then refresh the tracker immediately."""
        stopped = self.vault.manager.stop_job(job_id)
        if stopped:
            self._poll_jobs()
        return stopped

    def skip_job_wordlist(self, job_id: str) -> bool:
        """Abandon the wordlist a running job is on and start it on the next one."""
        skipped = self.vault.manager.skip_wordlist(job_id)
        if skipped:
            self._poll_jobs()
        return skipped

    def pause_job(self, job_id: str) -> bool:
        paused = self.vault.manager.pause_job(job_id)
        if paused:
            self._poll_jobs()
        return paused

    def resume_job(self, job_id: str) -> bool:
        resumed = self.vault.manager.resume_job(job_id)
        if resumed:
            self._poll_jobs()
        return resumed

    def clear_job(self, job_id: str) -> None:
        """Remove a finished job, then refresh the tracker immediately."""
        self.vault.manager.clear_job(job_id)
        self.active_jobs = self.vault.manager.get_active_jobs()

    def _on_devices_changed(self, current, arrived, departed) -> None:
        """DeviceWatch fired. On Splash, refresh the card list; mid-session, prompt to bring up
        each newly-plugged card."""
        if any(isinstance(s, SplashView) for s in self.screen_stack):
            self.splash_view.render_devices(current)
            return
        if isinstance(self.screen, NewDeviceDialog):
            if self.screen.device in departed:
                self.screen.dismiss(False)
            return
        # Ignore already-attached devices
        fresh = [d for d in arrived if not (self.array and self.array.contains(d))]
        if fresh:
            if isinstance(self.screen, RecoverableErrorModal):
                self.screen.dismiss()
            self._prompt_hotplug(fresh)

    @work(exclusive=True)
    async def _prompt_hotplug(self, arrived) -> None:
        """Mid-session: ask per new card, and bring up the ones the user confirms (only that card,
        and on Windows never a disruptive mid-session install)."""
        for dev in arrived:
            if not await self.push_screen_wait(NewDeviceDialog(dev)):
                continue
            self.device_watch.pause()     # bring-up re-enumerates on USB 2; don't prompt for it
            try:
                res = await self.device_manager.bringup(
                    dev, bail_at_permissions=(sys.platform == "win32"))
            finally:
                self.device_watch.resume()
            if res.status is Status.FAILED:
                self.notify(res.message, severity="error")
            elif res.status is Status.READY:
                self.notify(f"{dev.description} plugged in", title="New Device", severity="information")
        if self.array is None or not self.array.members:
            self.push_screen(RecoverableErrorModal(WifiteDeviceLostError("the wireless adapter")))

    def _on_usb_fatal(self, err: WifiteFatalError) -> None:
        """The bus scan hit an unrecoverable backend error: stop watching + show the Quit-only modal."""
        if self._device_timer is not None:
            self._device_timer.stop()
        self.push_screen(FatalErrorModal(err))

    def notify_device_lost(self, exc: Optional[Exception], remaining: int) -> None:
        """A pooled card vanished mid-run (the array re-emits this with the surviving card count).

        Arrives on the event-loop thread via the RX reader's ``call_soon_threadsafe`` hop, which
        runs OUTSIDE Textual's message-pump context (``active_app`` unset), so a direct
        ``push_screen`` here crashes in the modal's compose (NoActiveAppError). Defer it onto the
        app's message queue via ``call_later``; that callback runs in-context."""
        self.call_later(self._show_device_lost, exc, remaining)

    def _show_device_lost(self, exc: Optional[Exception], remaining: int) -> None:
        # Survivors remain: keep running, just toast how many are left.
        if remaining > 0:
            self.notify(f"A wireless card was lost. {remaining} still active.",
                        title="Card unplugged", severity="warning")
            return
        # Last card gone: fall back to the recoverable modal → splash.
        if isinstance(self.screen, (FatalErrorModal, RecoverableErrorModal)):
            return
        self.push_screen(RecoverableErrorModal(WifiteDeviceLostError("the wireless adapter")))

    async def recover_to_splash(self) -> None:
        """Return to the splash screen after the last card was lost."""
        self.action_stop_recording()
        array = self.array
        # Unwind to the base default screen (kept by `> 1`), then re-push splash onto it.
        while len(self.screen_stack) > 1:
            await self.pop_screen()
        await self.push_screen(self.splash_view)
        # The installed splash only resumes (on_mount won't re-run), so reset its state explicitly.
        self.splash_view.reset_for_reentry()
        # Close the dead pool only once scanner/focus are gone, so their teardown can't read a
        # half-closed interface.
        if array is not None:
            try:
                await array.close()
            except Exception:
                logger.debug("Closing the lost pool failed (already gone)", exc_info=True)
        self.array = None
        self.target_ap = None

    def check_action(self, action: str, parameters: tuple) -> Optional[bool]:
        if action == "start_recording":
            return self.recording is None
        if action == "stop_recording":
            return self.recording is not None
        return True

    def action_start_recording(self) -> None:
        if self.array is None:
            return
        try:
            self.recording = Recording(self.array, on_error=lambda error: self.call_later(self._recording_failed, error))
        except OSError as error:
            self._recording_failed(error)
        else:
            self.screen.post_message(self.RecordingStarted(self.recording.path))
        self.screen.refresh_bindings()

    def action_stop_recording(self) -> None:
        if self.recording is None:
            return
        recording = self.recording
        self.recording = None
        try:
            recording.stop()
        except OSError as error:
            self._recording_failed(error)
        else:
            self.screen.post_message(self.RecordingStopped(recording))
        self.screen.refresh_bindings()

    def _recording_failed(self, error: OSError) -> None:
        self.recording = None
        logger.error("Recording stopped: %s", error)
        self.notify(str(error), title="Recording stopped", severity="error")
        self.screen.refresh_bindings()

    def action_preferences(self) -> None:
        self.push_screen(PreferencesModal())

    async def action_quit(self):
        self.persist_config()
        self.exit()

    def action_toggle_vault(self) -> None:
        """Open the vault drawer on the AP the current screen has selected."""
        if isinstance(self.screen, VaultDrawer):
            return
        self.vault_open = True

        def _on_dismiss(_=None):
            self.vault_open = False

        ap: Optional[AccessPoint] = None
        if isinstance(self.screen, ScannerView):
            ap = self.screen.selected_ap()
        elif isinstance(self.screen, FocusViewV2):
            ap = self.target_ap
        self.push_screen(VaultDrawer(ap.bssid if ap is not None else None),
                         callback=_on_dismiss)

_FILE_LOGGING_CONFIGURED = False  # Avoid duplicate loggers


def _get_log_level(cli_log_level: Optional[str]) -> Optional[int]:
    """Level from ``WIFIT3_LOG`` or ``Config.log_level``, trace/debug/info/quiet."""
    env = os.environ.get("WIFIT3_LOG", cli_log_level)
    if env is None:
        env = Config.log_level
    env = env.strip().lower()
    if env == "trace":
        return log_trace.TRACE
    if env == "debug":
        return logging.DEBUG
    if env == "info":
        return logging.INFO
    return None  # any other value ("quiet") skips logging

def _configure_file_logging(cli_log_level: Optional[str]) -> None:
    """Files logged to ``wifit3.log`` in the CWD."""
    global _FILE_LOGGING_CONFIGURED
    if _FILE_LOGGING_CONFIGURED:
        return

    level = _get_log_level(cli_log_level)
    if level is None:
        return

    handler = logging.FileHandler("wifit3.log", mode="w", encoding="utf-8")
    handler.setFormatter(logging.Formatter(
        "%(asctime)s.%(msecs)03d %(levelname)-5s %(name)s: %(message)s",
        datefmt="%H:%M:%S"
    ))
    root = logging.getLogger()
    root.setLevel(level)
    root.addHandler(handler)
    _FILE_LOGGING_CONFIGURED = True
    logger.info("Logging enabled (level=%s)", logging.getLevelName(level))

