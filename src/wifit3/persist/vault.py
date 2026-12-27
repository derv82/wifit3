"""In-memory index over captures/ plus the single write path for capture
artifacts. Loaded once at startup and refreshed on each save, so reads never
re-scan the directory. Wraps persist.save + persist.capture_history."""
from __future__ import annotations

import logging
import subprocess
import sys
import time
import unicodedata
import zipfile
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Dict, Iterable, List, Optional

from wifit3.crack.hc22000_format import Hc22000Line
from wifit3.crack.sae_recovery import passphrase_matches, sae_target, store_recovered_state
from wifit3.crack.state_search import recover_state
from wifit3.crack.wpa_psk import RAW_PMK_RE, psk_matches, psk_verdict
from wifit3.dot11.wpa import psk_bytes
from wifit3.id.ssid import strip_suffix
from wifit3.models import WPS_CAPTURE_TYPES, CaptureType, HashMode, PersistedCapture, ToolName
from wifit3.persist import ap_state, save
from wifit3.persist.ap_state import (ApState, Key, PasswordStatus, SaeCommitFile,
                                     read_hashlines)
from wifit3.persist.capture_history import load_capture_index, summarize
from wifit3.persist.common import LEGACY_CAPTURE_RE, bssid_to_dashed, safe_ssid, wps_run_state_name
from wifit3.persist.config import Config
from wifit3.persist.meta import clear_meta_paths_cache, meta_path, read_meta, update_meta, update_meta_file
from wifit3.persist.pcap import FourWayHandshake, HandshakePcaps, read_handshakes
from wifit3.persist.exhaustion import STATE_SEARCH_IDENTITY, STATE_SEARCH_NAME, record_exhausted
from wifit3.persist.sae_capture import (SaeCapture, read_sae_capture, sae_capture_id, sae_hashline,
                                       sae_hashline_path, save_sae_capture, write_sae_capture,
                                       write_sae_hashline)
from wifit3.persist.save import SaveResult
from wifit3.text import displayable_ssid
from wifit3.vault.manager import JobManager
from wifit3.vault.tools.hashcat import HashcatTool
from wifit3.wlan.sink import WlanSink

if TYPE_CHECKING:
    from wifit3.models import AccessPoint

logger = logging.getLogger(__name__)

def _ssid_family(ssid: str) -> str:
    normalized = unicodedata.normalize("NFKC", ssid).casefold().strip()
    return strip_suffix(normalized).rstrip(" _-")


def _related_ssids(left: str, right: str) -> bool:
    left_family = _ssid_family(left)
    right_family = _ssid_family(right)
    if not left_family or not right_family:
        return False
    if left_family == right_family:
        return True
    shorter, longer = sorted((left_family, right_family), key=len)
    prefixes = tuple(f"{shorter}{separator}" for separator in ("_", "-", " "))
    return len(shorter) >= 4 and longer.startswith(prefixes)


def _sibling_bssids(left: str, right: str) -> bool:
    left_octets = WlanSink.mac_octets(left)
    right_octets = WlanSink.mac_octets(right)
    return (left_octets is not None and right_octets is not None
            and WlanSink.is_sibling(left_octets, right_octets))


def _open_in_file_manager(path: Path) -> None:
    if sys.platform.startswith("win"):
        import os
        os.startfile(path)                                        # noqa: S606 (Windows only)
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(path)])
    else:
        subprocess.Popen(["xdg-open", str(path)])


@dataclass(frozen=True)
class HashlineSaveResult(SaveResult):
    matches_saved_psk: Optional[bool] = None    # the new hashlines vs the saved PSKs (psk_verdict)


@dataclass(frozen=True)
class _HashModeCheck:
    """An SAE Commit to auto-crack once hashcat has answered whether it has the mode."""
    has_hash_mode: Future[bool]
    capture: PersistedCapture
    hashline: str
    hash_mode: HashMode
    hashcat_config: dict[str, Any]


def crosses_auto_crack_threshold(before: List[Hc22000Line], after: List[Hc22000Line]) -> bool:
    """True when a save gives an AP (all its SSIDs) its first line, or its first PMKID / authorized
    EAPOL line after only M1+M2 lines; at most twice per AP."""
    if not before:
        return bool(after)
    return (not any(line.authorized for line in before)
            and any(line.authorized for line in after))


def crosses_sae_auto_crack_threshold(sae_commits: Iterable[SaeCommitFile]) -> bool:
    """True on the AP's first Commit only: a later one runs the same wordlists for the same
    passphrase, and the user can still start that by hand."""
    return len(list(sae_commits)) == 1


class Vault:
    """Caches the on-disk capture index (from Config.captures_dir) and is the
    backend interface for querying/deleting capture files.
    """

    # Capture-kind -> human label, in display order. The one place these map.
    _KIND_LABELS = {
        CaptureType.HS: "Handshake",
        CaptureType.PMKID: "PMKID",
        CaptureType.SAE: "SAE Commit",
        CaptureType.WEP: "WEP Key",
        CaptureType.WPS_PIN: "WPS PIN",
        CaptureType.WPS_PBC: "WPS PBC",
        CaptureType.WPA_PSK: "WPA PSK",
    }

    def __init__(self) -> None:
        self._index: Dict[str, List[PersistedCapture]] = {}
        self._ap_states: Dict[str, ApState] = {}
        self._pcap_handshakes: Dict[str, tuple[FourWayHandshake, ...]] = {}
        self._change_listeners: list[Callable[[Optional[str]], None]] = []
        self._probed_ssids_source: Callable[[], Iterable[str]] = lambda: ()
        self._refresh_count = 0
        self._change_counts: Dict[str, int] = {}
        self.errors: list[str] = []                       # surfaced as toasts by the app on mount
        self._propagation_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="psk-propagation")
        self._hash_mode_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="hash-mode")
        self._hash_mode_checks: list[_HashModeCheck] = []
        self._handshake_pcaps = HandshakePcaps()
        try:
            self.refresh()
        except Exception as exc:
            logger.exception("Vault: failed to load the capture index")
            self._index = {}
            self.errors.append(f"Failed to load captures: {exc}")
        self.manager = JobManager(self)
        try:
            self.manager.reconcile_on_startup()
        except Exception as exc:
            logger.exception("Vault: job reconciliation failed on startup")
            self.errors.append(f"Failed to reconcile jobs: {exc}")

    def refresh(self) -> None:
        """Re-scan Config.captures_dir into the cache."""
        clear_meta_paths_cache()
        self._index = load_capture_index()
        self.notify_changed(None)

    def subscribe(self, listener: Callable[[Optional[str]], None]) -> None:
        """``listener`` gets the BSSID of the AP that changed, or None when every AP may have."""
        self._change_listeners.append(listener)

    def set_probed_ssids_source(self, source: Callable[[], Iterable[str]]) -> None:
        """Where cracking jobs read this session's probed SSIDs, tried before the wordlists."""
        self._probed_ssids_source = source

    def add_probed_ssids(self, config: dict) -> dict:
        """``config`` plus this session's probed SSIDs as ``extra_passwords``, when it asks for them."""
        if not config.get("probed_ssid_passwords"):
            return config
        return {**config, "extra_passwords": self.probed_ssids()}

    def probed_ssids(self) -> list[str]:
        """This session's probed SSIDs, sorted."""
        return sorted(self._probed_ssids_source())

    def revision(self, bssid: str) -> tuple[int, int]:
        """Changes whenever the AP's captures or state may have; a cache key for readers."""
        return self._refresh_count, self._change_counts.get(bssid, 0)

    def notify_changed(self, bssid: Optional[str]) -> None:
        """Bump the AP's revision and drop its cached state (every AP's for None), then tell the listeners."""
        if bssid is None:
            self._refresh_count += 1
            self._ap_states.clear()
            self._pcap_handshakes.clear()
        else:
            self._change_counts[bssid] = self._change_counts.get(bssid, 0) + 1
            self._ap_states.pop(bssid, None)
            self._pcap_handshakes.pop(bssid, None)
        for listener in self._change_listeners:
            try:
                listener(bssid)
            except Exception:
                logger.exception("Vault change listener failed")

    def _insert_capture(self, capture: PersistedCapture) -> None:
        self._index.setdefault(capture.bssid, []).insert(0, capture)
        self.notify_changed(capture.bssid)

    # ----- reads -----

    def persisted(self, bssid: str) -> List[PersistedCapture]:
        """This AP's saved captures, newest-first (empty if none)."""
        return self._index.get(bssid, [])

    def cached_ap_state(self, bssid: str) -> Optional[ApState]:
        """The cached state for ``bssid``, or ``None`` while it has not been loaded."""
        return self._ap_states.get(bssid)

    def ap_state(self, bssid: str) -> ApState:
        """The AP's keys, hashlines and password status, cached until the AP changes."""
        state = self.cached_ap_state(bssid)
        if state is None:
            revision = self.revision(bssid)
            state = self._ap_states[bssid] = ap_state.load_ap_state(bssid, self.persisted(bssid))
            if self.revision(bssid) != revision:    # changed by another thread meanwhile
                self._ap_states.pop(bssid, None)
            self._record_pcap_dates(state)
        return state

    def pcap_handshakes(self, bssid: str) -> tuple[FourWayHandshake, ...]:
        """The AP's 4-ways read from its pcaps, newest first, cached until the AP changes."""
        handshakes = self._pcap_handshakes.get(bssid)
        if handshakes is None:
            revision = self.revision(bssid)
            paths = [Path(c.path) for c in self.persisted(bssid) if c.path.endswith(".pcap")]
            handshakes = self._pcap_handshakes[bssid] = tuple(read_handshakes(bssid, self.ssid(bssid), paths))
            if self.revision(bssid) != revision:    # changed by another thread meanwhile
                self._pcap_handshakes.pop(bssid, None)
        return handshakes

    @staticmethod
    def _record_pcap_dates(state: ApState) -> None:
        """Save the dates read from pcaps to the .meta, so they are read once; the state already
        holds them, so nothing is invalidated."""
        by_ssid: Dict[str, Dict[str, tuple[int, ...]]] = {}
        for hashline in state.hashlines:
            if hashline.dated_from_pcaps:
                by_ssid.setdefault(hashline.line.ssid, {})[hashline.id] = hashline.captured
        for ssid, dates in by_ssid.items():
            try:
                ap_state.record_hashline_dates(ssid, state.bssid, dates)
            except OSError:
                logger.warning(f"Could not save hashline dates for {state.bssid}", exc_info=True)

    def ssid(self, bssid: str) -> Optional[str]:
        """The AP's SSID from its newest capture. A PSK is saved under the SSID it cracked, whenever
        it cracked, so PSK files come last; a .pcap only knows the filename-safe form."""
        capture = self._ssid_capture(bssid)
        if capture is None:
            return None
        return capture.ssid

    def displayed_ssid(self, bssid: str) -> Optional[str]:
        """``ssid`` as the UI shows it: from its hashline's SSID bytes when it has them."""
        capture = self._ssid_capture(bssid)
        if capture is None:
            return None
        if capture.ssid_bytes is None:
            return capture.ssid
        return displayable_ssid(capture.ssid_bytes)

    def _ssid_capture(self, bssid: str) -> Optional[PersistedCapture]:
        captures = sorted(self.persisted(bssid), key=lambda c: c.type == CaptureType.WPA_PSK)
        pcap_capture: Optional[PersistedCapture] = None
        for capture in captures:
            if capture.ssid:
                if not capture.path.endswith(".pcap"):
                    return capture
                if pcap_capture is None:
                    pcap_capture = capture
        return pcap_capture

    def all_captures(self) -> List[PersistedCapture]:
        """Every saved capture across all APs, unordered (callers sort as needed)."""
        return [c for caps in self._index.values() for c in caps]

    def capture_payload(self, capture: PersistedCapture) -> str:
        """Copyable text for a capture: its stored value (WEP/WPS), else the file's
        own contents (HS/PMKID hashlines). Empty string if unreadable."""
        if capture.value is not None:
            return capture.value
        try:
            return Path(capture.path).read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return ""

    def summary(self) -> Optional[str]:
        """One-line count of every saved capture, e.g. '3 handshakes, 1 WEP key',
        or None when nothing is saved."""
        hs, pmkid, wep, psk = summarize(self._index)
        parts = []
        if hs:
            parts.append(f"{hs} handshake{'s' * (hs != 1)}")
        if pmkid:
            parts.append(f"{pmkid} PMKID{'s' * (pmkid != 1)}")
        if wep:
            parts.append(f"{wep} WEP key{'s' * (wep != 1)}")
        if psk:
            parts.append(f"{psk} PSK{'s' * (psk != 1)}")
        return ", ".join(parts) or None

    def detailed_summary(self, ap: "AccessPoint") -> dict[str, tuple[PersistedCapture, int]]:
        """Per-kind rollup for the Focus 'Existing captures' panel:
        ``{human label: (newest_capture, count)}``, absent kinds omitted, kind order."""
        caps = self.persisted(ap.bssid)
        result: dict[str, tuple[PersistedCapture, int]] = {}
        for kind, label in self._KIND_LABELS.items():
            matching = [c for c in caps if c.type == kind]
            if matching:
                result[label] = (max(matching, key=lambda c: c.timestamp), len(matching))
        return result

    def known_psk(self, ap: "AccessPoint") -> Optional[str]:
        """The passphrase held for this AP: recovered this session (PBC/PIN), else the saved one
        (see ``_saved_psk``). A WPS PIN alone does not count."""
        return ap.wps_pbc_psk or ap.wps_pin_psk or self._saved_psk(ap.bssid)

    def _saved_psk(self, bssid: str) -> Optional[str]:
        """The saved PSK the AP's password status names CURRENT or NOT VERIFIED; a STALE one is
        not held."""
        if not self.persisted(bssid):
            return None
        state = self.ap_state(bssid)
        key = state.status_key
        if key is None or key.type != CaptureType.WPA_PSK:
            return None
        return key.value if state.status in (PasswordStatus.CURRENT, PasswordStatus.NOT_VERIFIED) else None

    def has_psk(self, ap: "AccessPoint") -> bool:
        """True once we hold this AP's passphrase (see known_psk)."""
        return self.known_psk(ap) is not None

    def verify_wpa_psk(self, bssid: str, psk: str) -> Optional[bool]:
        """Check a PSK or 64-hex raw PMK against the AP's saved hashlines (see psk_verdict)."""
        return psk_verdict([psk], [line for _, line in read_hashlines(bssid, self.persisted(bssid)).values()])

    def propagate_verified_psk(self, source_bssid: str, source_ssid: Optional[str],
                               psk: str) -> Future[List[str]]:
        """Save ``psk`` for every related AP (SSID family or sibling BSSID), one propagation at a time on
        a background thread; the future holds their BSSIDs."""
        return self._propagation_executor.submit(self._propagate_verified_psk, source_bssid, source_ssid, psk)

    def _propagate_verified_psk(self, source_bssid: str, source_ssid: Optional[str], psk: str) -> List[str]:
        matched: List[str] = []
        for bssid, ssid in self._related_aps(source_bssid, source_ssid):
            state = self.ap_state(bssid)
            if psk in {key.value for key in state.keys}:
                continue
            matches_hashline = any(psk_matches(psk, line)
                                   for _, line in read_hashlines(bssid, self.persisted(bssid)).values())
            matches_commit = (not RAW_PMK_RE.fullmatch(psk)
                              and any(c.target is not None and passphrase_matches(c.target, psk_bytes(psk))
                                      for c in state.sae_commits))
            if matches_hashline or matches_commit:
                self.save_wpa_psk(ssid, bssid, psk)
                matched.append(bssid)
        return matched

    def _related_aps(self, bssid: str, ssid: Optional[str]) -> List[tuple[str, Optional[str]]]:
        """Every other saved AP in the SSID family or a sibling BSSID, with its SSID."""
        related: List[tuple[str, Optional[str]]] = []
        for other in list(self._index):
            if other == bssid:
                continue
            other_ssid = self.ssid(other)
            if (ssid and other_ssid and _related_ssids(ssid, other_ssid)) or _sibling_bssids(bssid, other):
                related.append((other, other_ssid))
        return related

    def has_handshake(self, ap: "AccessPoint") -> bool:
        return self._has(ap.bssid, CaptureType.HS)

    def has_pmkid(self, ap: "AccessPoint") -> bool:
        return self._has(ap.bssid, CaptureType.PMKID)

    def has_wep_key(self, ap: "AccessPoint") -> bool:
        return self._has(ap.bssid, CaptureType.WEP)

    def has_wps_psk(self, ap: "AccessPoint") -> bool:
        return any(c.type in WPS_CAPTURE_TYPES and c.value for c in self.persisted(ap.bssid))

    def wps_capture(self, ap: "AccessPoint") -> Optional[PersistedCapture]:
        """Newest saved WPS credential for this AP (PIN- or PBC-derived), or None."""
        return next((c for c in self.persisted(ap.bssid)
                     if c.type in WPS_CAPTURE_TYPES and c.value), None)

    def _has(self, bssid: str, kind: CaptureType) -> bool:
        return any(c.type == kind for c in self.persisted(bssid))

    # ----- writes (persist to disk, then fold into the cache) -----

    def save_handshake(self, ap: "AccessPoint", client_mac: str) -> Optional[HashlineSaveResult]:
        result = self._save_hashlines(ap, CaptureType.HS, lambda: save.save_handshake(ap, client_mac))
        if result is not None and Config.save_pcap:
            written = self._handshake_pcaps.save(ap, client_mac)
            indexed = {c.path for c in self.persisted(ap.bssid)}
            for path in written:
                if str(path) not in indexed:
                    match = LEGACY_CAPTURE_RE.match(path.name)
                    if match is None:
                        raise ValueError(f"{path.name} is not a wifit3 capture file name")
                    epoch = int(match.group("epoch"))
                    self._index.setdefault(ap.bssid, []).insert(0, PersistedCapture(
                        type=CaptureType.HS, timestamp=epoch, path=str(path), bssid=ap.bssid,
                        ssid=safe_ssid(ap.ssid)))
            if written:
                self.notify_changed(ap.bssid)
        return result

    def save_pmkid(self, ap: "AccessPoint", client_mac: str) -> Optional[HashlineSaveResult]:
        return self._save_hashlines(ap, CaptureType.PMKID, lambda: save.save_pmkid(ap, client_mac))

    def save_sae_commit(self, capture: SaeCapture) -> SaveResult:
        """Write ``capture`` and its PWE to captures/."""
        if not capture.ssid or capture.ssid_bytes is None:
            raise ValueError("Cannot save an SAE Commit when the SSID is hidden")
        result = save_sae_capture(capture)
        update_meta(capture.ssid, capture.bssid, capture.ssid_bytes)
        if result.was_new:
            match = LEGACY_CAPTURE_RE.match(result.path.name)
            if match is None:
                raise ValueError(f"{result.path.name} is not a wifit3 capture file name")
            epoch = int(match.group("epoch"))
            persisted = PersistedCapture(
                type=CaptureType.SAE, timestamp=epoch, path=str(result.path), bssid=capture.bssid,
                ssid=capture.ssid, ssid_bytes=capture.ssid_bytes)
            self._insert_capture(persisted)
            own_psks = {key.value for key in self.ap_state(capture.bssid).keys}
            related_psks = {key.value for other, _ in self._related_aps(capture.bssid, capture.ssid)
                            for key in self.ap_state(other).keys
                            if key.type == CaptureType.WPA_PSK and not RAW_PMK_RE.fullmatch(key.value)}
            target = sae_target(capture)
            for psk in related_psks - own_psks:
                if target is not None and passphrase_matches(target, psk_bytes(psk)):
                    self.save_wpa_psk(capture.ssid, capture.bssid, psk)
                    break
            self._auto_crack_sae(persisted, capture)
        return result

    def _auto_crack_sae(self, capture: PersistedCapture, commit: SaeCapture) -> None:
        """Crack a new Commit when auto-crack is on: with hashcat when it is the chosen tool and has the
        mode (see ``submit_checked_auto_cracks``), else with SAE Crack."""
        hashline = sae_hashline(commit)
        if not Config.auto_crack or hashline is None:
            return
        state = self.ap_state(capture.bssid)
        if state.status is PasswordStatus.CURRENT:
            return      # don't auto-crack known networks
        if not crosses_sae_auto_crack_threshold(state.sae_commits):
            return
        hashcat_config = None
        if Config.auto_crack == ToolName.HASHCAT:
            hashcat_config = self.manager.tools[ToolName.HASHCAT].auto_crack_config()
        if hashcat_config is None:
            self._auto_crack_with_sae_crack(capture, hashline, commit.hash_mode)
            return
        has_hash_mode = self._hash_mode_executor.submit(
            HashcatTool.has_hash_mode, hashcat_config["hashcat_exe"], commit.hash_mode)
        self._hash_mode_checks.append(
            _HashModeCheck(has_hash_mode, capture, hashline, commit.hash_mode, hashcat_config))

    def submit_checked_auto_cracks(self) -> None:
        """Queue the new SAE Commits whose hashcat has answered; polled, so only the UI thread adds jobs."""
        for check in list(self._hash_mode_checks):
            if not check.has_hash_mode.done():
                continue
            self._hash_mode_checks.remove(check)
            if check.has_hash_mode.result():
                self.manager.submit_job(ToolName.HASHCAT, check.capture, self.add_probed_ssids(check.hashcat_config),
                                        hashlines=[check.hashline], auto_crack=True, hash_mode=check.hash_mode)
            else:
                logger.info(f"{check.hashcat_config['hashcat_exe']} has no mode {check.hash_mode}: using SAE Crack")
                self._auto_crack_with_sae_crack(check.capture, check.hashline, check.hash_mode)

    def _auto_crack_with_sae_crack(self, capture: PersistedCapture, hashline: str, hash_mode: HashMode) -> None:
        config = self.manager.tools[ToolName.SAE_CPU_CRACK].auto_crack_config()
        if config is not None:
            self.manager.submit_job(ToolName.SAE_CPU_CRACK, capture, self.add_probed_ssids(config),
                                    hashlines=[hashline], auto_crack=True, hash_mode=hash_mode)

    def _save_hashlines(self, ap: "AccessPoint", kind: CaptureType,
                        write: Callable[[], Optional[SaveResult]]) -> Optional[HashlineSaveResult]:
        """Run ``write``; date its new hashlines in the .meta and check them against the saved PSKs.
        Unless one matches, auto-crack the AP's uncracked hashlines (every SSID's)."""
        state = self.ap_state(ap.bssid)
        result = write()
        if not result:
            return None
        update_meta(ap.ssid, ap.bssid, ap.ssid_bytes)
        if not result.was_new:
            return HashlineSaveResult(result.path, was_new=False)
        capture = PersistedCapture(type=kind, timestamp=int(time.time()), path=str(result.path),
                                   bssid=ap.bssid, ssid=ap.ssid, ssid_bytes=ap.ssid_bytes)
        after = read_hashlines(ap.bssid, [*self.persisted(ap.bssid), capture])
        before = {h.id: h.line for h in state.hashlines}
        new_lines = {hid: raw_and_line for hid, raw_and_line in after.items() if hid not in before}
        matches_saved_psk = None
        if new_lines:
            ap_state.record_hashlines_captured(ap.ssid, ap.bssid, [raw for raw, _ in new_lines.values()])
            psks = {k.value for k in state.keys if k.type == CaptureType.WPA_PSK}
            psks |= {psk for psk in (ap.wps_pbc_psk, ap.wps_pin_psk) if psk}
            matches_saved_psk = psk_verdict(psks, [line for _, line in new_lines.values()])
        self._insert_capture(capture)
        if new_lines and not matches_saved_psk:
            lines = [line for _, line in new_lines.values()]
            related_psks = {key.value for other, _ in self._related_aps(ap.bssid, ap.ssid)
                            for key in self.ap_state(other).keys if key.type == CaptureType.WPA_PSK}
            for psk in related_psks - psks:
                if any(psk_matches(psk, line) for line in lines):
                    self.save_wpa_psk(ap.ssid, ap.bssid, psk)
                    psks.add(psk)
            matches_saved_psk = psk_verdict(psks, lines)
        if not matches_saved_psk:
            self._auto_crack(ap, state)
        return HashlineSaveResult(result.path, was_new=True, matches_saved_psk=matches_saved_psk)

    def _auto_crack(self, ap: "AccessPoint", before: ApState) -> None:
        """Crack the AP's uncracked hashlines except when the password is CURRENT."""
        tool = self.manager.tools.get(Config.auto_crack) if Config.auto_crack else None
        config = tool.auto_crack_config() if tool is not None else None
        if tool is None or config is None:
            return
        after = self.ap_state(ap.bssid)
        if after.status is PasswordStatus.CURRENT:  # Don't auto-crack known networks
            return
        became_stale = before.status is PasswordStatus.CURRENT and after.status is PasswordStatus.STALE
        if not (crosses_auto_crack_threshold([h.line for h in before.hashlines],
                                             [h.line for h in after.hashlines]) or became_stale):
            return
        uncracked = [h.line for h in after.uncracked]
        if after.hashline_capture is not None and tool.can_crack(uncracked):
            self.manager.submit_job(tool.name, after.hashline_capture, self.add_probed_ssids(config),
                                    auto_crack=True, hashlines=[h.raw for h in after.uncracked])

    def record_live_verification(self, key: Key, correct: bool) -> None:
        """Note that a live check against the AP accepted or rejected the key."""
        ap_state.record_live_verification(key, correct)
        self.notify_changed(key.newest_capture.bssid)

    def save_wep_key(self, ap: "AccessPoint", key: bytes, manual: bool = False) -> Optional[SaveResult]:
        """``manual``: typed in, not recovered from the AP, so unverified until a live check."""
        if not key:
            return None
        saved = self._saved_key(ap.bssid, CaptureType.WEP, key.hex())
        if saved is not None:
            result = SaveResult(Path(saved.path), was_new=False)
        else:
            result = SaveResult(save.write_wep_key(ap, key), was_new=True)
        update_meta(ap.ssid, ap.bssid, ap.ssid_bytes)
        if result.was_new:
            if manual:
                ap_state.record_manual_capture(ap.ssid, ap.bssid, result.path)
            self._insert_capture(PersistedCapture(
                type=CaptureType.WEP, timestamp=int(time.time()), path=str(result.path),
                bssid=ap.bssid, value=key.hex(), ssid=ap.ssid))
        elif not manual:
            self._record_key_recovered_again(ap.bssid, (CaptureType.WEP, key.hex()))
        return result

    def save_wps_pin(self, ap: "AccessPoint", pin: str, psk: Optional[str],
                     manual: bool = False) -> Optional[SaveResult]:
        """``manual``: typed in, not recovered from the AP, so unverified until a live check."""
        if psk == "":
            return None
        saved = self._saved_key(ap.bssid, CaptureType.WPS_PIN, psk, pin)
        if saved is not None:
            result = SaveResult(Path(saved.path), was_new=False)
        else:
            result = SaveResult(save.write_wps_pin(ap, pin, psk), was_new=True)
        update_meta(ap.ssid, ap.bssid, ap.ssid_bytes)
        if result.was_new:
            if manual:
                ap_state.record_manual_capture(ap.ssid, ap.bssid, result.path)
            self._insert_capture(PersistedCapture(
                type=CaptureType.WPS_PIN, timestamp=int(time.time()), path=str(result.path),
                bssid=ap.bssid, value=psk, pin=pin, ssid=ap.ssid))
        elif psk and not manual:
            self._record_key_recovered_again(ap.bssid, (CaptureType.WPA_PSK, psk))
        return result

    def save_wps_pbc(self, ap: "AccessPoint", psk: str) -> Optional[SaveResult]:
        if not psk:
            return None
        saved = self._saved_key(ap.bssid, CaptureType.WPS_PBC, psk)
        if saved is not None:
            result = SaveResult(Path(saved.path), was_new=False)
        else:
            result = SaveResult(save.write_wps_pbc(ap, psk), was_new=True)
        update_meta(ap.ssid, ap.bssid, ap.ssid_bytes)
        if result.was_new:
            self._insert_capture(PersistedCapture(
                type=CaptureType.WPS_PBC, timestamp=int(time.time()), path=str(result.path),
                bssid=ap.bssid, value=psk, ssid=ap.ssid))
        else:
            self._record_key_recovered_again(ap.bssid, (CaptureType.WPA_PSK, psk))
        return result

    def _record_key_recovered_again(self, bssid: str, key_id: tuple[CaptureType, str]) -> None:
        """The AP gave up a key already saved: a correct live check, so it is CURRENT again."""
        key = next((k for k in self.ap_state(bssid).keys if k.id == key_id), None)
        if key is not None:
            self.record_live_verification(key, True)

    def save_wpa_psk(self, ssid: Optional[str], bssid: str, psk: str, manual: bool = False,
                     ssid_bytes: Optional[bytes] = None) -> Optional[SaveResult]:
        """``manual``: typed in, not cracked or recovered from the AP."""
        if not psk:
            return None
        saved = self._saved_key(bssid, CaptureType.WPA_PSK, psk)
        if saved is not None:
            result = SaveResult(Path(saved.path), was_new=False)
        else:
            result = SaveResult(save.write_wpa_psk(ssid, bssid, psk), was_new=True)
        update_meta(ssid, bssid, ssid_bytes)
        if result.was_new:
            if manual:
                ap_state.record_manual_capture(ssid, bssid, result.path)
            self._insert_capture(PersistedCapture(
                type=CaptureType.WPA_PSK, timestamp=int(time.time()), path=str(result.path),
                bssid=bssid, value=psk, ssid=ssid))
        return result

    def _saved_key(self, bssid: str, capture_type: CaptureType, value: Optional[str],
                   pin: Optional[str] = None) -> Optional[PersistedCapture]:
        """The AP's indexed capture of this type holding ``value`` (and ``pin``)."""
        for capture in self.persisted(bssid):
            if capture.type == capture_type and capture.value == value and capture.pin == pin:
                return capture
        return None

    # ----- filesystem ops (the screen goes through these, never touches disk) -----

    def recover_sae_pwe(self, capture: PersistedCapture) -> bool:
        """Recover and store the PWE of an old SAE capture saved without one, or record that its AP is
        not vulnerable; True when the PWE was recovered."""
        path = Path(capture.path)
        sae_capture = read_sae_capture(path)
        if sae_capture is None:
            raise ValueError(f"Not a readable SAE capture: {path.name}")
        state = recover_state(sae_capture.scalar)
        if state is not None and store_recovered_state(sae_capture, state):
            write_sae_capture(sae_capture, path)
            recovered = True
        else:
            record_exhausted(sae_capture.ssid, sae_capture.bssid, STATE_SEARCH_IDENTITY, STATE_SEARCH_NAME,
                             [sae_capture_id(sae_capture)])
            recovered = False
        self.notify_changed(capture.bssid)
        return recovered

    def delete_ap(self, bssid: str) -> None:
        """Delete every file of the AP in captures/ (each SSID's captures and .meta, the WPS
        resume file) and drop the cache entries backed by them."""
        captures_dir = Path(Config.captures_dir)
        paths = {Path(c.path) for c in self.persisted(bssid)}
        paths.update(captures_dir.glob(f"*_{bssid_to_dashed(bssid)}[._]*"))
        paths.add(captures_dir / wps_run_state_name(bssid))
        self._delete_files(bssid, paths)

    def delete_key(self, bssid: str, key_id: tuple[CaptureType, str]) -> None:
        """Delete every capture file holding the AP's key ``key_id`` (and any key held only in those
        files), with their live checks and Add key marks."""
        state = self.ap_state(bssid)
        key = next((k for k in state.keys if k.id == key_id), None)
        if key is None:
            return
        paths = {Path(c.path) for c in key.captures}
        removed = [k for k in state.keys if {Path(c.path) for c in k.captures} <= paths]
        try:
            self._delete_files(bssid, paths)
        finally:
            gone = [k for k in removed if not any(Path(c.path).exists() for c in k.captures)]
            for gone_key in gone:
                ap_state.forget_key(gone_key)
            if gone:
                self.notify_changed(bssid)

    def _delete_files(self, bssid: str, paths: set[Path]) -> None:
        """Delete ``paths``, drop the deleted ones from the index and notify every BSSID that lost one;
        re-raises the first failed delete."""
        errors: list[OSError] = []
        try:
            for path in paths:
                try:
                    path.unlink(missing_ok=True)
                except OSError as exc:
                    errors.append(exc)
        finally:
            deleted = {path for path in paths if not path.exists()}
            changed = {bssid}
            for indexed_bssid in list(self._index):
                remaining = [c for c in self._index[indexed_bssid] if Path(c.path) not in deleted]
                if len(remaining) == len(self._index[indexed_bssid]):
                    continue
                changed.add(indexed_bssid)
                if remaining:
                    self._index[indexed_bssid] = remaining
                else:
                    del self._index[indexed_bssid]
            for changed_bssid in changed:
                self.notify_changed(changed_bssid)
        if errors:
            raise errors[0]

    def zip_captures(self, captures: List[PersistedCapture],
                     save_as: Optional[Path] = None) -> Optional[Path]:
        """Zip the given captures' files (deduped) into ``save_as``, defaulting to a
        timestamped archive beside captures/. None if none of the files exist."""
        paths: List[Path] = []
        seen: set[str] = set()
        for p in [Path(c.path) for c in captures] + [meta_path(c.ssid, c.bssid) for c in captures]:
            if p.is_file() and str(p) not in seen:
                seen.add(str(p))
                paths.append(p)
        if not paths:
            return None
        if save_as is None:
            save_as = Path(Config.captures_dir).parent / f"wifit3_captures_{int(time.time())}.zip"
        with zipfile.ZipFile(save_as, "w", zipfile.ZIP_DEFLATED) as zf:
            for p in paths:
                zf.write(p, arcname=p.name)
        return save_as

    def open_directory(self) -> None:
        """Reveal captures/ in the OS file manager; FileNotFoundError before the first capture."""
        captures_dir = Path(Config.captures_dir)
        if not captures_dir.is_dir():
            raise FileNotFoundError(f"No captures dir: {captures_dir}")
        _open_in_file_manager(captures_dir)

    # ----- legacy .hc22000 consolidation (temporary: pre-aggregate installs) ---

    def _legacy_hc_files(self) -> List[Path]:
        """Pre-aggregate per-capture .hc22000 files still on disk (one file per
        capture, vs today's one aggregate file per AP)."""
        root = Path(Config.captures_dir)
        if not root.is_dir():
            return []
        return [p for p in root.iterdir()
                if p.is_file() and (m := LEGACY_CAPTURE_RE.match(p.name))
                and m.group("ext") == "hc22000"]

    def legacy_hc_file_count(self) -> int:
        """Number of legacy per-capture .hc22000 files that could be consolidated."""
        return len(self._legacy_hc_files())

    def legacy_hc_unique_count(self) -> int:
        """Distinct SSID+BSSID the legacy files would collapse into (one file each)."""
        return len({f"{safe_ssid(m.group('ssid'))}_{bssid_to_dashed(m.group('bssid'))}"
                    for p in self._legacy_hc_files()
                    if (m := LEGACY_CAPTURE_RE.match(p.name))})

    def consolidate_legacy_hc_files(self) -> tuple[int, int]:
        """Merge legacy per-capture .hc22000 files into one per AP, then refresh the
        cache. Returns (migrated_ap_count, deleted_file_count)."""
        migrated, deleted = save.consolidate_hc_files(Path(Config.captures_dir))
        self.refresh()
        return migrated, deleted

    # ----- .hc49800 and .hc51200 files of SAE Commits saved before wifit3 wrote them -----

    def write_missing_sae_hashline_files(self) -> None:
        """Write the .hc49800 or .hc51200 of each Commit whose PWE was recovered before wifit3 wrote them."""
        for captures in self._index.values():
            for capture in captures:
                if capture.type is not CaptureType.SAE:
                    continue
                path = Path(capture.path)
                sae_capture = read_sae_capture(path)
                if sae_capture is None:
                    continue
                hashline_path = sae_hashline_path(path, sae_capture.hash_mode)
                if hashline_path.exists():
                    continue
                try:
                    write_sae_hashline(sae_capture, path)
                except (OSError, ValueError):       # ValueError: a malformed MAC in the _sae.json
                    logger.warning(f"Could not write {hashline_path}", exc_info=True)

    # ----- legacy .meta nicknames (v0.6 to v0.7) -----

    def move_nicknames_to_config(self) -> None:
        """Once, when config.toml has no [nicknames] table: move each AP's nickname from the .meta of its
        newest capture's SSID into Config, save it (raises ConfigError), then drop the .meta key."""
        if Config.nicknames is not None:
            return
        Config.nicknames = {}
        nickname_meta_paths: List[Path] = []
        for bssid in self._index:
            path = meta_path(self.ssid(bssid), bssid)
            nickname = read_meta(path).get("nickname")
            if isinstance(nickname, str) and nickname:
                Config.set_nickname(bssid, nickname)
                nickname_meta_paths.append(path)
        Config.save()
        for path in nickname_meta_paths:
            try:
                update_meta_file(path, nickname=None)
            except OSError:
                logger.warning(f"Could not remove the nickname from {path}", exc_info=True)
