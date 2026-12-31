"""Import of capture files, directories and zips into the captures directory."""
from __future__ import annotations

import json
import re
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any, Optional

from wifit3.crack.handshake import hc22000_line
from wifit3.crack.hc22000_format import Hc22000Line, parse_hc22000, pmkid_hashline
from wifit3.crack.wpa_psk import hashcat_plain, pmk_matches
from wifit3.dot11.ie import ssid_text
from wifit3.models import CaptureType
from wifit3.persist.ap_state import HASHLINES_KEY, LIVE_VERIFICATIONS_KEY, MANUAL_CAPTURES_KEY
from wifit3.persist.capture_history import body_ssid, read_wep_key, read_wps_psk
from wifit3.persist.common import LEGACY_CAPTURE_RE, bssid_to_colon, bssid_to_dashed
from wifit3.persist.config import Config
from wifit3.persist.exhaustion import EXHAUSTED_KEY, WORDLISTS_KEY
from wifit3.persist.hc22000 import Hc22000Import
from wifit3.persist.meta import read_meta, update_meta_file
from wifit3.persist.pcap.handshakes import FourWayHandshake, read_access_points, read_handshakes
from wifit3.persist.pcap.reader import pcap_frames
from wifit3.persist.save import fresh_path
from wifit3.persist.vault import Vault

PCAP_EXTENSIONS = (".cap", ".pcap", ".pcapng")
IMPORT_EXTENSIONS = (".hc22000", *PCAP_EXTENSIONS, ".txt", ".meta", ".potfile")
MERGED_META_KEYS = ("bssid", "ssid", "ssid_hex", HASHLINES_KEY, LIVE_VERIFICATIONS_KEY, MANUAL_CAPTURES_KEY,
                    EXHAUSTED_KEY, WORDLISTS_KEY)
HASHCAT_POTFILE_LINE_RE = re.compile(rb"([0-9a-f]{64})\*((?:[0-9a-f]{2}){1,32}):(.+)")   # PMK*ESSID hex:PSK
WPA_SEC_POTFILE_LINE_RE = re.compile(rb"([0-9a-f]{12}):[0-9a-f]{12}:(.+)")               # AP MAC:client MAC:ESSID:PSK


@dataclass
class CaptureImport(Hc22000Import):
    """One import: the selected files and directories (recursive), zips read in memory; other file types
    and anything in Config.captures_dir are skipped."""
    files: int = 0
    four_ways: dict[tuple[str, str, bytes], FourWayHandshake] = field(default_factory=dict)  # (BSSID, client, ANonce)
    psks: list[tuple[str, str, str, str]] = field(default_factory=list)    # (name, SSID, BSSID, PSK)
    hashcat_psks: list[tuple[str, bytes, bytes, str]] = field(default_factory=list)    # (name, PMK, ESSID, PSK)
    wpa_sec_psks: list[tuple[str, str, bytes, str]] = field(default_factory=list)      # (name, BSSID, ESSID, PSK)
    keys: int = 0
    nicknames: int = 0

    def add_paths(self, paths: list[Path]) -> None:
        captures_dir = Path(Config.captures_dir).resolve()
        for path in paths:
            if path.is_dir():
                file_paths = sorted(p for p in path.rglob("*") if p.is_file())
            else:
                file_paths = [path]
            for file_path in file_paths:
                if file_path.resolve().is_relative_to(captures_dir):
                    continue
                name = file_path.relative_to(path.parent).as_posix()
                if file_path.suffix.lower() == ".zip":
                    self._add_zip(name, file_path)
                    continue
                if not self._is_import_file(file_path.name):
                    continue
                try:
                    data = file_path.read_bytes()
                    date = int(file_path.stat().st_mtime)
                except OSError:
                    self.problems.append((name, "unreadable"))
                    continue
                self._add_file(name, data, date)
        if Config.save_pcap:
            self._write_pcaps()
        self.write_files()

    @staticmethod
    def _is_import_file(filename: str) -> bool:
        """An importable extension; a .txt only when wifit3 named it (a key file)."""
        path = PurePosixPath(filename)
        if path.suffix.lower() == ".txt":
            return LEGACY_CAPTURE_RE.match(path.name) is not None
        return path.suffix.lower() in IMPORT_EXTENSIONS

    def _add_zip(self, name: str, path: Path) -> None:
        try:
            with zipfile.ZipFile(path) as archive:
                for info in archive.infolist():
                    if info.is_dir():
                        continue
                    entry_name = f"{name}/{info.filename}"
                    if info.filename.lower().endswith(".zip"):
                        self.problems.append((entry_name, "zip inside zip, skipped"))
                        continue
                    if not self._is_import_file(info.filename):
                        continue
                    self._add_file(entry_name, archive.read(info), int(datetime(*info.date_time).timestamp()))
        except zipfile.BadZipFile:
            self.problems.append((name, "corrupt zip"))
        except OSError:
            self.problems.append((name, "unreadable"))

    def _add_file(self, name: str, data: bytes, date: int) -> None:
        self.files += 1
        extension = PurePosixPath(name).suffix.lower()
        if extension == ".hc22000":
            self.add_file(name, data.decode("utf-8", errors="replace"), date)
        elif extension in PCAP_EXTENSIONS:
            self._add_pcap(name, data)
        elif extension == ".txt":
            self._add_key_file(name, data)
        elif extension == ".potfile":
            self._add_potfile(name, data)
        else:
            self._add_meta(name, data)

    def _add_meta(self, name: str, data: bytes) -> None:
        """Merge a .meta into the captures directory's file of the same name, its values kept on conflict;
        a nickname goes to Config when the BSSID has none."""
        try:
            imported = json.loads(data)
        except (UnicodeError, json.JSONDecodeError):
            imported = None
        if not isinstance(imported, dict) or not isinstance(imported.get("bssid"), str):
            self.problems.append((name, "unreadable .meta"))
            return
        bssid = imported["bssid"]
        filename = PurePosixPath(name).name
        if not filename.lower().endswith(f"_{bssid_to_dashed(bssid)}.meta"):
            self.problems.append((name, "not a wifit3 .meta"))
            return
        path = Path(Config.captures_dir) / filename
        existing = read_meta(path)
        update_meta_file(path, **{key: self._merged(existing.get(key), imported[key])
                                  for key in MERGED_META_KEYS if key in imported})
        nickname = imported.get("nickname")
        if isinstance(nickname, str) and nickname and Config.nickname(bssid) is None:
            Config.set_nickname(bssid, nickname)
            self.nicknames += 1

    @staticmethod
    def _merged(existing: Any, imported: Any) -> Any:
        """``imported`` added to ``existing``: dicts merged by key, lists unioned, a bool true when either is;
        any other existing value is kept."""
        if existing is None:
            return imported
        if isinstance(existing, bool) and isinstance(imported, bool):
            return existing or imported
        if isinstance(existing, dict) and isinstance(imported, dict):
            merged = dict(existing)
            for key, value in imported.items():
                merged[key] = CaptureImport._merged(existing.get(key), value)
            return merged
        if isinstance(existing, list) and isinstance(imported, list):
            return existing + [item for item in imported if item not in existing]
        return existing

    def _add_key_file(self, name: str, data: bytes) -> None:
        """Copy a WEP key or WPS PIN file in under its own name; keep a WPA or WPS PBC PSK for save_psks."""
        filename = PurePosixPath(name).name
        match = LEGACY_CAPTURE_RE.match(filename)
        if match is None:
            self.problems.append((name, "not a wifit3 key file name"))
            return
        text = data.decode("utf-8", errors="replace")
        ssid = body_ssid(text, match.group("ssid"))
        bssid = bssid_to_colon(match.group("bssid"))
        kind = match.group("kind")
        if kind in ("wpa_psk", "wps_pbc"):
            psk = read_wps_psk(text)
            if psk is None:
                self.problems.append((name, "no PSK found"))
            else:
                self.psks.append((name, ssid, bssid, psk))
        elif kind == "wep_key" and read_wep_key(text) is None:
            self.problems.append((name, "no WEP key found"))
        elif kind in ("wep_key", "wps_pin"):
            path = Path(Config.captures_dir) / filename
            if path.exists():
                self.duplicates += 1
                return
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            self.keys += 1
            self.bssids.add(bssid)

    def _add_potfile(self, name: str, data: bytes) -> None:
        """Keep each hashcat 22000 or wpa-sec founds PSK for save_psks."""
        unrecognized = 0
        colons = 0
        for line in data.splitlines():
            if not line.strip():
                continue
            hashcat_match = HASHCAT_POTFILE_LINE_RE.fullmatch(line)
            wpa_sec_match = WPA_SEC_POTFILE_LINE_RE.fullmatch(line)
            if hashcat_match is not None:
                pmk, essid, plain = hashcat_match.groups()
                psk = hashcat_plain(plain.decode("utf-8", errors="replace"))
                self.hashcat_psks.append((name, bytes.fromhex(pmk.decode()), bytes.fromhex(essid.decode()), psk))
            elif wpa_sec_match is not None and wpa_sec_match.group(2).count(b":") == 1:
                mac_ap = wpa_sec_match.group(1).decode("ascii")
                bssid = ":".join(mac_ap[i:i + 2] for i in range(0, 12, 2))
                ssid_bytes, psk = wpa_sec_match.group(2).split(b":")
                self.wpa_sec_psks.append((name, bssid, ssid_bytes, psk.decode("utf-8", errors="replace")))
            elif wpa_sec_match is not None:
                colons += 1
            else:
                unrecognized += 1
        if colons:
            self.problems.append((name, f"{colons} wpa-sec lines skipped: ESSID or PSK contains ':'"))
        if unrecognized:
            self.problems.append((name, f"{unrecognized} lines not hashcat 22000 or wpa-sec"))

    def save_psks(self, vault: Vault) -> None:
        """Save each PSK: a key file's for an AP the Vault has a handshake or PMKID of, a hashcat potfile's
        for each AP with a hashline its PMK matches, a wpa-sec potfile's for its AP; then for related APs."""
        for name, ssid, bssid, psk in self.psks:
            captures = [c for c in vault.persisted(bssid) if c.type in (CaptureType.HS, CaptureType.PMKID)]
            if not captures:
                self.problems.append((name, "no handshake or PMKID of this AP, PSK skipped"))
                continue
            self._save_psk(vault, ssid, bssid, psk, None, manual=True)
        for name, bssid, ssid_bytes, psk in self.wpa_sec_psks:
            self._save_psk(vault, ssid_text(ssid_bytes), bssid, psk, ssid_bytes, manual=True)
        hashlines_by_ssid: dict[bytes, list[tuple[str, Hc22000Line]]] = {}
        if self.hashcat_psks:
            for bssid in {capture.bssid for capture in vault.all_captures()}:
                for hashline in vault.ap_state(bssid).hashlines:
                    hashlines_by_ssid.setdefault(bytes.fromhex(hashline.line.essid), []).append((bssid, hashline.line))
        unmatched: Counter[str] = Counter()
        for name, pmk, ssid_bytes, psk in self.hashcat_psks:
            bssids = {bssid for bssid, line in hashlines_by_ssid.get(ssid_bytes, []) if pmk_matches(pmk, line)}
            if not bssids:
                unmatched[name] += 1
            for bssid in sorted(bssids):
                self._save_psk(vault, ssid_text(ssid_bytes), bssid, psk, ssid_bytes, manual=False)
        for name, count in unmatched.items():
            self.problems.append((name, f"{count} hashcat lines match no hashline in the Vault"))

    def _save_psk(self, vault: Vault, ssid: str, bssid: str, psk: str, ssid_bytes: Optional[bytes],
                  manual: bool) -> None:
        result = vault.save_wpa_psk(ssid, bssid, psk, manual=manual, ssid_bytes=ssid_bytes)
        if result is None or not result.was_new:
            self.duplicates += 1
            return
        self.keys += 1
        self.bssids.add(bssid)
        vault.propagate_verified_psk(bssid, ssid, psk)

    def _add_pcap(self, name: str, data: bytes) -> None:
        """Each 4-way's and PMKID's hashline, dated by its frame; the 4-ways are kept for _write_pcaps."""
        found = False
        ssid_missing = False
        for ap in read_access_points(name, pcap_frames(data)):
            pairs_by_client = {hs.client_mac: hs.valid_pairs_by_instance() for hs in ap.handshakes.values()}
            crackable = [hs for hs in ap.handshakes.values() if pairs_by_client[hs.client_mac] or hs.pmkid]
            if not crackable:
                continue
            found = True
            if not ap.ssid_bytes:
                ssid_missing = True
                continue
            for hs in crackable:
                for anonce, pair in pairs_by_client[hs.client_mac].items():
                    hashline = hc22000_line(ap.ssid_bytes, hs, pair)
                    entry = parse_hc22000(hashline)
                    if entry is None:
                        self.problems.append((name, f"unparseable hashline {hashline}"))
                    else:
                        self.add_hashline(hashline, entry, int(pair.mic_frame.timestamp), pair.ap_accepted_password)
                    handshake = FourWayHandshake.from_pair(hs, pair, ap.ssid or "", ap.ssid_bytes,
                                                           ap.decloak_reveal_frame, ap.anonce_frames)
                    key = (ap.bssid, hs.client_mac, anonce)
                    if key not in self.four_ways or len(handshake.messages) > len(self.four_ways[key].messages):
                        self.four_ways[key] = handshake
                pmkid = pmkid_hashline(ap.ssid_bytes, hs)
                if pmkid is not None and hs.pmkid is not None:
                    date = min((m.timestamp for m in hs.messages if hs.pmkid in m.raw), default=ap.last_seen)
                    entry = parse_hc22000(pmkid)
                    if entry is None:
                        self.problems.append((name, f"unparseable hashline {pmkid}"))
                    else:
                        self.add_hashline(pmkid, entry, int(date))
        if not found:
            self.problems.append((name, "no handshakes or PMKIDs found"))
        if ssid_missing:
            self.problems.append((name, "SSID not found in beacon/probe/assoc frames"))

    def _write_pcaps(self) -> None:
        """Each 4-way the AP has no pcap of, in its own pcap named by its first frame's time."""
        captures_dir = Path(Config.captures_dir)
        saved_by_bssid: dict[str, set[tuple[str, bytes]]] = {}
        for (bssid, client_mac, anonce), handshake in self.four_ways.items():
            if bssid not in saved_by_bssid:
                saved = read_handshakes(bssid, handshake.ssid, self.saved_paths(bssid, ".pcap"))
                saved_by_bssid[bssid] = {(h.client_mac, bytes.fromhex(h.hashline.anonce)) for h in saved if h.hashline}
            if (client_mac, anonce) in saved_by_bssid[bssid]:
                continue
            handshake.write(fresh_path(captures_dir, handshake.ssid, bssid, "_handshake.pcap", int(handshake.first_seen)))
