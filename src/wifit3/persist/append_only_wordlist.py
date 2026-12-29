"""Append-only wordlists of every probed SSID and EAP identity, across sessions."""
from __future__ import annotations

from pathlib import Path
from typing import Callable, Iterable, Optional, Set

from wifit3.persist.config import Config

PROBED_SSIDS_FILE_NAME = "probed_ssids.txt"
EAP_IDS_FILE_NAME = "eap_ids.txt"


class AppendOnlyWordlist:
    """Appends each new word to ``{captures_dir}/{file_name}`` while the pref is on."""

    def __init__(self, file_name: str, on_error: Callable[[Path, OSError], None]) -> None:
        self._file_name = file_name
        self._on_error = on_error
        self._loaded_path: Optional[Path] = None
        self._failed_path: Optional[Path] = None
        self._saved: Set[str] = set()
        self._last_count = 0

    def sync(self, words: Set[str]) -> None:
        """Follow the pref and captures_dir; append every word not yet in the file."""
        if not Config.save_probed_ssids:
            self._loaded_path = None
            self._failed_path = None
            self._saved = set()
            self._last_count = 0
            return
        path = Path(Config.captures_dir) / self._file_name
        if path == self._failed_path:
            return
        if path != self._loaded_path:
            self._failed_path = None
            try:
                with path.open(encoding="utf-8", errors="ignore") as f:
                    self._saved = {line.rstrip("\n") for line in f}
            except FileNotFoundError:
                self._saved = set()
            except OSError as e:
                self._fail(path, e)
                return
            self._loaded_path = path
            self._last_count = 0
        if len(words) == self._last_count:
            return
        self._last_count = len(words)
        self._write(path, sorted(words - self._saved))

    def _write(self, path: Path, words: Iterable[str]) -> None:
        unsaved = [word for word in words if "\n" not in word and "\r" not in word]
        if not unsaved:
            return
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8", newline="\n") as f:
                f.writelines(word + "\n" for word in unsaved)
        except OSError as e:
            self._fail(path, e)
            return
        self._saved.update(unsaved)

    def _fail(self, path: Path, error: OSError) -> None:
        self._loaded_path = None
        self._failed_path = path
        self._saved = set()
        self._last_count = 0
        self._on_error(path, error)
