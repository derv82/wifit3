"""An SAE Commit under captures/ as JSON: the captured frame, plus the LFSR state, mask and PWE
recovered from it."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from wifit3.dot11.mac import str_to_mac
from wifit3.dot11.sae import SaeGroup, SaeCommitStatus
from wifit3.persist.common import bssid_to_colon
from wifit3.persist.config import Config
from wifit3.persist.save import SaveResult, existing_captures, fresh_path

SAE_SUFFIX = "_sae.json"
_HEX_LENGTH = 64


@dataclass
class SaeCapture:
    """One AP SAE Commit and the PWE it yields. The recovery fields stay None until the state
    search fills them in. ``method`` is stored under the JSON key "status", the Commit field it
    comes from."""
    bssid: str
    ssid: Optional[str]
    ssid_bytes: Optional[bytes]
    client_mac: str
    method: SaeCommitStatus
    group: int
    captured_at: int
    scalar: int
    element_x: int
    element_y: int
    lfsr_state: Optional[int] = None
    mask: Optional[int] = None
    pwe_x: Optional[int] = None
    pwe_y: Optional[int] = None


def sae_capture_id(capture: SaeCapture) -> str:
    """The scalar's first 16 hex digits: a Commit's id in its AP's .meta, the length of a hashline's."""
    return f"{capture.scalar:0{_HEX_LENGTH}x}"[:16]


def _optional_int(value: Optional[str]) -> Optional[int]:
    return None if value is None else int(value, 16)


def hc49800_line(capture: SaeCapture) -> Optional[str]:
    """The SAE*01 hashcat line of a recovered hunting-and-pecking group-19 PWE, else None."""
    if (capture.pwe_x is None or capture.ssid_bytes is None
            or capture.method == SaeCommitStatus.HASH_TO_ELEMENT or capture.group != SaeGroup.P256):
        return None
    return (f"SAE*01*{capture.pwe_x:0{_HEX_LENGTH}x}*{str_to_mac(capture.bssid).hex()}"
            f"*{str_to_mac(capture.client_mac).hex()}*{capture.ssid_bytes.hex()}")


def write_sae_capture(capture: SaeCapture, path: Path) -> None:
    """Write or overwrite ``path``: both for a new capture and to store a recovered PWE."""
    document = {
        "bssid": capture.bssid,
        "ssid": capture.ssid,
        "ssid_bytes": None if capture.ssid_bytes is None else capture.ssid_bytes.hex(),
        "client_mac": capture.client_mac,
        "status": int(capture.method),
        "group": capture.group,
        "captured_at": capture.captured_at,
        "scalar": f"{capture.scalar:0{_HEX_LENGTH}x}",
        "element_x": f"{capture.element_x:0{_HEX_LENGTH}x}",
        "element_y": f"{capture.element_y:0{_HEX_LENGTH}x}",
        "lfsr_state": None if capture.lfsr_state is None else f"{capture.lfsr_state:08x}",
        "mask": None if capture.mask is None else f"{capture.mask:0{_HEX_LENGTH}x}",
        "pwe_x": None if capture.pwe_x is None else f"{capture.pwe_x:0{_HEX_LENGTH}x}",
        "pwe_y": None if capture.pwe_y is None else f"{capture.pwe_y:0{_HEX_LENGTH}x}",
    }
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def read_sae_capture(path: Path) -> Optional[SaeCapture]:
    """``path`` as a SaeCapture, or None when it is unreadable or malformed."""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    stored_ssid_bytes = document.get("ssid_bytes")
    try:
        return SaeCapture(
            bssid=bssid_to_colon(document["bssid"]),
            ssid=document.get("ssid"),
            ssid_bytes=None if stored_ssid_bytes is None else bytes.fromhex(stored_ssid_bytes),
            client_mac=document["client_mac"],
            method=SaeCommitStatus(int(document["status"])),
            group=int(document.get("group", SaeGroup.P256)),
            captured_at=int(document.get("captured_at", 0)),
            scalar=int(document["scalar"], 16),
            element_x=int(document["element_x"], 16),
            element_y=int(document["element_y"], 16),
            lfsr_state=_optional_int(document.get("lfsr_state")),
            mask=_optional_int(document.get("mask")),
            pwe_x=_optional_int(document.get("pwe_x")),
            pwe_y=_optional_int(document.get("pwe_y")))
    except (AttributeError, KeyError, TypeError, ValueError):
        return None


def save_sae_capture(capture: SaeCapture) -> SaveResult:
    """A new captures/ file, or the existing one whose commit carries the same scalar."""
    captures_dir = Path(Config.captures_dir)
    for path in existing_captures(captures_dir, capture.bssid, SAE_SUFFIX):
        stored = read_sae_capture(path)
        if stored is not None and stored.scalar == capture.scalar:
            return SaveResult(path=path, was_new=False)
    captures_dir.mkdir(parents=True, exist_ok=True)
    path = fresh_path(captures_dir, capture.ssid, capture.bssid, SAE_SUFFIX, capture.captured_at)
    write_sae_capture(capture, path)
    return SaveResult(path=path, was_new=True)
