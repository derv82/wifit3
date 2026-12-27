"""An SAE Commit under captures/ as JSON: the captured frame, plus the LFSR state, mask and PWE
recovered from it."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from wifit3.crack.sae import pt_from_pwe
from wifit3.dot11.mac import str_to_mac
from wifit3.dot11.sae import SaeGroup, SaeCommitStatus
from wifit3.models import HashMode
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

    @property
    def hash_mode(self) -> HashMode:
        return HashMode.SAE_HNP if self.method == SaeCommitStatus.HUNT_AND_PECK else HashMode.SAE_H2E


def sae_capture_id(capture: SaeCapture) -> str:
    """The scalar's first 16 hex digits: a Commit's id in its AP's .meta, the length of a hashline's."""
    return f"{capture.scalar:0{_HEX_LENGTH}x}"[:16]


def _optional_int(value: Optional[str]) -> Optional[int]:
    return None if value is None else int(value, 16)


def hc49800_line(pwe_x: int, ap_mac: bytes, client_mac: bytes, ssid_bytes: bytes) -> str:
    """The SAE*01 hashcat line of a hunting-and-pecking group-19 PWE; b"" for a hidden SSID."""
    return f"SAE*01*{pwe_x:0{_HEX_LENGTH}x}*{ap_mac.hex()}*{client_mac.hex()}*{ssid_bytes.hex()}"


def hc51200_line(pt_x: int, ap_mac: bytes, client_mac: bytes, ssid_bytes: bytes,
                 password_identifier: bytes) -> str:
    """The SAE*02 hashcat line of a hash-to-element group-19 PT; password_identifier is b"" when absent."""
    return (f"SAE*02*{pt_x:0{_HEX_LENGTH}x}*{ap_mac.hex()}*{client_mac.hex()}*{ssid_bytes.hex()}"
            f"*{password_identifier.hex()}")


def sae_hashline(capture: SaeCapture) -> Optional[str]:
    """``capture``'s line for its ``hash_mode``; None until its PWE has been recovered, for SAE-PK, and for
    H2E without an SSID, which hashcat rejects."""
    if (capture.pwe_x is None or capture.pwe_y is None
            or capture.method == SaeCommitStatus.HASH_TO_ELEMENT_PUBLIC_KEY):
        return None
    ap_mac, client_mac = str_to_mac(capture.bssid), str_to_mac(capture.client_mac)
    if capture.hash_mode is HashMode.SAE_HNP:
        return hc49800_line(capture.pwe_x, ap_mac, client_mac, capture.ssid_bytes or b"")
    pt = pt_from_pwe((capture.pwe_x, capture.pwe_y), ap_mac, client_mac)
    if pt is None or not capture.ssid_bytes:
        return None
    return hc51200_line(pt[0], ap_mac, client_mac, capture.ssid_bytes, b"")


def sae_hashline_path(sae_path: Path, hash_mode: HashMode) -> Path:
    """The .hc49800 or .hc51200 beside a Commit's _sae.json, with the same name."""
    return sae_path.with_name(f"{sae_path.name.removesuffix(SAE_SUFFIX)}.hc{hash_mode}")


def write_sae_hashline(capture: SaeCapture, sae_path: Path) -> None:
    """Write or overwrite the Commit's .hc49800 or .hc51200; nothing when it has no ``sae_hashline``."""
    hashline = sae_hashline(capture)
    if hashline is not None:
        sae_hashline_path(sae_path, capture.hash_mode).write_text(f"{hashline}\n", encoding="utf-8", newline="\n")


def write_sae_capture(capture: SaeCapture, path: Path) -> None:
    """Write or overwrite ``path``, for a new capture or to store a recovered PWE, and its .hc49800 or .hc51200."""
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
    write_sae_hashline(capture, path)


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
