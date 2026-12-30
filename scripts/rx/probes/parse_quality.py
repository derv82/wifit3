"""Parse-quality probe (passive): counts beacons and probe responses whose BSSID can't be an AP's MAC.

Those BSSIDs come from corrupt frames the driver should have dropped, e.g. ones that failed the CRC.
Other frame types are skipped: a probe request's BSSID is normally broadcast.
"""
from __future__ import annotations

import argparse
from typing import Any

from wifit3.dot11.packet import BeaconPacket, ProbeResponsePacket

from .base import Probe


def _bssid_sane(bssid: str | None) -> bool:
    """False for a group, all-zero, all-same-byte or malformed MAC."""
    if not bssid:
        return False
    parts = bssid.split(":")
    if len(parts) != 6:
        return False
    try:
        byts = [int(p, 16) for p in parts]
    except ValueError:
        return False
    if byts[0] & 0x01:  # multicast / broadcast
        return False
    if all(b == 0x00 for b in byts):
        return False
    if all(b == 0xFF for b in byts):
        return False
    if all(b == byts[0] for b in byts):
        return False
    return True


class ParseQualityProbe(Probe):
    name = "parse-quality"

    def __init__(self) -> None:
        self._oui_sane = 0
        self._oui_garbage = 0
        self._examples: list[str] = []  # first few garbage BSSIDs seen

    def add_args(self, parser: argparse.ArgumentParser) -> None:
        # No own args yet. Runs whenever active probes deliver frames.
        pass

    def is_enabled(self, args: argparse.Namespace) -> bool:
        return not args.skip_parse_quality

    def apply_multiplier(self, args: argparse.Namespace, mult: float) -> None:
        pass

    def attach(self, iface) -> None:
        iface.register_rx_callback(self._on_raw)

    async def run(self, iface, args: argparse.Namespace) -> Any:
        # Passive: all the work happens in the rx callback.
        return None

    def finalize(self) -> Any:
        return dict(
            oui_sane=self._oui_sane,
            oui_garbage=self._oui_garbage,
            garbage_examples=list(self._examples),
        )

    def _on_raw(self, pkt) -> None:
        if not isinstance(pkt, (BeaconPacket, ProbeResponsePacket)):
            return
        if _bssid_sane(pkt.bssid):
            self._oui_sane += 1
        else:
            self._oui_garbage += 1
            if len(self._examples) < 5:
                self._examples.append(pkt.bssid)

    def verdict_lines(self, result, args) -> list[str]:
        if not result:
            return ["- Parse-quality probe: no result."]
        garbage = result["oui_garbage"]
        checked = result["oui_sane"] + garbage
        if checked == 0:
            return ["- WARN  BSSID OUI sanity: no beacons or probe responses to check."]
        garbage_pct = 100.0 * garbage / checked
        flag = "WARN " if garbage_pct > 1.0 else "OK   "
        return [
            f"- {flag} BSSID OUI sanity: {garbage}/{checked} beacons + probe responses "
            f"garbage ({garbage_pct:.2f}%)."
        ]

    def report_lines(self, result, args) -> list[str]:
        if not result:
            return []
        lines: list[str] = [
            "## Section 3 - Parse quality",
            "",
            "Beacons and probe responses only:",
            "",
            f"- BSSID OUI sane: {result['oui_sane']}",
            f"- BSSID OUI garbage: {result['oui_garbage']}",
        ]
        if result["garbage_examples"]:
            lines.append(
                f"- First garbage BSSIDs: {', '.join(result['garbage_examples'])}"
            )
        lines.append("")
        return lines

    def csv_section(self, w, result) -> None:
        if not result:
            return
        w.writerow(["# parse-quality"])
        w.writerow(["oui_sane", "oui_garbage"])
        w.writerow([result["oui_sane"], result["oui_garbage"]])
        if result["garbage_examples"]:
            w.writerow([])
            w.writerow(["# parse-quality.garbage_bssid_examples"])
            for ex in result["garbage_examples"]:
                w.writerow([ex])
        w.writerow([])
