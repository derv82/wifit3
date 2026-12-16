"""Display helpers for AP events: labels and the Rich-markup fragments the EAPOL aggregator
and the Scanner/Focus logs paint."""
from __future__ import annotations

from typing import List, Optional

from rich.markup import escape

from wifit3.campaigns import treelog
from wifit3.models.jobs import JobState, ToolStatus
from wifit3.persist.ap_state import PasswordStatus
from wifit3.ui.colors import PASSWORD_MISMATCH_COLOR
from wifit3.vault.tools.sae_crack import NO_STATE_ERROR
from wifit3.watchers.ap_watcher import EapolFrameSeen


# Human-readable labels for AccessPoint.decloak_method / ApEvent.method.
DECLOAK_METHOD_LABELS = {
    "beacon": "Beacon Leak",
    "probe_resp": "Probe Response",
    "assoc_req": "Association Request",
    "reassoc_req": "Reassociation Request",
    "assoc": "Association Response",
}


def _tick(ok: bool) -> str:
    return "[green]✓[/green]" if ok else "[red]✗[/red]"


def short_sta(mac: str) -> str:
    """A STA MAC trimmed to its last 3 octets (``…44:55:66``): enough to tell clients apart
    in the log without spending 17 chars per line. Shared with the Focus banners."""
    return ("…" + mac[-8:]) if mac else "…"


def _eapol_fields(ev: EapolFrameSeen) -> List[str]:
    """The per-field ``label✓/✗`` fragments for one EAPOL frame. Which fields show is
    message-specific: hashcat wants an ANonce from M1/M3 and SNonce + MIC + complete EAPOL
    from the M2/M4 keystone, so we tick exactly those."""
    has_nonce = bool(ev.has_nonce)
    has_mic = bool(ev.has_mic)
    complete = bool(ev.eapol_complete)
    eapol_field = f"EAPOL{_tick(complete)}"
    if ev.msg_num == 1:        # ANonce donor, no MIC by design
        # PMKID rides M1's key data; ev.has_pmkid is set (True/False) only for
        # M1, so a ✓ here pre-explains the "PMKID captured" banner that follows.
        fields = [f"ANonce{_tick(has_nonce)}"]
        if ev.has_pmkid is not None:
            fields.append(f"PMKID{_tick(bool(ev.has_pmkid))}")
        return fields
    if ev.msg_num == 2:        # keystone: SNonce + MIC + complete EAPOL
        return [f"SNonce{_tick(has_nonce)}", f"MIC{_tick(has_mic)}", eapol_field]
    if ev.msg_num == 3:        # ANonce donor (its own MIC/EAPOL unused by hashcat)
        return [f"ANonce{_tick(has_nonce)}", f"MIC{_tick(has_mic)}"]
    if ev.msg_num == 4:        # conditional keystone: needs an echoed (non-zero) SNonce
        return [f"SNonce{_tick(has_nonce)}", f"MIC{_tick(has_mic)}", eapol_field]
    return []                  # unclassified (group rekey etc.): label only


def saved_psk_markup(matches_saved_psk: Optional[bool]) -> str:
    """`` saved PSK matches`` (green) or `` saved PSK doesn't match`` (orange) for a new
    capture; empty when there was no saved PSK to check."""
    if matches_saved_psk is None:
        return ""
    if matches_saved_psk:
        return " [green]✓ saved PSK matches[/green]"
    return f" [{PASSWORD_MISMATCH_COLOR}]✗ saved PSK doesn't match[/]"


def saved_psk_badge(matches_saved_psk: Optional[bool]) -> Optional[str]:
    if matches_saved_psk is None:
        return None
    if matches_saved_psk:
        return treelog.on_cyan("Saved PSK Still Works") + " [dim](see vault)[/dim]"
    return treelog.on_orange("No Saved PSKs Work") + " [dim](password changed)[/dim]"


def auto_crack_started_markup(tool_label: str, ssid: str) -> str:
    return f"[bold]Auto-crack[/] started [italic]{escape(tool_label)}[/] for [bold cyan]{escape(ssid)}[/]"


def job_finished_markup(job: JobState, tool_label: str, psk_status: Optional[PasswordStatus],
                        ssid: Optional[str]) -> str:
    """A SUCCESS, FAILURE or ERROR job's log line; ``ssid`` is None in a log that shows one AP."""
    recovered_ap = for_ap = on_ap = ""
    if ssid is not None:
        ap = f"[bold cyan]{escape(ssid)}[/]"
        recovered_ap, for_ap, on_ap = f" {ap}", f" for {ap}", f" on {ap}"
    tool = f"[bold]{escape(tool_label)}[/]"
    if job.status == ToolStatus.SUCCESS:
        key = escape(job.key or "")
        if psk_status is None or psk_status is PasswordStatus.CURRENT:
            badge = treelog.on_green(f"✓ PSK: {key}")
        else:
            badge = treelog.on_yellow(f"✓ PSK: {key} ({psk_status.name.lower().replace('_', ' ')})")
        if job.auto_crack:
            tool = f"[bold]Auto-crack[/] [italic]{escape(tool_label)}[/]"
        return f"{tool} recovered{recovered_ap} {badge}"
    if job.status == ToolStatus.FAILURE:
        return f"{tool} exhausted {escape(job.progress_msg)}{for_ap} {treelog.on_orange('Key not in wordlist')}"
    if job.progress_msg == NO_STATE_ERROR:
        return f"{tool}{on_ap} {treelog.on_red('✗ Capture not crackable')} {escape(job.progress_msg)}"
    return f"{tool} error{for_ap}: [bold red]{escape(job.progress_msg)}[/]"
