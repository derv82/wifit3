from __future__ import annotations

from typing import Mapping, Optional

from textual.content import Content
from textual.events import MouseMove
from textual.widgets import OptionList

from wifit3.dot11.sae import STATUS_SAE_HASH_TO_ELEMENT
from wifit3.persist.ap_state import SaeCommitFile
from wifit3.persist.exhaustion import ExhaustedWordlist
from wifit3.ui.screens.vault.hashlines import exhausted_tooltip
from wifit3.ui.screens.vault.rows import row_content

PWE_READY_TOOLTIP = "[bold $text-success]PWE ready:[/] The PRNG seed is recovered, PWE can be cracked via wordlist passwords"
NEEDS_PRNG_SEED_TOOLTIP = ("[bold $text-warning]needs PRNG seed:[/] SAE Crack will search 4B PRNG seeds before cracking")
NO_PRNG_STATE_TOOLTIP = "[bold $text-error]no PRNG state:[/] This hash does not use bad PRNG (uncrackable)"


def sae_commits_count_markup(count: int, total: int) -> str:
    return f"[dim]({count}/{total} commits)[/]"


def pwe_column(commit: SaeCommitFile) -> tuple[str, str]:
    """The verdict column's (text, style): the PWE is stored, the 2^32 state search still has to
    recover the PRNG seed it comes from, or that search already ran out."""
    if commit.pwe_recovered:
        return "PWE ready", "$text-success"
    if commit.state_search_failed:
        return "no PRNG state", "$text-error"
    return "needs PRNG seed", "$text-warning"


def pwe_tooltip(commit: SaeCommitFile) -> str:
    if commit.pwe_recovered:
        return PWE_READY_TOOLTIP
    if commit.state_search_failed:
        return NO_PRNG_STATE_TOOLTIP
    return NEEDS_PRNG_SEED_TOOLTIP


def sae_commit_prompt(commit: SaeCommitFile, show_client: bool, exhausted_count: str,
                      exhausted_width: int) -> Content:
    """One row: date, algorithm, client, whether the PWE has been recovered, wordlists exhausted."""
    algorithm = "H2E" if commit.status == STATUS_SAE_HASH_TO_ELEMENT else "H&P"
    trailing = []
    if exhausted_width:
        trailing.append((exhausted_count.ljust(exhausted_width), "italic $text-accent"))
    return row_content(commit.capture.timestamp, algorithm, f"…{commit.client_mac[-5:]}",
                       pwe_column(commit), show_client, trailing)


class SaeCommitList(OptionList):
    """The AP's saved SAE Commits; the highlighted one is the selection."""

    def __init__(self, classes: str) -> None:
        super().__init__(classes=classes)
        self.commits: tuple[SaeCommitFile, ...] = ()
        self._exhausted: Mapping[str, frozenset[ExhaustedWordlist]] = {}

    def show(self, commits: tuple[SaeCommitFile, ...], prompts: list[Content],
             exhausted: Mapping[str, frozenset[ExhaustedWordlist]]) -> None:
        """Replace the options, highlighting the first."""
        self.commits = commits
        self._exhausted = exhausted
        self.tooltip = None
        self.clear_options()
        self.add_options(prompts)
        self.action_first()

    def on_mouse_move(self, event: MouseMove) -> None:
        index = event.style.meta.get("option")
        if index is None:
            tooltip = None
        else:
            commit = self.commits[index]
            tooltip = exhausted_tooltip(pwe_tooltip(commit), [commit.capture_id], self._exhausted)
        if tooltip != self.tooltip:
            self.tooltip = tooltip

    def highlighted_commit(self) -> Optional[SaeCommitFile]:
        return None if self.highlighted is None else self.commits[self.highlighted]
