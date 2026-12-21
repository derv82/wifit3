from __future__ import annotations

from typing import Mapping, Optional

from textual.content import Content
from textual.events import MouseMove
from textual.widgets import OptionList

from wifit3.dot11.sae import SaeCommitStatus
from wifit3.persist.ap_state import SaeCommitFile
from wifit3.persist.exhaustion import ExhaustedWordlist
from wifit3.ui.screens.vault.hashlines import exhausted_tooltip
from wifit3.ui.screens.vault.rows import row_content

CRACKABLE_TOOLTIP = "Commit is [bold $text-success]crackable[/bold $text-success] via wordlists"
MAYBE_CRACKABLE_TOOLTIP = "Commit [bold $text-warning]may not be crackable[/bold $text-warning]\nClick [bold $primary]check[/bold $primary] to check."
UNCRACKABLE_TOOLTIP = ("Commit is [bold $text-error]not crackable[/bold $text-error]\n"
                       "AP is not vulnerable to weak PRNG")
PUBLIC_KEY_TOOLTIP = ("Commit is [bold $text-error]not crackable[/bold $text-error]\n"
                      "SAE-PK: the password is a random string, not in wordlists")


def sae_commits_count_markup(count: int, total: int) -> str:
    return f"[dim]({count}/{total} commits)[/]"


def is_crackable(commit: SaeCommitFile) -> bool:
    """The PWE is stored and the password is not an SAE-PK one."""
    return commit.target is not None and commit.method != SaeCommitStatus.HASH_TO_ELEMENT_PUBLIC_KEY


def algorithm_label(method: SaeCommitStatus) -> str:
    if method == SaeCommitStatus.HUNT_AND_PECK:
        return "H&P"
    if method == SaeCommitStatus.HASH_TO_ELEMENT:
        return "H2E"
    return "H2E+PK"


def pwe_column(commit: SaeCommitFile) -> tuple[str, str]:
    """The verdict column's (text, style): SAE-PK, the PWE is stored, an old capture saved without it
    has not been checked yet, or its check (or the old state search) found no PWE."""
    if commit.method == SaeCommitStatus.HASH_TO_ELEMENT_PUBLIC_KEY:
        return "uncrackable", "$text-error"
    if commit.target is not None:
        return "crackable", "$text-success"
    if commit.state_search_failed:
        return "uncrackable", "$text-error"
    return "maybe crackable?", "$text-warning"


def pwe_tooltip(commit: SaeCommitFile) -> str:
    if commit.method == SaeCommitStatus.HASH_TO_ELEMENT_PUBLIC_KEY:
        return PUBLIC_KEY_TOOLTIP
    if commit.target is not None:
        return CRACKABLE_TOOLTIP
    if commit.state_search_failed:
        return UNCRACKABLE_TOOLTIP
    return MAYBE_CRACKABLE_TOOLTIP


def sae_commit_prompt(commit: SaeCommitFile, show_client: bool, exhausted_count: str,
                      exhausted_width: int, algorithm_width: int) -> Content:
    """One row: date, algorithm, client, whether the PWE has been recovered, wordlists exhausted."""
    algorithm = algorithm_label(commit.method).ljust(algorithm_width)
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
