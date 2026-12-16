from __future__ import annotations

from typing import Optional

from textual.content import Content
from textual.widgets import OptionList

from wifit3.dot11.sae import STATUS_SAE_HASH_TO_ELEMENT
from wifit3.persist.ap_state import SaeCommitFile
from wifit3.ui.screens.vault.rows import row_content


def sae_commits_count_markup(count: int) -> str:
    return f"[dim]({count} commit{'' if count == 1 else 's'})[/]"


def pwe_column(commit: SaeCommitFile) -> tuple[str, str]:
    """The verdict column's (text, style): the PWE is stored, the 2^32 state search still has to
    recover the PRNG seed it comes from, or that search already ran out."""
    if commit.pwe_recovered:
        return "PWE ready", "$text-success"
    if commit.state_search_failed:
        return "no PRNG state", "$text-error"
    return "needs PRNG seed", "$text-warning"


def sae_commit_prompt(commit: SaeCommitFile, show_client: bool) -> Content:
    """One row: date, algorithm, client, whether the PWE has been recovered."""
    algorithm = "H2E" if commit.status == STATUS_SAE_HASH_TO_ELEMENT else "H&P"
    return row_content(commit.capture.timestamp, algorithm, f"…{commit.client_mac[-5:]}",
                       pwe_column(commit), show_client, [])


class SaeCommitList(OptionList):
    """The AP's saved SAE Commits; the highlighted one is the selection."""

    def __init__(self, classes: str) -> None:
        super().__init__(classes=classes)
        self.commits: tuple[SaeCommitFile, ...] = ()

    def show(self, commits: tuple[SaeCommitFile, ...], prompts: list[Content]) -> None:
        """Replace the options, highlighting the first."""
        self.commits = commits
        self.clear_options()
        self.add_options(prompts)
        self.action_first()

    def highlighted_commit(self) -> Optional[SaeCommitFile]:
        return None if self.highlighted is None else self.commits[self.highlighted]
