from textual.app import ComposeResult

from wifit3.persist.config import Config, CpuCrackSettings
from wifit3.ui.vault.modals.wordlists import WordlistConfigModal


class SaeCrackConfigModal(WordlistConfigModal):
    """Configuration modal for SAE Crack jobs; its wordlists are CPU Crack's, since the candidate
    sources a user picks for a passphrase do not depend on which capture carries it."""

    dialog_title = "SAE Crack"

    def _settings(self) -> CpuCrackSettings:
        return Config.cpu_crack

    def _compose_fields(self) -> ComposeResult:
        yield from self._compose_wordlists()
        yield from self._compose_password_sources()
