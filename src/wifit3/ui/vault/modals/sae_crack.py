from typing import Any, Optional

from textual.app import ComposeResult
from textual.widgets import Checkbox

from wifit3.persist.config import Config, CpuCrackSettings
from wifit3.ui.vault.modals.wordlists import WordlistConfigModal


class SaeCrackConfigModal(WordlistConfigModal):
    """Configuration modal for SAE Crack jobs: wordlists only, since the tool has no SSID-variant
    password source."""

    dialog_title = "SAE Crack"

    def _settings(self) -> CpuCrackSettings:
        return Config.sae_crack

    def _compose_fields(self) -> ComposeResult:
        yield from self._compose_wordlists()
        yield Checkbox("Default passwords", value=self._settings().default_passwords,
                       compact=True, id="default-passwords")

    def _launch_config(self) -> Optional[dict[str, Any]]:
        config = {"wordlists": [path for path in self._wordlists if path not in self._deselected],
                  "default_passwords": self._checked("#default-passwords")}
        if not any(config.values()):
            self.notify("Please choose a wordlist", severity="error")
            return None
        return config

    def _store_settings(self, config: dict[str, Any]) -> None:
        settings = self._settings()
        settings.wordlists = list(self._wordlists)
        settings.default_passwords = config["default_passwords"]
