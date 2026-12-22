from collections.abc import Sequence
from typing import Dict, Optional, Protocol

from textual.screen import ModalScreen

from wifit3.models import ToolName
from wifit3.persist.ap_state import DatedHashline
from wifit3.ui.vault.modals.cpu_crack import CpuCrackConfigModal
from wifit3.ui.vault.modals.flamejob import FlamejobConfigModal
from wifit3.ui.vault.modals.hashcat import HashcatConfigModal
from wifit3.ui.vault.modals.hashtopolis import HashtopolisConfigModal
from wifit3.ui.vault.modals.sae_crack import SaeCrackConfigModal


class LaunchModalConstructor(Protocol):
    """The constructor every Vault tool's launch modal shares."""

    def __call__(self, confirm_label: str = "Launch", bssid: Optional[str] = None,
                 probed_ssids: Sequence[str] = (),
                 hashlines: Sequence[DatedHashline] = (),
                 capture_ids: Sequence[str] = ()) -> ModalScreen[dict]: ...


UI_TOOLS: Dict[ToolName, LaunchModalConstructor] = {
    ToolName.HASHCAT: HashcatConfigModal,
    ToolName.CPU_CRACK: CpuCrackConfigModal,
    ToolName.HASHTOPOLIS: HashtopolisConfigModal,
    ToolName.FLAMEJOB: FlamejobConfigModal,
    ToolName.SAE_CPU_CRACK: SaeCrackConfigModal,
}
