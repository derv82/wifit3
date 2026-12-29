import pytest

from wifit3.models import ToolName
from wifit3.ui.vault.tools_ui import UI_TOOLS


@pytest.mark.parametrize("tool_name", list(UI_TOOLS))
def test_every_launch_modal_takes_the_vault_item_launch_arguments(tool_name: ToolName):
    UI_TOOLS[tool_name](bssid="02:00:00:00:00:01", probed_ssids=["home"], eap_identities=["alice"],
                        hashlines=[], capture_ids=["id"])
