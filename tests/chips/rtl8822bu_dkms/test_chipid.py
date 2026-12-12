"""RTL8822BU DKMS chip identification: no hardware."""
from unittest.mock import MagicMock

import pytest

from wifit3.chips.rtl8822bu_dkms import chipid


def test_undefined_chip_id_fails_after_both_reads():
    t = MagicMock()
    t.read8.side_effect = [0x0C, 0x30]          # CHIP_ID_HW_DEF_8188F, D-cut
    with pytest.raises(RuntimeError, match="CHIP_NOT_SUPPORT"):
        chipid.get_chip_info(t)
    assert [c.args for c in t.read8.call_args_list] == [(0xFC,), (0xF1,)]
