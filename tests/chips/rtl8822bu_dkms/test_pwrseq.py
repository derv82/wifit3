"""RTL8822BU DKMS power-sequence runtime: no hardware."""
from unittest.mock import MagicMock

import pytest

from wifit3.chips.rtl8822bu_dkms import pwrseq


def test_polling_gives_up_after_halmac_pwr_polling_cnt_reads(monkeypatch):
    sleeps = []
    monkeypatch.setattr(pwrseq.time, "sleep", sleeps.append)
    t = MagicMock()
    t.read8.return_value = 0
    with pytest.raises(RuntimeError, match="0x0006"):
        pwrseq.run_pwr_seq(t, pwrseq.CARD_EN_FLOW, chip_ver=3)
    reads_0006 = [c for c in t.read8.call_args_list if c.args == (0x0006,)]
    assert len(reads_0006) == 20000
    assert sleeps == [0.001]


def test_chip_ver_outside_a_to_f_cut_fails_before_any_register_io():
    t = MagicMock()
    with pytest.raises(RuntimeError, match="SWITCH_CASE_ERROR"):
        pwrseq.run_pwr_seq(t, pwrseq.CARD_EN_FLOW, chip_ver=6)
    assert t.method_calls == []
