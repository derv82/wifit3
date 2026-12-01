"""mt76x0_phy_calibration_work's gain step (mt76x0/phy.c:1056-1099) and its mt76x02 helpers."""
import pytest

from wifit3.chips.mt76x0u.constants import (
    MT_BBP_AGC,
    MT_BBP_DFS,
    MT_RX_STAT_1,
    NL80211_CHAN_WIDTH_20,
    NL80211_CHAN_WIDTH_40,
    NL80211_CHAN_WIDTH_80,
)
from wifit3.chips.mt76x0u.phy import (
    MT76x02Calibration,
    init_agc_gain,
    mt76x02_get_low_rssi_gain_thresh,
    mt76x02_get_rssi_gain_thresh,
    mt76x02_phy_adjust_vga_gain,
    mt76x02_phy_dfs_adjust_agc,
    mt76x0_phy_update_channel_gain,
)


class _Transport:
    def __init__(self, regs: dict[int, int]):
        self.ops: list = []
        self.regs = regs

    def read32(self, addr: int) -> int:
        self.ops.append(("rr", addr))
        return self.regs.get(addr, 0)

    def write32(self, addr: int, val: int) -> None:
        self.ops.append(("wr", addr, val))
        self.regs[addr] = val


def _after_a_non_scan_tune(regs: dict[int, int]) -> tuple[_Transport, MT76x02Calibration]:
    t = _Transport(regs)
    cal = MT76x02Calibration()
    init_agc_gain(t, cal)
    t.ops.clear()
    return t, cal


def test_first_tick_after_a_non_scan_tune_writes_agc8_init_minus_10_then_clears_false_cca():
    t, cal = _after_a_non_scan_tune({MT_BBP_AGC(8): 0x16344EF0})
    mt76x0_phy_update_channel_gain(t, cal, chan_radar=False, is_mt7630=False)
    assert t.ops == [("rr", MT_BBP_AGC(8)), ("wr", MT_BBP_AGC(8), 0x163444F0), ("rr", MT_RX_STAT_1)]
    assert (cal.avg_rssi_all, cal.low_gain, cal.agc_gain_adjust) == (-75, 1, 10)


@pytest.mark.parametrize("false_cca, adjust, gain", [(801, 12, 0x42), (9, 8, 0x46)])
def test_later_ticks_step_the_gain_by_two_on_false_cca(false_cca, adjust, gain):
    t, cal = _after_a_non_scan_tune({MT_BBP_AGC(8): 0x16344EF0})
    mt76x0_phy_update_channel_gain(t, cal, chan_radar=False, is_mt7630=False)
    t.regs[MT_RX_STAT_1] = 0xABCD0000 | false_cca
    t.ops.clear()
    mt76x0_phy_update_channel_gain(t, cal, chan_radar=False, is_mt7630=False)
    assert t.ops == [("rr", MT_RX_STAT_1), ("rr", MT_BBP_AGC(8)), ("wr", MT_BBP_AGC(8), 0x16340000 | gain << 8 | 0xF0)]
    assert (cal.false_cca, cal.agc_gain_adjust) == (false_cca, adjust)


def test_adjust_vga_gain_leaves_the_gain_between_10_and_800_false_cca():
    cal = MT76x02Calibration(low_gain=1, agc_gain_adjust=10)
    assert not mt76x02_phy_adjust_vga_gain(_Transport({MT_RX_STAT_1: 500}), cal)
    assert cal.agc_gain_adjust == 10
    assert not cal.agc_lowest_gain


def test_adjust_vga_gain_limit_is_4_without_low_gain():
    cal = MT76x02Calibration(low_gain=0, agc_gain_adjust=4)
    assert mt76x02_phy_adjust_vga_gain(_Transport({MT_RX_STAT_1: 499}), cal)
    assert cal.agc_gain_adjust == 2
    assert not cal.agc_lowest_gain


@pytest.mark.parametrize("width, thresh, low_thresh", [
    (NL80211_CHAN_WIDTH_20, -68, -82), (NL80211_CHAN_WIDTH_40, -65, -79), (NL80211_CHAN_WIDTH_80, -62, -76)])
def test_rssi_gain_thresholds_by_width(width, thresh, low_thresh):
    assert (mt76x02_get_rssi_gain_thresh(width), mt76x02_get_low_rssi_gain_thresh(width)) == (thresh, low_thresh)


def test_dfs_adjust_agc_takes_the_mt76x0_branch():
    t = _Transport({MT_BBP_AGC(8): 0x16344EF0, MT_BBP_AGC(4): 0x1F2A0000})
    mt76x02_phy_dfs_adjust_agc(t)
    # val_r8 = 0x27, val_r4 = 0x002A0000 + (0x14 << 24), dfs_r31 = 0x2A + 0x27 - 6
    assert t.ops == [
        ("rr", MT_BBP_AGC(8)), ("rr", MT_BBP_AGC(4)),
        ("wr", MT_BBP_AGC(4), 0x142A0000),
        ("wr", MT_BBP_DFS(31), 0x004B0307),
        ("wr", MT_BBP_DFS(0), 0), ("wr", MT_BBP_DFS(0), 0xF0000),
    ]


@pytest.mark.parametrize("is_mt7630, dfs_writes", [(False, 4), (True, 0)])
def test_a_gain_write_on_a_radar_channel_adjusts_the_dfs_agc_except_on_mt7630(is_mt7630, dfs_writes):
    t, cal = _after_a_non_scan_tune({MT_BBP_AGC(8): 0x16344EF0})
    mt76x0_phy_update_channel_gain(t, cal, chan_radar=True, is_mt7630=is_mt7630)
    assert len([op for op in t.ops if op[0] == "wr" and op[1] != MT_BBP_AGC(8)]) == dfs_writes
