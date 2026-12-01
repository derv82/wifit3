"""mt76x0_phy_calibration_work, the TSSI cals (mt76x0/phy.c:503-574, :861-911, :1018-1114) and their helpers."""
import pytest

import wifit3.chips.mt76x0u.phy as phy_mod
from wifit3.chips.mt76x0u.constants import (
    MCU_CAL_FULL,
    MCU_CAL_LC,
    MCU_CAL_R,
    MCU_CAL_RXDCOC,
    MCU_CAL_VCO,
    MT_BBP_AGC,
    MT_BBP_CORE,
    MT_BBP_DFS,
    MT_BBP_TXBE,
    MT_MAC_SYS_CTRL,
    MT_MAC_SYS_CTRL_ENABLE_RX,
    MT_MAC_SYS_CTRL_ENABLE_TX,
    MT_MCU_MEMMAP_RF,
    MT_RF,
    MT_RF_BYPASS_0,
    MT_RF_SETTING_0,
    MT_RX_STAT_1,
    MT_TX_ALC_CFG_0,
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
    mt76x0_phy_temp_sensor,
    mt76x0_phy_tssi_adc_calibrate,
    mt76x0_phy_update_channel_gain,
    phy_calibrate,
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

    def set_bits(self, addr: int, mask: int) -> int:
        self.write32(addr, self.read32(addr) | mask)
        return self.regs[addr]

    def clear_bits(self, addr: int, mask: int) -> int:
        self.write32(addr, self.read32(addr) & ~mask)
        return self.regs[addr]

    def rmw32(self, addr: int, mask: int, val: int) -> int:
        val |= self.read32(addr) & ~mask
        self.write32(addr, val)
        return val


class _MCU:
    def __init__(self, ops: list, rf: dict[int, int]):
        self.ops = ops
        self.rf = rf

    def random_read(self, base: int, offsets: list[int]) -> list[int]:
        assert base == MT_MCU_MEMMAP_RF
        self.ops.append(("rf_rr", offsets[0]))
        return [self.rf[offsets[0]]]

    def random_write(self, base: int, pairs: list[tuple[int, int]]) -> None:
        assert base == MT_MCU_MEMMAP_RF
        self.ops.append(("rf_wr", *pairs[0]))

    def calibrate(self, cal_type: int, param: int) -> None:
        self.ops.append(("cal", cal_type, param))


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


_RF_SAVED = {MT_RF(7, 73): 0x11, MT_RF(0, 66): 0x22, MT_RF(0, 67): 0x33}


class _SensorReadyTransport(_Transport):
    def write32(self, addr: int, val: int) -> None:
        super().write32(addr, val)
        if addr == MT_BBP_CORE(34):
            self.regs[addr] = val & ~(1 << 4)


def _temp_sensor(core35: int, temp_offset: int, cal: MT76x02Calibration) -> list:
    t = _SensorReadyTransport({MT_BBP_CORE(35): core35})
    mt76x0_phy_temp_sensor(t, _MCU(t.ops, dict(_RF_SAVED)), cal, temp_offset, channel=1, is_mt7630=False)
    assert t.ops[:7] == [
        ("rf_rr", MT_RF(7, 73)), ("rf_rr", MT_RF(0, 66)), ("rf_rr", MT_RF(0, 67)),
        ("rf_wr", MT_RF(7, 73), 0x02), ("rf_wr", MT_RF(0, 66), 0x23), ("rf_wr", MT_RF(0, 67), 0x01),
        ("wr", MT_BBP_CORE(34), 0x00080055),
    ]
    assert t.ops[-3:] == [("rf_wr", reg, val) for reg, val in _RF_SAVED.items()]
    return [op for op in t.ops if op[0] == "cal"]


@pytest.mark.parametrize("core35, celsius, cals", [
    (3, 35, [("cal", MCU_CAL_VCO, 1), ("cal", MCU_CAL_FULL, 0x600), ("cal", MCU_CAL_LC, 0), ("cal", MCU_CAL_RXDCOC, 1)]),
    (0, 25, [("cal", MCU_CAL_VCO, 1)]),
])
def test_first_temp_sensor_tick_recals_against_0_c(core35, celsius, cals):
    cal = MT76x02Calibration()
    assert _temp_sensor(core35, temp_offset=0, cal=cal) == cals
    assert cal.temp_vco == celsius
    assert cal.temp == (celsius if len(cals) > 1 else 0)


def test_temp_sensor_reading_is_s8_minus_temp_offset_truncated_toward_zero():
    # (35 * (-1 - 0)) / 10 + 25 = 22 in C, 21 with floor division
    cal = MT76x02Calibration(temp_vco=1, temp=22)
    assert _temp_sensor(0xFF, temp_offset=0, cal=cal) == [("cal", MCU_CAL_VCO, 1)]
    # (35 * (0 - -10)) / 10 + 25 = 60
    cal = MT76x02Calibration()
    assert len(_temp_sensor(0, temp_offset=-10, cal=cal)) == 4
    assert (cal.temp_vco, cal.temp) == (60, 60)


def test_temp_sensor_clears_core34_bit4_and_restores_rf_when_the_poll_times_out(monkeypatch):
    sleeps = []
    monkeypatch.setattr(phy_mod.time, "sleep", sleeps.append)
    t = _Transport({MT_BBP_CORE(34): 0x00080055})
    mt76x0_phy_temp_sensor(t, _MCU(t.ops, dict(_RF_SAVED)), MT76x02Calibration(), 0, channel=1, is_mt7630=False)
    assert t.ops[7:] == [("rr", MT_BBP_CORE(34))] * 21 + [
        ("rr", MT_BBP_CORE(34)), ("wr", MT_BBP_CORE(34), 0x00080045),
        *[("rf_wr", reg, val) for reg, val in _RF_SAVED.items()],
    ]
    assert sleeps == [0.010] * 21


def _power_on_calibrate(monkeypatch, channel: int, tssi_enabled: bool) -> tuple[list, MT76x02Calibration]:
    monkeypatch.setattr(phy_mod.time, "sleep", lambda _s: None)
    t = _SensorReadyTransport({MT_BBP_CORE(35): 0x1F0})
    cal = MT76x02Calibration()
    phy_calibrate(t, _MCU(t.ops, {MT_RF(0, 67): 0x3B}), cal, channel, power_on=True, tssi_enabled=tssi_enabled)
    return t.ops[:t.ops.index(("rr", MT_TX_ALC_CFG_0))], cal


def test_power_on_calibrate_runs_the_tssi_dc_calibration_with_tx_off_when_tssi_is_enabled(monkeypatch):
    bbp_sw_reset = [("rr", MT_BBP_CORE(4)), ("wr", MT_BBP_CORE(4), 1), ("rr", MT_BBP_CORE(4)), ("wr", MT_BBP_CORE(4), 0)]
    ops, cal = _power_on_calibrate(monkeypatch, 36, tssi_enabled=True)
    assert ops == [
        ("cal", MCU_CAL_R, 0), ("cal", MCU_CAL_VCO, 36),
        ("wr", MT_MAC_SYS_CTRL, MT_MAC_SYS_CTRL_ENABLE_RX),
        ("rf_rr", MT_RF(0, 67)), ("rf_wr", MT_RF(0, 67), 0x30),
        ("wr", MT_RF_SETTING_0, 0x60002237), ("wr", MT_RF_BYPASS_0, 0xFFFFFFFF),
        *bbp_sw_reset,
        ("wr", MT_BBP_CORE(34), 0x80055), ("wr", MT_BBP_TXBE(6), 1 << 31),
        ("rr", MT_BBP_CORE(34)), ("rr", MT_BBP_CORE(35)),
        ("wr", MT_RF_BYPASS_0, 0), ("wr", MT_BBP_TXBE(6), 0),
        *bbp_sw_reset,
        ("rf_rr", MT_RF(0, 67)), ("rf_wr", MT_RF(0, 67), 0x34),
        ("wr", MT_MAC_SYS_CTRL, MT_MAC_SYS_CTRL_ENABLE_TX | MT_MAC_SYS_CTRL_ENABLE_RX),
    ]
    assert cal.tssi_dc == -16   # s8 of 0xF0


def test_power_on_tssi_dc_calibration_leaves_rf_0_67_alone_on_2ghz(monkeypatch):
    ops, _ = _power_on_calibrate(monkeypatch, 1, tssi_enabled=True)
    assert ("wr", MT_BBP_CORE(34), 0x80050) in ops
    assert [op for op in ops if op[0].startswith("rf_")] == []


def test_phy_calibrate_has_no_sub_ms_sleep(monkeypatch):
    sleeps: list[float] = []
    monkeypatch.setattr(phy_mod.time, "sleep", sleeps.append)
    t = _Transport({})
    phy_calibrate(t, _MCU(t.ops, {}), MT76x02Calibration(), 36, power_on=True)
    assert sleeps == [0.018]   # usleep_range(15000, 20000) [SRC] mt76x0/phy.c:905


def test_power_on_calibrate_skips_the_tssi_dc_calibration_when_tssi_is_disabled(monkeypatch):
    ops, cal = _power_on_calibrate(monkeypatch, 36, tssi_enabled=False)
    assert ops == [("cal", MCU_CAL_R, 0), ("cal", MCU_CAL_VCO, 36)]
    assert cal.tssi_dc == 0


class _TssiAdcTransport(_SensorReadyTransport):
    CORE35_BY_MODE = {0x80055: 0x17F, 0x80041: 0x21, 0x80042: 0x43, 0x80043: 0x65}

    def write32(self, addr: int, val: int) -> None:
        super().write32(addr, val)
        if addr == MT_BBP_CORE(34):
            self.regs[MT_BBP_CORE(35)] = self.CORE35_BY_MODE[val]


def test_tssi_adc_calibrate_reads_ltssi_plus_128_on_5ghz_then_the_three_packet_info_bytes():
    t = _TssiAdcTransport({})
    assert mt76x0_phy_tssi_adc_calibrate(t, 36) == (0x7F + 128, [0x21, 0x43, 0x65])
    assert t.ops == [
        ("wr", MT_BBP_CORE(34), 0x80055), ("rr", MT_BBP_CORE(34)), ("rr", MT_BBP_CORE(35)),
        ("wr", MT_BBP_CORE(34), 0x80041), ("rr", MT_BBP_CORE(35)),
        ("wr", MT_BBP_CORE(34), 0x80042), ("rr", MT_BBP_CORE(35)),
        ("wr", MT_BBP_CORE(34), 0x80043), ("rr", MT_BBP_CORE(35)),
    ]


def test_tssi_adc_calibrate_clears_core34_bit4_and_gives_up_when_the_poll_times_out(monkeypatch):
    sleeps = []
    monkeypatch.setattr(phy_mod.time, "sleep", sleeps.append)
    t = _Transport({})
    assert mt76x0_phy_tssi_adc_calibrate(t, 1) is None
    assert t.ops == [("wr", MT_BBP_CORE(34), 0x80050)] + [("rr", MT_BBP_CORE(34))] * 21 + [
        ("rr", MT_BBP_CORE(34)), ("wr", MT_BBP_CORE(34), 0x80040)]
    assert sleeps == [0.010] * 21
