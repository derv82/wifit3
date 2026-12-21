import logging

import pytest

from wifit3.chips.rtl8821au_dkms import chan, dig
from wifit3.chips.rtl8821au_dkms import rf as rf_mod
from wifit3.chips.rtl8821au_dkms.efuse import PathTxPwr
from wifit3.chips.rtl8821au_dkms.txpowertrack_usb_tbl import tx_scaling_table_jaguar

_PP = PathTxPwr(cck_base=(0x31,) * 6, bw40_base=(0x2B,) * 14, cck_diff=(0, 0, 0), ofdm_diff=(2, 0, 0),
                bw20_diff=(0, 0, 0))


class _FakeRegs:
    def __init__(self, values: dict[int, int]):
        self.reads: list[int] = []
        self.writes: list[tuple[int, int]] = []
        self.values = values

    def read32(self, addr: int) -> int:
        self.reads.append(addr)
        return self.values.get(addr, 0)

    def write32(self, addr: int, value: int) -> None:
        self.writes.append((addr, value & 0xFFFFFFFF))
        self.values[addr] = value & 0xFFFFFFFF

    def write8(self, addr: int, value: int) -> None:
        self.writes.append((addr, value & 0xFF))


def test_psd_init_fields():
    regs = _FakeRegs({0x0910: 0xFFFFFFFF})

    dig.phydm_psd_init(regs)

    assert regs.writes == [
        (0x0910, 0xFFFFFFFF),   # [11:10] = 3
        (0x0910, 0xFFFFEFFF),   # [13:12] = 2
        (0x0910, 0xFFFF2FFF),   # [15:14] = 0
        (0x0910, 0xFFFC2FFF),   # [17:16] = 0
        (0x0910, 0xFF7C2FFF),   # [23] = 0
    ]


class _DbgPortRegs(_FakeRegs):
    """0xFA0 answers for the port last latched in 0x8FC: port 0x0 -> cca_status, 0x209 -> BIT29 for
    the first edcca_samples reads."""

    def __init__(self, cca_status: int, edcca_samples: int):
        super().__init__({})
        self.cca_status = cca_status
        self.edcca_samples = edcca_samples
        self.ops: list[tuple[str, int]] = []

    def read32(self, addr: int) -> int:
        self.ops.append(("R", addr))
        if addr == 0x0FA0:
            if self.values.get(0x08FC) == 0x0:
                return self.cca_status
            self.edcca_samples -= 1
            return (1 << 29) if self.edcca_samples >= 0 else 0
        return super().read32(addr)

    def write32(self, addr: int, value: int) -> None:
        self.ops.append(("W", addr))
        super().write32(addr, value)


def test_cca_busy_retry_latches_once():
    regs = _DbgPortRegs(cca_status=1 << 3, edcca_samples=0)

    dig._search_pwdb_lower_bound(regs, dig.phydm_adaptivity_struct())

    first_latch = regs.ops.index(("W", 0x08FC))
    cca_wait = regs.ops[first_latch:regs.ops.index(("W", 0x08FC), first_latch + 1)]
    assert cca_wait == [("W", 0x08FC)] + [("R", 0x0FA0)] * 4 + [("R", 0x08F8), ("W", 0x08F8)]


def test_search_keeps_lower_bounds():
    one_step = _DbgPortRegs(cca_status=0, edcca_samples=20)
    one_step_adaptivity = dig.phydm_adaptivity_struct()
    dig._adaptivity_init(one_step, one_step_adaptivity)
    assert one_step_adaptivity == dig.phydm_adaptivity_struct(adapt_igi_up=53, h2l_lb=-27, l2h_lb=-20)
    assert one_step.writes.count((0x08A4, 0x7F7F)) == 1

    capped = _DbgPortRegs(cca_status=0, edcca_samples=10**6)
    capped_adaptivity = dig.phydm_adaptivity_struct()
    dig._adaptivity_init(capped, capped_adaptivity)
    assert capped_adaptivity == dig.phydm_adaptivity_struct(adapt_igi_up=21, h2l_lb=5, l2h_lb=12)
    assert capped.writes.count((0x08A4, 0x7F7F)) == 2    # phydm_re_search_condition re-ran the search


class _TickRegs(_FakeRegs):
    def __init__(self, values: dict[int, int]):
        super().__init__(values)
        self.ops: list[tuple[str, int]] = []

    def read32(self, addr: int) -> int:
        self.ops.append(("R", addr))
        return super().read32(addr)

    def write32(self, addr: int, value: int) -> None:
        self.ops.append(("W", addr))
        super().write32(addr, value)

    def write8(self, addr: int, value: int) -> None:
        self.ops.append(("W", addr))
        super().write8(addr, value)

    def write16(self, addr: int, value: int) -> None:
        self.ops.append(("W", addr))
        self.writes.append((addr, value & 0xFFFF))


_FA_STATISTICS_REGS = (0x0FCC, 0x0FD0, 0x0FBC, 0x0FC0, 0x0FC4, 0x0FC8, 0x0F48, 0x0A5C,
                       0x0F08, 0x0F04, 0x0F14, 0x0F1C, 0x0F10, 0x0F18, 0x0F0C, 0x0F54, 0x0808)
_DBG_PORT_INFO_OPS = [("W", 0x08FC), ("R", 0x0FA0), ("R", 0x08F8), ("W", 0x08F8)] * 2


def test_tick_order_shell(caplog):
    regs = _TickRegs({0x0210: 0x1, 0x0288: 0x2, 0x0F48: 4500, 0x0C50: 0x20})

    with caplog.at_level(logging.INFO, logger=dig.__name__):
        tick = dig.rtw_dynamic_chk_wk_hdl(regs, dig.phydm_fa_struct(), dig.phydm_dig_struct(cur_ig_value=0x20),
                                          dig.phydm_cckpd_struct(cck_pd_lv=dig.CCK_PD_LV_1),
                                          dig.phydm_adaptivity_struct(), dig.ccx_info(), dig.rtw_traffic_statistics(),
                                          dig.ra_table(rrsr_val_init=0x15F, dynamic_rrsr_en=True),
                                          dig._hal_rf_(rf_supportability=dig.HAL_RF_TX_PWR_TRACK),
                                          dig.dm_rf_calibration_struct(), 1, _PP, True)

    fa_reset = [(op, reg) for reg in (0x09A4, 0x09A4, 0x0A2C, 0x0A2C, 0x0B58, 0x0B58) for op in ("R", "W")]
    assert regs.ops == [
        ("R", 0x0210), ("R", 0x0288),                   # sreset xmit / linked status checks
        ("W", 0x0280),                                  # dm_DynamicUsbTxAgg
        ("R", 0x0608),                                  # HW_VAR_FWLPS_RF_ON
        ("W", 0x04CF), ("R", 0x0830), ("W", 0x0830), ("R", 0x0834), ("W", 0x0834),   # phydm_hw_setting
        *[("R", reg) for reg in _FA_STATISTICS_REGS],
        *_DBG_PORT_INFO_OPS,
        *fa_reset,
        *[("R", 0x0B04), ("W", 0x0B04)] * 4,           # phydm_set_crc32_cnt2_rate: 6M, MCS0, VHT MCS + SS
        ("R", 0x0C50), ("W", 0x0C50),                   # DIG: 4500 FA steps IGI +1
        ("W", 0x0A0A),                                  # CCK-PD: cck_fa 0 drops to LV_0
        *[("R", 0x08A4), ("W", 0x08A4)] * 2,           # adaptivity: L2H, H2L from the new IGI
        ("R", 0x0440), ("W", 0x0440),                   # phydm_rrsr_mask: rrsr_val_curr 0 != rrsr_val_init
        ("R", 0x0C00), ("R", 0x08B0), ("W", 0x08B0), ("R", 0x0D08), ("W", 0x0C90),   # halrf_watchdog: thermal trigger
        ("R", 0x0994), ("W", 0x0994), ("R", 0x0FB4),   # NHM report not ready
        ("R", 0x0990), ("W", 0x0990), ("R", 0x0C50),   # NHM period; IGI 0x21 != nhm_igi 0
        ("W", 0x0998), ("W", 0x099C), ("R", 0x09A0), ("W", 0x09A0), ("R", 0x0994), ("W", 0x0994),
        ("R", 0x0994), ("W", 0x0994), ("R", 0x0FA4),   # CLM report not ready
        ("R", 0x0990), ("W", 0x0990),                   # CLM period
        *[("R", 0x0994), ("W", 0x0994)] * 4,           # NHM, CLM trigger
    ]
    assert tick.igi == 0x21
    assert regs.values[0x08A4] == 0x1D25
    assert "REG_TXDMA_STATUS:0x00000001" in caplog.text
    assert "REG_RXDMA_STATUS:0x00000002" in caplog.text


_ENV_MNTR_TRIGGER_OPS = [("R", 0x0994), ("W", 0x0994)] * 4


def test_env_monitor_tick():
    regs = _TickRegs({0x0C50: 0x20, 0x0994: 0x00000103, 0x0990: 0x27100000})
    ccx = dig.ccx_info()

    dig.phydm_env_monitor_init(regs, ccx)
    assert regs.ops == [*[("R", 0x0994), ("W", 0x0994)] * 3, ("R", 0x0C50), ("W", 0x0998), ("W", 0x099C),
                        ("R", 0x09A0), ("W", 0x09A0), ("R", 0x0994), ("W", 0x0994), ("R", 0x0990), ("W", 0x0990)]
    assert (regs.values[0x0998], regs.values[0x099C], regs.values[0x09A0]) == (0x302C2824, 0x403C3834, 0x44)
    assert (regs.values[0x0994] >> 16, regs.values[0x0990]) == (0x4C48, 0x2710FFFF)

    regs.ops.clear()                                # reports not ready, IGI unchanged
    dig.phydm_env_mntr_watchdog(regs, ccx)
    assert regs.ops == [("R", 0x0994), ("W", 0x0994), ("R", 0x0FB4),
                        ("R", 0x0994), ("W", 0x0994),   # include txon / cca, divider option
                        ("R", 0x0990), ("W", 0x0990), ("R", 0x0C50),
                        ("R", 0x0994), ("W", 0x0994), ("R", 0x0FA4), *_ENV_MNTR_TRIGGER_OPS]
    assert regs.values[0x0990] == 0xFFFEFFFF
    assert regs.values[0x0994] & 0xF03 == 0x103

    regs.ops.clear()                                # reports ready, IGI moved
    regs.values.update({0x0FB4: 1 << 16, 0x0FA4: 1 << 16, 0x0C50: 0x21})
    dig.phydm_env_mntr_watchdog(regs, ccx)
    assert regs.ops == [("R", 0x0994), ("W", 0x0994), ("R", 0x0FB4),
                        ("R", 0x0FA8), ("R", 0x0FAC), ("R", 0x0FB0), ("R", 0x0FB4), ("R", 0x0C50),
                        ("W", 0x0998), ("W", 0x099C), ("R", 0x09A0), ("W", 0x09A0), ("R", 0x0994), ("W", 0x0994),
                        ("R", 0x0994), ("W", 0x0994), ("R", 0x0FA4), ("R", 0x0FA4), *_ENV_MNTR_TRIGGER_OPS]
    assert regs.values[0x0998] == 0x322E2A26

    regs.ops.clear()                                # IGI below 0x10: thresholds kept
    regs.values[0x0C50] = 0x0F
    dig.phydm_env_mntr_watchdog(regs, ccx)
    assert ("W", 0x0998) not in regs.ops
    assert ccx.nhm_igi == 0x21


@pytest.mark.parametrize("tx_bytes, value", [(786432, 0x1010), (220001, 0x1006), (220000, 0x2005)])
def test_dynamic_usb_tx_agg(tx_bytes, value):
    regs = _TickRegs({})
    traffic_stat = dig.rtw_traffic_statistics(tx_bytes=tx_bytes)

    dig.collect_traffic_statistics(traffic_stat)
    dig.dm_DynamicUsbTxAgg(regs, traffic_stat)

    assert regs.writes == [(0x0280, value)]


class _ByteRegs(_TickRegs):
    """Byte accesses land in their dword."""

    def read8(self, addr: int) -> int:
        self.ops.append(("R", addr))
        return (self.values.get(addr & ~3, 0) >> (8 * (addr & 3))) & 0xFF

    def write8(self, addr: int, value: int) -> None:
        self.ops.append(("W", addr))
        shift = 8 * (addr & 3)
        self.values[addr & ~3] = (self.values.get(addr & ~3, 0) & ~(0xFF << shift)) | ((value & 0xFF) << shift)


def test_rrsr_rewritten_after_band_switch():
    regs = _ByteRegs({0x0440: 0xABC1015F})
    ra_tab = dig.ra_table()
    dig.phydm_ra_info_init(regs, ra_tab)
    regs.ops.clear()

    dig.phydm_rrsr_mask(regs, ra_tab)               # dynamic_rrsr_en off
    assert regs.ops == []

    ra_tab.dynamic_rrsr_en = True
    dig.phydm_rrsr_mask(regs, ra_tab)               # rrsr_val_curr 0 != rrsr_val_init
    dig.phydm_rrsr_mask(regs, ra_tab)               # unchanged: no I/O
    assert regs.ops == [("R", 0x0440), ("W", 0x0440)]
    assert regs.values[0x0440] == 0xABC1015F

    chan._update_tx_basic_rate(regs, 0x0150, ra_tab)   # 5 GHz band switch; RRSR+2 low nibble cleared
    assert (ra_tab.rrsr_val_init, regs.values[0x0440]) == (0xABC10150, 0xABC00150)
    regs.ops.clear()

    dig.phydm_rrsr_mask(regs, ra_tab)               # next tick writes rrsr_val_init[19:0] back
    dig.phydm_rrsr_mask(regs, ra_tab)
    assert regs.ops == [("R", 0x0440), ("W", 0x0440)]
    assert regs.values[0x0440] == 0xABC10150


def test_thermal_trigger_alternate_ticks():
    regs = _TickRegs({0x0D08: 0x0ABCD})
    rf = dig._hal_rf_()
    dig.halrf_supportability_init(rf)
    cali_info = dig.dm_rf_calibration_struct()

    dig.halrf_watchdog(regs, rf, cali_info, 1, _PP, True)       # RF 0x42[17:16] = 3
    assert regs.writes[-1] == (0x0C90, 0x0423ABCD)
    assert cali_info.tm_trigger == 1
    regs.ops.clear()

    dig.halrf_watchdog(regs, rf, cali_info, 1, _PP, True)       # callback tick: RF 0x42 read, txpowertrack_control 0
    assert (regs.ops, cali_info.tm_trigger) == ([("R", 0x0C00), ("R", 0x08B0), ("W", 0x08B0), ("R", 0x0D08)], 0)
    assert cali_info.txpowertracking_callback_cnt == 1

    dig.halrf_watchdog(regs, rf, cali_info, 1, _PP, True)
    assert regs.ops[-1] == ("W", 0x0C90)

    no_tracking = _TickRegs({})
    dig.halrf_watchdog(no_tracking, dig._hal_rf_(rf_supportability=dig.HAL_RF_IQK | dig.HAL_RF_LCK),
                       dig.dm_rf_calibration_struct(), 1, _PP, True)
    assert no_tracking.ops == []


def _tracking_tick(thermal: int, rf: dig._hal_rf_, cali_info: dig.dm_rf_calibration_struct, channel: int) -> None:
    regs = _TickRegs({0x0D08: thermal << 10})
    dig.odm_txpowertracking_callback_thermal_meter(regs, rf, cali_info, channel, _PP, True)


def test_tracking_delta_from_thermal():
    rf = dig._hal_rf_(eeprom_thermal=0x23)
    cali_info = dig.dm_rf_calibration_struct(txpowertrack_control=1, thermal_value=0x23, thermal_value_lck=0x23)
    rf_mod.odm_config_rf_with_tx_pwr_track_header_file(cali_info)

    _tracking_tick(0x28, rf, cali_info, 1)           # +5 over EFUSE: 2ga_p[5]
    assert (cali_info.thermal_value, cali_info.thermal_value_delta) == (0x28, 5)
    assert (cali_info.delta_power_index[0], cali_info.power_index_offset[0]) == (2, 2)

    _tracking_tick(0x2C, rf, cali_info, 1)           # average (0x28 + 0x2C) / 2 = 0x2A: 2ga_p[7]
    assert (cali_info.thermal_value, cali_info.delta_power_index[0], cali_info.power_index_offset[0]) == (0x2A, 3, 1)

    _tracking_tick(0x2A, rf, cali_info, 1)           # average unchanged: offset 0
    assert (cali_info.delta_power_index[0], cali_info.power_index_offset[0]) == (3, 0)
    assert cali_info.thermal_value_lck == 0x23       # delta_lck 7 < IQK_THRESHOLD

    _tracking_tick(0x1C, rf, cali_info, 1)           # 4 samples: (0x28+0x2C+0x2A+0x1C)/4 = 0x26, index wraps
    assert (cali_info.thermal_value, cali_info.thermal_value_avg_index) == (0x26, 0)

    _tracking_tick(0x01, rf, cali_info, 100)         # (0x01+0x2C+0x2A+0x1C)/4 = 0x1C: -7 below EFUSE, 5ga_n[1][7]
    assert (cali_info.thermal_value, cali_info.delta_power_index[0], cali_info.absolute_ofdm_swing_idx[0])         == (0x1C, -5, -5)

    cold = dig.dm_rf_calibration_struct(txpowertrack_control=1, thermal_value=0x23, thermal_value_lck=0x23)
    _tracking_tick(0x3F, rf, cold, 149)              # delta 28 >= IQK_THRESHOLD: thermal_value_lck follows
    assert cold.thermal_value_lck == 0x3F

    no_pg = dig.dm_rf_calibration_struct(txpowertrack_control=1)
    _tracking_tick(0x28, dig._hal_rf_(eeprom_thermal=0xFF), no_pg, 1)
    assert (no_pg.thermal_value, no_pg.thermal_value_avg[0]) == (0, 0)


def _swing(regs) -> int:
    return regs.values[0x0C1C] >> 21


_TXAGC_OPS = ([op for reg in (0x0C20, 0x0C24, 0x0C28, 0x0C2C, 0x0C30, 0x0C3C, 0x0C40)
               for op in [("R", reg), ("W", reg)] * 4]
              + [("R", 0x0C44), ("W", 0x0C44)] * 2)


def test_mix_mode_swing():
    regs = _TickRegs({})
    rf = dig._hal_rf_(p_rate_index=dig.MGN_1M)       # CCK: pwr_tracking_limit 32
    cali_info = dig.dm_rf_calibration_struct(default_ofdm_index=24, default_cck_index=20)

    def set_pwr(absolute: int, rf_path: int = 0) -> None:
        regs.ops.clear()
        cali_info.absolute_ofdm_swing_idx[rf_path] = absolute
        dig.odm_tx_pwr_track_set_pwr8821a(regs, rf, cali_info, rf_path, 1, _PP, True)

    set_pwr(2)                                       # 26: BB swing only
    assert (_swing(regs), regs.ops) == (tx_scaling_table_jaguar[26], [("R", 0x0C1C), ("W", 0x0C1C)])

    set_pwr(10)                                      # 34 > 32: cap, remnant, TXAGC re-set without training
    assert _swing(regs) == tx_scaling_table_jaguar[32]
    assert (cali_info.remnant_ofdm_swing_idx[0], cali_info.remnant_cck_swing_idx) == (2, -2)
    assert cali_info.modify_tx_agc_flag_path_a
    assert regs.ops[2:] == _TXAGC_OPS
    assert regs.values[0x0C24] == 0x2D2D2D2D

    set_pwr(-3)                                      # back in range: remnant cleared, TXAGC re-set once
    assert (_swing(regs), cali_info.remnant_ofdm_swing_idx[0], cali_info.remnant_cck_swing_idx) == (
        tx_scaling_table_jaguar[21], 0, 0)
    assert regs.ops[2:] == _TXAGC_OPS and not cali_info.modify_tx_agc_flag_path_a

    set_pwr(-24)                                     # exactly 0: lower bound
    assert (_swing(regs), cali_info.remnant_ofdm_swing_idx[0], cali_info.remnant_cck_swing_idx) == (
        tx_scaling_table_jaguar[0], 0, -4)
    assert regs.ops[2:] == _TXAGC_OPS

    set_pwr(-30)                                     # u8 wrap: 250 > 32 takes the cap arm
    assert (_swing(regs), cali_info.remnant_ofdm_swing_idx[0], cali_info.remnant_cck_swing_idx) == (
        tx_scaling_table_jaguar[32], -38, -42)

    set_pwr(3, rf_path=1)                            # path B: no I/O
    assert regs.ops == []

    five_ghz = _TickRegs({})
    dig.odm_tx_pwr_track_set_pwr8821a(five_ghz, dig._hal_rf_(p_rate_index=dig.MGN_6M),
                                      dig.dm_rf_calibration_struct(default_ofdm_index=40), 0, 36, _PP, True)
    assert _swing(five_ghz) == tx_scaling_table_jaguar[30]
    assert ("W", 0x0C20) not in five_ghz.ops and ("W", 0x0C24) in five_ghz.ops


@pytest.mark.parametrize(("tx_rate", "pwr_tracking_limit"), [
    (dig.MGN_11M, 32), (dig.MGN_48M, 30), (dig.MGN_54M, 28),
    (dig.MGN_MCS2, 34), (dig.MGN_MCS3, 30), (dig.MGN_MCS7, 28),
    (dig.MGN_VHT1SS_MCS0, 34), (dig.MGN_VHT1SS_MCS4, 30), (dig.MGN_VHT1SS_MCS5, 28), (dig.MGN_VHT1SS_MCS7, 26),
    (dig.MGN_VHT1SS_MCS8, 24), (dig.MGN_VHT1SS_MCS9, 22), (dig.MGN_MCS32, 24), (0xFF, 26),
])
def test_mix_mode_limit_by_rate(tx_rate, pwr_tracking_limit):
    cali_info = dig.dm_rf_calibration_struct(default_ofdm_index=40)
    dig.odm_tx_pwr_track_set_pwr8821a(_TickRegs({}), dig._hal_rf_(p_rate_index=tx_rate), cali_info, 0, 1, _PP, True)
    assert cali_info.remnant_ofdm_swing_idx[0] == 40 - pwr_tracking_limit


def test_tracking_rate_index_by_band():
    assert [dig._rtw_phydm_pwr_tracking_rate_check(ch) for ch in (1, 14, 36, 165)] == (
        [dig.IEEE80211_CCK_RATE_1MB] * 2 + [dig.IEEE80211_OFDM_RATE_6MB] * 2)


def test_delta_swing_table_by_rate_and_band():
    cali_info = dig.dm_rf_calibration_struct()
    assert dig.get_delta_swing_table_8821a(dig._hal_rf_(p_rate_index=dig.MGN_1M), cali_info, 14)[0]         is cali_info.delta_swing_table_idx_2g_cck_a_p
    assert dig.get_delta_swing_table_8821a(dig._hal_rf_(), cali_info, 1)[1] is cali_info.delta_swing_table_idx_2ga_n
    for channel, band in ((36, 0), (64, 0), (100, 1), (144, 1), (149, 2), (165, 2)):
        assert dig.get_delta_swing_table_8821a(dig._hal_rf_(), cali_info, channel)[3]             is cali_info.delta_swing_table_idx_5gb_n[band]


@pytest.mark.parametrize(("cur_ig_value", "fa_cnt", "new_igi"), [
    (0x24, 4500, 0x25),     # +1
    (0x24, 6000, 0x26),     # +2
    (0x24, 3000, 0x24),     # stable: no I/O
    (0x24, 100, 0x22),      # -2
    (0x1D, 100, 0x1C),      # rx_gain_range_min clamp
    (0x2A, 6000, 0x2A),     # rx_gain_range_max clamp: no I/O
])
def test_dig_uses_cur_ig_value(cur_ig_value, fa_cnt, new_igi):
    regs = _TickRegs({0x0C50: 0x7F})
    dig_t = dig.phydm_dig_struct(cur_ig_value=cur_ig_value)

    assert dig.phydm_dig(regs, dig_t, fa_cnt) == new_igi

    assert dig_t.cur_ig_value == new_igi
    assert regs.ops == ([("R", 0x0C50), ("W", 0x0C50)] if new_igi != cur_ig_value else [])
    assert regs.values[0x0C50] == (new_igi if new_igi != cur_ig_value else 0x7F)


@pytest.mark.parametrize(("igi", "h2l_lb", "l2h_lb", "reg_8a4"), [
    (0x24, 0, 0, 0xABCD1A22),       # L2H = 70 - IGI, H2L = L2H - 8
    (0x40, 5, 12, 0xABCD050C),      # both floored by the search lower bounds
    (0x50, -27, -20, 0xABCDEEF6),   # negative thresholds above the lower bounds, as u8
])
def test_edcca_thresholds_normal(igi, h2l_lb, l2h_lb, reg_8a4):
    regs = _FakeRegs({0x08A4: 0xABCD7F7F})
    adaptivity = dig.phydm_adaptivity_struct(h2l_lb=h2l_lb, l2h_lb=l2h_lb)

    dig.phydm_adaptivity(regs, adaptivity, dig.phydm_dig_struct(cur_ig_value=igi))

    assert regs.values[0x08A4] == reg_8a4


def test_cck_pd_levels():
    regs = _FakeRegs({})
    cckpd_t = dig.phydm_cckpd_struct()
    fa_t = dig.phydm_fa_struct()

    dig.phydm_cck_pd_init(regs, cckpd_t)
    assert regs.writes == [(0x0A0A, 0x83)]

    ticks = []
    for cnt_cck_fail in (1200, 0, 0, 0, 0, 800, 2000):
        regs.writes.clear()
        fa_t.cnt_cck_fail = cnt_cck_fail
        dig.phydm_cck_pd_th(regs, fa_t, cckpd_t)
        ticks.append((cckpd_t.cck_fa_ma, regs.writes[:]))

    assert ticks == [
        (1200, []),                             # seeds the moving average; already LV_1
        (900, []),                              # 500..1000 holds
        (675, []),
        (506, []),
        (dig.CCK_FA_MA_RESET, [(0x0A0A, 0x40)]),  # 379 < 500: LV_0 resets the average
        (800, []),
        (dig.CCK_FA_MA_RESET, [(0x0A0A, 0x83)]),  # 1100 > 1000: LV_1
    ]


@pytest.mark.parametrize(("lv", "pd_th"), [
    (dig.CCK_PD_LV_2, 0xCD), (dig.CCK_PD_LV_3, 0xDD), (dig.CCK_PD_LV_4, 0xED)])
def test_set_cckpd_lv_type1_thresholds(lv, pd_th):
    regs = _FakeRegs({})
    cckpd_t = dig.phydm_cckpd_struct(cck_pd_lv=dig.CCK_PD_LV_1, cck_fa_ma=700)

    dig.phydm_set_cckpd_lv_type1(regs, cckpd_t, lv)

    assert regs.writes == [(0x0A0A, pd_th)]
    assert (cckpd_t.cck_pd_lv, cckpd_t.cck_fa_ma, cckpd_t.cur_cck_cca_thres) == (lv, dig.CCK_FA_MA_RESET, pd_th)


def test_dig_init_seeds_cur_ig_value():
    dig_t = dig.phydm_dig_struct()

    dig._dig_init(_FakeRegs({0x0C50: 0x80 | 0x26}), dig_t)

    assert dig_t.cur_ig_value == 0x26


def test_hw_setting_no_link():
    regs = _FakeRegs({0x0830: 0x2AAAEEC8, 0x0834: 0x0})

    dig.phydm_hw_setting(regs)

    assert regs.writes == [(0x04CF, 0x00), (0x0830, 0x2AAAF1A8), (0x0834, 0x04000000)]


@pytest.mark.parametrize(("rssi_min", "writes"), [
    (19, [(0x04CF, 0x00), (0x0830, 0x2AAAF1A8), (0x0834, 0x04000000)]),
    (22, [(0x0830, 0x2AAAF1A8), (0x0834, 0x04000000)]),
    (27, [(0x04CF, 0x02)]),
    (30, [(0x04CF, 0x02), (0x0830, 0x2AAAEEC8), (0x0834, 0x0)]),
])
def test_hw_setting_rssi_min_branches(rssi_min, writes):
    regs = _FakeRegs({0x0830: 0x2AAAF1A8, 0x0834: 0x04000000})

    dig.odm_dynamic_try_state_agg_8821a(regs, rssi_min)
    dig.odm_dynamic_packet_detection_th_8821a(regs, rssi_min)

    assert regs.writes == writes


@pytest.mark.parametrize(("rx_path", "cnt_all", "cnt_cca_all"), [
    (1 << 28, 0x1234 + 0x0056, 0x0789 + 0x0ABC),
    (0, 0x1234, 0x0ABC),
])
def test_fa_statistics_reads(rx_path, cnt_all, cnt_cca_all):
    regs = _TickRegs({0x0F48: 0xFFFF1234, 0x0A5C: 0xFFFF0056, 0x0F08: 0x0ABC0789, 0x0808: rx_path})
    fa_t = dig.phydm_fa_struct()

    dig.phydm_fa_cnt_statistics_ac(regs, fa_t)

    assert regs.ops == [("R", reg) for reg in _FA_STATISTICS_REGS]
    assert (fa_t.cnt_ofdm_fail, fa_t.cnt_cck_fail) == (0x1234, 0x0056)
    assert (fa_t.cnt_ofdm_cca, fa_t.cnt_cck_cca) == (0x0ABC, 0x0789)
    assert (fa_t.cnt_all, fa_t.cnt_cca_all) == (cnt_all, cnt_cca_all)


@pytest.mark.parametrize(("edcca_samples", "edcca_flag"), [(1, 1), (0, 0)])
def test_dbg_port_info(edcca_samples, edcca_flag):
    regs = _DbgPortRegs(cca_status=0x7C808000, edcca_samples=edcca_samples)

    dig.phydm_get_dbg_port_info(regs)

    assert regs.ops == _DBG_PORT_INFO_OPS
    assert [w for w in regs.writes if w[0] == 0x08FC] == [(0x08FC, 0x0), (0x08FC, 0x209)]
    assert dig.phydm_get_edcca_report(_DbgPortRegs(cca_status=0, edcca_samples=edcca_samples)) == edcca_flag


def test_crc32_rate_first_tick_only():
    regs = _TickRegs({0x0B04: 0x0})
    fa_t = dig.phydm_fa_struct()

    dig.phydm_false_alarm_counter_statistics(regs, fa_t)
    first_tick = [op for op in regs.ops if op[1] == 0x0B04]
    regs.ops.clear()
    dig.phydm_false_alarm_counter_statistics(regs, fa_t)

    assert first_tick == [("R", 0x0B04), ("W", 0x0B04)] * 4
    assert regs.values[0x0B04] == 0x0000B000
    assert (fa_t.ofdm2_rate_idx, fa_t.ht2_rate_idx, fa_t.vht2_rate_idx) == (0x04, 0x0C, 0x2C)
    assert ("W", 0x0B04) not in regs.ops


@pytest.mark.parametrize(("rate_idx", "b04"), [
    (0x00, None),           # ODM_RATE1M: CCK, no select
    (0x0B, 0x0000C000),     # ODM_RATE54M -> PHYDM_SPEC_RATE_54M
    (0x1B, 0x000F0000),     # ODM_RATEMCS15
    (0x3F, 0x19000000),     # ODM_RATEVHTSS2MCS9: MCS 9, 2 SS
    (0x51, 0x37000000),     # ODM_RATEVHTSS4MCS7: MCS 7, 4 SS
])
def test_crc32_rate_select(rate_idx, b04):
    regs = _FakeRegs({0x0B04: 0x0})

    dig.phydm_set_crc32_cnt2_rate(regs, dig.phydm_fa_struct(), rate_idx)

    assert regs.values[0x0B04] == (b04 or 0)
    assert bool(regs.writes) == (b04 is not None)


def test_rf_init_arms_tracking():
    # halrf_powertracking_ce.c:684-789: tracking on (mp_mode 0), default_ofdm_index from the 2.4 GHz path-A swing.
    rf = dig._hal_rf_(eeprom_thermal=0x23)
    cali_info = dig.dm_rf_calibration_struct(tm_trigger=1)
    cali_info.delta_power_index[0] = 3
    dig.phydm_rf_init(rf, cali_info, (0x16A, 0x200))
    assert (cali_info.txpowertrack_control, cali_info.thermal_value, cali_info.thermal_value_lck) == (1, 0x23, 0x23)
    assert (cali_info.default_ofdm_index, cali_info.default_cck_index, cali_info.bb_swing_diff_2g) == (18, 0, -3)
    assert (cali_info.delta_power_index[0], cali_info.tm_trigger, cali_info.default_bb_swing_index_flag) == (0, 0, True)
    dig.phydm_rf_init(rf, cali_info, (0x200, 0x200))   # default_bb_swing_index_flag keeps the first index
    assert cali_info.default_ofdm_index == 18
