"""Watchdog DIG CCK-IGI write, WatchdogState seeded from the odm_dm_init reads, the RRSR mask, the
RX-aggregation threshold from the TX traffic statistics, and the TX power tracking."""
import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock

from tests.chips.rtl8821cu_dkms.test_chan import Rec
from tests.chips.rtl8821cu_dkms.test_no_bt_smoke import _drive
import pytest

from wifit3.chips.rtl8821cu_dkms import dm, mac, rf, watchdog
from wifit3.chips.rtl8821cu_dkms import driver as driver_mod
from wifit3.chips.rtl8821cu_dkms.driver import Rtl8821cuDkmsDriver


def _state(**kw) -> watchdog.WatchdogState:
    seed = dict(cur_ig_value=0x20, cck_n_rx=1, aaa_default=0x0F, nhm_igi=0x20, fahm_igi=0x20,
                rrsr_val_init=0x15D)
    seed.update(kw)
    return watchdog.WatchdogState(**seed)


def _writes(rec: Rec) -> list:
    return [op for op in rec.ops if op[0].startswith("W")]


def test_dig_writes_cck_igi_before_c50_when_cck_new_agc():
    rec = Rec()
    rec.cck_new_agc = True
    st = _state()
    watchdog._dig(rec, st, 6000)                  # FA > fa_th[2] -> igi + 2 = 0x22
    # odm_write_dig: 0xa0c[13:8] = 0x22 >> 1, then 0xc50[6:0] = 0x22 (phydm_dig.c:548-550, :567).
    assert _writes(rec) == [("W32", 0x0A0C, 0x11 << 8), ("W32", 0x0C50, 0x22)]
    assert st.cur_ig_value == 0x22


def test_dig_skips_cck_igi_without_cck_new_agc():
    rec = Rec()
    rec.cck_new_agc = False
    watchdog._dig(rec, _state(), 6000)
    assert _writes(rec) == [("W32", 0x0C50, 0x22)]


def test_dm_init_reads_fill_the_watchdog_seed():
    rec = Rec(reads={0x0C50: 0x24, 0x0AAA: 0x0C, 0x0A2C: (1 << 18) | (1 << 22), 0x0440: 0xABC0035D})
    rec.api_table = dm.TrxStop()
    rec.rf_calibrate_info = dm.dm_rf_calibration_struct()
    st = dm.phy_init_haldm(rec, SimpleNamespace(default_rf_set=0, eeprom_thermal=0x1E))
    assert (st.aaa_default, st.cck_n_rx, st.nhm_igi, st.fahm_igi) == (0x0C, 2, 0x24, 0x24)
    assert st.rrsr_val_init == 0xABC0035D              # MASKDWORD read (phydm_rainfo.c:2042)
    assert st.cur_ig_value == 0x20                     # dc_cancellation's odm_write_dig(0x20), phydm.c:3613


def test_dm_init_invalid_igi_leaves_nhm_fahm_igi_and_thresholds():
    rec = Rec(reads={0x0C50: 0x0F})
    rec.api_table = dm.TrxStop()
    rec.rf_calibrate_info = dm.dm_rf_calibration_struct()
    st = dm.phy_init_haldm(rec, SimpleNamespace(default_rf_set=0, eeprom_thermal=0x1E))
    assert (st.nhm_igi, st.fahm_igi) == (0xFF, 0xFF)    # phydm_ccx.c:368, :1175
    written = {op[1] for op in _writes(rec)}
    assert not written & {0x0998, 0x099C, 0x09A0, 0x1C38, 0x1C78, 0x1C7C, 0x1CB8}


async def test_connect_seeds_watchdog_state_from_dm_init(monkeypatch):
    dm_state = dm.DmState(cur_ig_value=0x26, aaa_default=0x0C, cck_n_rx=2, nhm_igi=0x24, fahm_igi=0x25,
                          rrsr_val_init=0x0000035D)
    info = SimpleNamespace(eeprom_thermal=0x1A, log_map=bytes(0x200))
    monkeypatch.setattr(driver_mod.bringup, "phase_chip_info", lambda t: info)
    monkeypatch.setattr(driver_mod.bringup, "phase_fw_caps", lambda t, i: None)
    monkeypatch.setattr(driver_mod.bringup, "phase_hal_init", lambda t, i: dm_state)
    monkeypatch.setattr(driver_mod.bringup, "phase_iface", lambda t, i: None)
    monkeypatch.setattr(driver_mod.bringup, "phase_monitor", lambda t, i: None)
    monkeypatch.setattr(driver_mod.efuse, "thermal_offset", lambda i: 0)
    monkeypatch.setattr(driver_mod, "RxReaderThread", MagicMock())
    d = Rtl8821cuDkmsDriver(MagicMock())
    d._claim = lambda: None
    d.transport.usb_dvobj_init = lambda: None
    d._log_detected_config = lambda i: None
    await d.connect()
    d._watchdog_task.cancel()
    await asyncio.gather(d._watchdog_task, return_exceptions=True)
    st = d._wd_state
    assert (st.cur_ig_value, st.aaa_default, st.cck_n_rx, st.nhm_igi, st.fahm_igi, st.rrsr_val_init) == (
        0x26, 0x0C, 2, 0x24, 0x25, 0x35D)


def test_rrsr_mask_writes_rrsr_val_init_once():
    rec = Rec(reads={0x0440: 0xABC00000})
    st = _state(rrsr_val_init=0x0000035D)
    watchdog._rrsr_mask(rec, st)
    watchdog._rrsr_mask(rec, st)                       # rrsr_val_curr == rrsr_val -> no write
    assert _writes(rec) == [("W32", 0x0440, 0xABC0035D)]


def _rx_agg_word(tx_bytes_per_tick: list) -> list:
    rec = Rec()
    rec.traffic_stat = watchdog.rtw_traffic_statistics()
    words = []
    for n in tx_bytes_per_tick:
        rec.traffic_stat.tx_bytes += n
        rec.ops.clear()
        watchdog.collect_traffic_statistics(rec.traffic_stat)
        watchdog._usb_rx_agg(rec)
        words += [op[2] for op in rec.ops if op[:2] == ("W16", 0x0280)]
    return words


def test_rx_agg_low_traffic_until_one_mbps():
    # cur_tx_tp = bytes * 8 / 2 / 1024 / 1024 (rtw_mlme.c:4065): 262144 B per tick is 1 Mbps.
    # < 1: size 0, timeout 0x01; else size 0x05, timeout 0x20 (rtl8821cu_ops.c:49-57).
    assert _rx_agg_word([0, 262143, 262144, 0]) == [0x0100, 0x0100, 0x2005, 0x0100]


def test_inject_counts_tx_bytes():
    d = Rtl8821cuDkmsDriver(MagicMock())
    d.transport.UsbBulkOutSize = 512
    d.transport.RtOutPipe = [0x05, 0x06, 0x08]
    d.transport.pq_map = list(mac.HALMAC_RQPN_3BULKOUT_8821C)
    d.transport.usb_write_port = MagicMock()
    frame = bytes(24) + b"\x00" * 2
    _drive(d._inject_frame(frame))
    _drive(d._inject_frame(frame))
    assert d.transport.traffic_stat.tx_bytes == 2 * len(frame)     # rtw_xmit.c:5168


# --- TX power tracking: delta-swing tables by rfe_type, MIX_MODE apply ---------------

_RF_T_METER_RD = 0x2908            # read_rf(0x42) = 0x2800 + (0x42 << 2)


def _cali_rec(rfe_type: int, reads=None) -> Rec:
    rec = Rec(reads)
    rec.rf_calibrate_info = dm.dm_rf_calibration_struct()
    rec.bScanInProcess = False
    rf.odm_config_rf_with_tx_pwr_track_header_file(rec, SimpleNamespace(phydm_rfe_type=rfe_type))
    return rec


@pytest.mark.parametrize("rfe_type, down_5g_band1", [
    (0x4, (0, 0, 1, 1, 2, 3, 3, 4)),       # type0x20 (rfe_type_expand 0x20-0x27), halhwimg8821c_rf.c:2901
    (0x5, (0, 1, 3, 3, 4, 5, 5, 6)),       # type0x28, halhwimg8821c_rf.c:3018
    (0x0, (0, 1, 1, 2, 3, 3, 3, 4)),       # default, halhwimg8821c_rf.c:2784
])
def test_delta_swing_tables_by_rfe_type(rfe_type, down_5g_band1):
    # phydm_hwconfig.c:799-807: rfe 5 -> type0x28, rfe 4 -> type0x20, else the default tables.
    cali_info = _cali_rec(rfe_type).rf_calibrate_info
    assert cali_info.delta_swing_table_idx_5ga_n[0][:8] == down_5g_band1
    assert cali_info.delta_swing_table_idx_2ga_n[:8] == (0, 0, 0, 1, 1, 1, 2, 2)   # same in all three


@pytest.mark.parametrize("c1c, default_ofdm_index", [(0x16A << 21, 18), (0x200 << 21, 24), (0x1FF << 21, 24)])
def test_rf_init_seeds_default_ofdm_index_from_0xc1c(c1c, default_ofdm_index):
    # get_swing_index / thermal_meter_init: table index of 0xc1c[31:21], 24 when no entry matches
    # (halrf_powertracking_ce.c:629-634, :763-766); odm_clear_txpowertracking_state copies it.
    rec = _cali_rec(0x4, reads={0x0C1C: c1c})
    dm._rf_init(rec, SimpleNamespace(eeprom_thermal=0x1E), dm.DmState())
    cali_info = rec.rf_calibrate_info
    assert (cali_info.default_ofdm_index, cali_info.bb_swing_idx_ofdm[0], cali_info.thermal_value) == (
        default_ofdm_index, default_ofdm_index, 0x1E)


@pytest.mark.parametrize("absolute, tx_power_index, tx_agc, remnant, bb_swing", [
    (3, 40, 3, 0, 24),          # inside [-15, 15]: TXAGC only
    (20, 55, 8, 12, 34),        # upper 63-55=8: remnant 12, bb 24+12 capped at default+10
    (10, 50, 10, 0, 24),        # upper 13: fits
    (-20, 10, -10, -10, 14),    # lower -10: remnant -10 into the BB swing
    (-20, 40, -15, -5, 19),     # lower -40 clamped to -15
    (-40, 10, -10, -30, 0),     # remnant beyond default_ofdm_index: BB swing lower bound 0
])
def test_mix_mode_clamps_and_moves_remnant_into_bb_swing(monkeypatch, absolute, tx_power_index, tx_agc,
                                                         remnant, bb_swing):
    # get_mix_mode_tx_agc_bbs_wing_offset_8821c (halrf_8821c.c:59-121), then 0xc94[6:1] and
    # 0xc1c[31:21] = tx_scaling_table_jaguar[bb_swing_idx_ofdm] (halrf_8821c.c:221-222).
    monkeypatch.setattr(watchdog.txpower, "phy_get_tx_power_index", lambda *a: tx_power_index)
    rec = _cali_rec(0x4)
    rec.current_channel = 1
    cali_info = rec.rf_calibrate_info
    cali_info.default_ofdm_index = 24
    cali_info.absolute_ofdm_swing_idx[0] = absolute
    watchdog.odm_tx_pwr_track_set_pwr8821c(rec, _state(p_rate_index=0x02), 0)
    assert (cali_info.absolute_ofdm_swing_idx[0], cali_info.remnant_ofdm_swing_idx[0],
            cali_info.bb_swing_idx_ofdm[0]) == (tx_agc, remnant, bb_swing)
    assert _writes(rec) == [("W32", 0x0C94, (tx_agc & 0x3F) << 1),
                            ("W32", 0x0C1C, dm.tx_scaling_table_jaguar[bb_swing] << 21)]


@pytest.mark.parametrize("rfe_type, c94", [(0x4, 0x3E << 1), (0x0, 0x3D << 1)])
def test_thermal_callback_on_5g_band1_uses_the_rfe_table(monkeypatch, rfe_type, c94):
    # eeprom 30, meter 22 + trim 4 = 26: delta 4 -> down[0][4] = 2 (type0x20) or 3 (default).
    monkeypatch.setattr(watchdog.txpower, "phy_get_tx_power_index", lambda *a: 0x28)
    rec = _cali_rec(rfe_type, reads={_RF_T_METER_RD: 22 << 10})
    rec.current_channel = 44
    cali_info = rec.rf_calibrate_info
    cali_info.default_ofdm_index = 24
    cali_info.thermal_value_lck = 30                   # odm_txpowertracking_thermal_meter_init; delta_lck 4
    dm.odm_clear_txpowertracking_state(rec, SimpleNamespace(eeprom_thermal=30))
    watchdog.odm_txpowertracking_callback_thermal_meter(rec, _state(eeprom_thermal=30, thermal_offset=4,
                                                                    p_rate_index=0x0C))
    assert _writes(rec) == [("W32", 0x0C94, c94), ("W32", 0x0C1C, 0x200 << 21)]
    assert cali_info.thermal_value == 26


def test_pwr_tracking_rate_is_cck_1m_on_2g_and_ofdm_6m_on_5g():
    # _rtw_phydm_pwr_tracking_rate_check (hal_dm.c:1722-1763): CCK skipped on 5G -> 6M.
    assert [watchdog._rtw_phydm_pwr_tracking_rate_check(SimpleNamespace(current_channel=ch))
            for ch in (1, 14, 36, 149)] == [0x02, 0x02, 0x0C, 0x0C]


# --- real-time LCK [SRC] halphyrf_ce.c:556-576, halrf.c:2018-2187, halrf_8821c.c:293-339 ---------

_LCK_REGS = {0x2B24, 0x0C90}       # read_rf(0xc9) = 0x2800 + (0xc9 << 2); the LSSI write port
_LCK_OPS = [("R32", 0x2B24),                                       # aac_check_8821c: RF 0xc9[7:3] = 0
            ("W32", 0x0C90, 0xCA << 20),                           # RF 0xca[19] = 0
            ("W32", 0x0C90, (0xB2 << 20) | (0x6 << 14)),           # RF 0xb2[18:14] = 6
            ("W32", 0x0C90, (0xCC << 20) | 0x2018),
            ("W32", 0x0C90, (0xC4 << 20) | 0x8F602),
            ("W32", 0x0C90, (0xCC << 20) | 0x201C)]


def _lck_rec(monkeypatch, meter: int, scan: bool = False) -> Rec:
    monkeypatch.setattr(watchdog.txpower, "phy_get_tx_power_index", lambda *a: 0x28)
    rec = _cali_rec(0x0, reads={_RF_T_METER_RD: meter << 10})
    rec.current_channel = 1
    rec.bScanInProcess = scan
    dm.odm_txpowertracking_thermal_meter_init(rec, SimpleNamespace(eeprom_thermal=30))
    return rec


def _lck_ops(rec: Rec) -> list:
    return [op for op in rec.ops if op[1] in _LCK_REGS]


def test_thermal_meter_init_seeds_thermal_value_lck():
    rec = _cali_rec(0x0)
    dm.odm_txpowertracking_thermal_meter_init(rec, SimpleNamespace(eeprom_thermal=30))
    assert rec.rf_calibrate_info.thermal_value_lck == 30      # halrf_powertracking_ce.c:714


def test_lck_runs_when_thermal_moves_8_from_the_last_lck(monkeypatch):
    rec = _lck_rec(monkeypatch, 38)
    st = _state(eeprom_thermal=30, p_rate_index=0x02)
    watchdog.odm_txpowertracking_callback_thermal_meter(rec, st)
    assert _lck_ops(rec)[:len(_LCK_OPS)] == _LCK_OPS
    assert (rec.rf_calibrate_info.thermal_value_lck, st.aac_checked) == (38, True)


def test_lck_aac_check_runs_once(monkeypatch):
    rec = _lck_rec(monkeypatch, 38)
    st = _state(eeprom_thermal=30, p_rate_index=0x02)
    watchdog.halrf_lck_trigger(rec, st)
    rec.ops.clear()
    watchdog.halrf_lck_trigger(rec, st)
    assert _lck_ops(rec) == _LCK_OPS[3:]


def test_no_lck_below_the_threshold(monkeypatch):
    rec = _lck_rec(monkeypatch, 37)
    watchdog.odm_txpowertracking_callback_thermal_meter(rec, _state(eeprom_thermal=30, p_rate_index=0x02))
    assert ("R32", 0x2B24) not in rec.ops
    assert rec.rf_calibrate_info.thermal_value_lck == 30


def test_no_lck_while_scanning(monkeypatch):
    rec = _lck_rec(monkeypatch, 38, scan=True)
    watchdog.odm_txpowertracking_callback_thermal_meter(rec, _state(eeprom_thermal=30, p_rate_index=0x02))
    assert ("R32", 0x2B24) not in rec.ops
    assert rec.rf_calibrate_info.thermal_value_lck == 30      # the gate wraps the update (:558-564)


def test_set_channel_scan_flag_is_bscaninprocess(monkeypatch):
    monkeypatch.setattr(driver_mod.chan, "set_channel", lambda *a: None)
    d = Rtl8821cuDkmsDriver(MagicMock())
    _drive(d.set_channel(6, scan=True))
    assert d.transport.bScanInProcess is True
    _drive(d.set_channel(6))
    assert d.transport.bScanInProcess is False
