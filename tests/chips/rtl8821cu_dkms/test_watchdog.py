"""Watchdog DIG CCK-IGI write, WatchdogState seeded from the odm_dm_init reads, the RRSR mask, and the
RX-aggregation threshold from the TX traffic statistics."""
import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock

from tests.chips.rtl8821cu_dkms.test_chan import Rec
from tests.chips.rtl8821cu_dkms.test_no_bt_smoke import _drive
from wifit3.chips.rtl8821cu_dkms import dm, mac, watchdog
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
    st = dm.phy_init_haldm(rec, SimpleNamespace(default_rf_set=0))
    assert (st.aaa_default, st.cck_n_rx, st.nhm_igi, st.fahm_igi) == (0x0C, 2, 0x24, 0x24)
    assert st.rrsr_val_init == 0xABC0035D              # MASKDWORD read (phydm_rainfo.c:2042)
    assert st.cur_ig_value == 0x20                     # dc_cancellation's odm_write_dig(0x20), phydm.c:3613


def test_dm_init_invalid_igi_leaves_nhm_fahm_igi_and_thresholds():
    rec = Rec(reads={0x0C50: 0x0F})
    rec.api_table = dm.TrxStop()
    st = dm.phy_init_haldm(rec, SimpleNamespace(default_rf_set=0))
    assert (st.nhm_igi, st.fahm_igi) == (0xFF, 0xFF)    # phydm_ccx.c:368, :1175
    written = {op[1] for op in _writes(rec)}
    assert not written & {0x0998, 0x099C, 0x09A0, 0x1C38, 0x1C78, 0x1C7C, 0x1CB8}


async def test_connect_seeds_watchdog_state_from_dm_init(monkeypatch):
    dm_state = dm.DmState(cur_ig_value=0x26, aaa_default=0x0C, cck_n_rx=2, nhm_igi=0x24, fahm_igi=0x25,
                          rrsr_val_init=0x0000035D)
    info = SimpleNamespace(eeprom_thermal=0x1A)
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
