import asyncio
import struct
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import usb.core

import wifit3.chips.mt76x0u.driver as driver_mod
from wifit3.chips.mt76x0u.constants import (
    CMD_CALIBRATION_OP,
    CMD_RANDOM_READ,
    CMD_RANDOM_WRITE,
    MCU_CAL_FULL,
    MCU_CAL_LC,
    MCU_CAL_RXDCOC,
    MT_AUTO_RSP_CFG,
    MT_BBP_AGC,
    MT_BBP_IBI,
    MT_CH_BUSY,
    MT_CH_IDLE,
    MT_CH_TIME_CFG,
    MT_EE_NIC_CONF_1_TX_ALC_EN,
    MT_ED_CCA_TIMER,
    MT_MAC_SYS_CTRL,
    MT_MCU_MEMMAP_RF,
    MT_TX_ALC_CFG_0,
    MT_TX_LINK_CFG,
    MT_TX_PIN_CFG,
    MT_TX_PWR_CFG_0,
    MT_TX_PWR_CFG_1,
    MT_TX_PWR_CFG_2,
    MT_TX_PWR_CFG_3,
    MT_TX_PWR_CFG_4,
    MT_TX_PWR_CFG_7,
    MT_TX_PWR_CFG_8,
    MT_TX_PWR_CFG_9,
    MT_TXOP_CTRL_CFG,
    MT_TXOP_HLDR_ET,
    MT_RF,
    MT76X0_EEPROM_SIZE,
    NL80211_BAND_2GHZ,
    RF_A_BAND,
    RF_BW_20,
)
from wifit3.chips.mt76x0u.driver import MT76x0UDriver
from wifit3.chips.mt76x0u.eeprom import EEPROMCache, MT76x02RxFreqCal
from wifit3.chips.mt76x0u.initvals_rf import RF_2G_CHANNEL_0_TAB
from wifit3.chips.mt76x0u.mac import mt76x02_edcca_init, mt76x02_mac_cc_reset
from wifit3.chips.mt76x0u.mcu import MCUChannel, MCUError
from wifit3.chips.mt76x0u.phy import (
    MT76x02Calibration,
    PHYInitError,
    init_agc_gain,
    phy_calibrate,
    phy_rf_init,
    phy_set_band_mt76x0,
    phy_set_chan_rf_params,
    set_channel_20mhz,
)
from wifit3.errors import BringUpError, SetChannelError

EFUSE_FULL = SimpleNamespace(nic_conf_0=0, cache=EEPROMCache(bytes(MT76X0_EEPROM_SIZE)))


class _Transport:
    def __init__(self, ops: list, regs: dict[int, int] | None = None):
        self.ops = ops
        self.regs = regs or {}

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


class _Mcu:
    def __init__(self, ops: list):
        self.ops = ops

    def random_write(self, base: int, pairs: list[tuple[int, int]]) -> None:
        self.ops.append(("random_write", base, list(pairs)))

    def random_read(self, base: int, regs: list[int]) -> list[int]:
        self.ops.append(("random_read", base, list(regs)))
        return [0] * len(regs)

    def calibrate(self, cal_type: int, param: int) -> None:
        self.ops.append(("calibrate", cal_type, param))

    def function_select(self, func: int, value: int) -> None:
        self.ops.append(("function_select", func, value))


def _tune(monkeypatch, scan: bool) -> tuple[list, MT76x02Calibration]:
    monkeypatch.setattr("time.sleep", lambda _s: None)
    ops: list = []
    cal = MT76x02Calibration()
    set_channel_20mhz(_Transport(ops), _Mcu(ops), 1, MT76x02RxFreqCal(), cal=cal, scan=scan,
                      efuse_full=EFUSE_FULL)
    return ops, cal


def test_a_scan_tune_returns_after_the_vco_enable(monkeypatch):
    ops, cal = _tune(monkeypatch, scan=True)
    assert ops[-1] == ("random_write", MT_MCU_MEMMAP_RF, [(MT_RF(0, 4), 0x80)])
    assert cal.low_gain == 0


def test_a_non_scan_tune_ends_with_the_rxdcoc_calibration_then_only_the_txpower_registers(monkeypatch):
    ops, cal = _tune(monkeypatch, scan=False)
    after_rxdcoc = ops[ops.index(("calibrate", MCU_CAL_RXDCOC, 1)) + 1:]
    assert {op[1] for op in after_rxdcoc} == {
        MT_TX_ALC_CFG_0, MT_TX_PWR_CFG_0, MT_TX_PWR_CFG_1, MT_TX_PWR_CFG_2, MT_TX_PWR_CFG_3,
        MT_TX_PWR_CFG_4, MT_TX_PWR_CFG_7, MT_TX_PWR_CFG_8, MT_TX_PWR_CFG_9,
    }
    assert cal.low_gain == -1


def test_init_agc_gain_stores_init_and_cur_gains_and_resets_low_gain():
    cal = MT76x02Calibration(low_gain=2)
    init_agc_gain(_Transport([], {MT_BBP_AGC(8): 0x16344EF0, MT_BBP_AGC(9): 0x16342A00}), cal)
    assert cal.agc_gain_init == [0x4E, 0x2A]
    assert cal.agc_gain_cur == cal.agc_gain_init
    assert cal.agc_gain_cur is not cal.agc_gain_init
    assert cal.low_gain == -1


def test_phy_set_band_writes_rf_5_0_and_rf_6_0_as_two_rf_writes():
    ops: list = []
    phy_set_band_mt76x0(_Transport(ops), _Mcu(ops), NL80211_BAND_2GHZ)
    assert [op for op in ops if op[0] == "random_write"] == [
        ("random_write", MT_MCU_MEMMAP_RF, RF_2G_CHANNEL_0_TAB),
        ("random_write", MT_MCU_MEMMAP_RF, [(MT_RF(5, 0), 0x45)]),
        ("random_write", MT_MCU_MEMMAP_RF, [(MT_RF(6, 0), 0x44)]),
    ]


def test_chan_rf_params_sends_one_rf_write_per_register():
    ops: list = []
    phy_set_chan_rf_params(_Transport(ops), _Mcu(ops), 36, RF_A_BAND | RF_BW_20, efuse_full=EFUSE_FULL)
    writes = [op[2] for op in ops if op[0] == "random_write"]
    assert all(len(pairs) == 1 for pairs in writes)
    assert [pairs[0][0] for pairs in writes[:5]] == [MT_RF(0, r) for r in (37, 36, 35, 34, 33)]
    assert len(writes) > 25


class _TimingOutMcu(MCUChannel):
    """Every MCU response times out; records (cmd, payload) per send."""
    def __init__(self):
        super().__init__(MagicMock())
        self.sent: list[tuple[int, bytes]] = []

    def _send_msg(self, cmd: int, payload: bytes, wait_resp: bool) -> None:
        self.sent.append((cmd, payload))
        if wait_resp:
            raise MCUError("timeout")


def test_a_failed_full_calibration_still_restores_ibi9_and_tx_alc_and_sends_lc_and_rxdcoc(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda _s: None)
    ops: list = []
    mcu = _TimingOutMcu()
    phy_calibrate(_Transport(ops, {MT_BBP_IBI(9): 0x11, MT_TX_ALC_CFG_0: 0x22}), mcu, MT76x02Calibration(), channel=1)
    assert [struct.unpack_from("<I", p)[0] for _c, p in mcu.sent] == [MCU_CAL_FULL, MCU_CAL_LC, MCU_CAL_RXDCOC]
    assert ops[-2:] == [("wr", MT_BBP_IBI(9), 0x11), ("wr", MT_TX_ALC_CFG_0, 0x22)]


def test_a_tune_with_every_mcu_response_timing_out_runs_to_the_rxdcoc_calibration(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda _s: None)
    mcu = _TimingOutMcu()
    set_channel_20mhz(_Transport([]), mcu, 1, MT76x02RxFreqCal(), cal=MT76x02Calibration(), scan=False,
                      efuse_full=EFUSE_FULL)
    assert mcu.sent[-1] == (CMD_CALIBRATION_OP, struct.pack("<II", MCU_CAL_RXDCOC, 1))
    rf_wr_regs = [struct.unpack("<II", p)[0] - MT_MCU_MEMMAP_RF for c, p in mcu.sent
                  if c == CMD_RANDOM_WRITE and len(p) == 8]
    assert MT_RF(0, 37) in rf_wr_regs
    assert MT_RF(0, 32) not in rf_wr_regs   # rf_rmw: no write after a failed read


def test_phy_rf_init_runs_to_the_vco_calibration_trigger_when_every_mcu_response_times_out():
    mcu = _TimingOutMcu()
    phy_rf_init(mcu, freq_offset=0)
    assert mcu.sent[-1][0] == CMD_RANDOM_READ   # rf_set(MT_RF(0, 4)): read failed, no write


def test_the_tune_sets_current_channel_first_and_keeps_it_after_a_failure(monkeypatch, efuse_full):
    seen = []

    def failing_set_channel_20mhz(*_a, **_kw):
        seen.append(d.current_channel)
        raise usb.core.USBError("no device")

    d = MT76x0UDriver(MagicMock(), MagicMock())
    d.efuse_full = efuse_full
    d.current_channel = 1
    monkeypatch.setattr(driver_mod, "set_channel_20mhz", failing_set_channel_20mhz)
    with pytest.raises(usb.core.USBError):
        d._set_channel_sync(36, scan=False)
    assert seen == [36]
    assert d.current_channel == 36


async def test_a_phy_error_in_the_tune_raises_set_channel_error(monkeypatch, efuse_full):
    def failing_set_channel_20mhz(*_a, **_kw):
        raise PHYInitError("no freq_item")

    monkeypatch.setattr(driver_mod, "set_channel_20mhz", failing_set_channel_20mhz)
    d = MT76x0UDriver(MagicMock(), MagicMock())
    d.efuse_full = efuse_full
    with pytest.raises(SetChannelError):
        await d.set_channel(1)


def test_set_channel_tunes_once_with_the_cal_rx_the_rx_decode_reads(monkeypatch, efuse_full):
    cals = []
    monkeypatch.setattr(driver_mod, "set_channel_20mhz",
                        lambda _t, _mcu, _channel, cal_rx, **_kw: cals.append(cal_rx))
    d = MT76x0UDriver(MagicMock(), MagicMock())
    d.efuse_full = efuse_full
    d._set_channel_sync(1, scan=False)
    assert cals == [d.cal_rx]


def test_same_channel_is_skipped_only_when_the_scan_state_is_unchanged(monkeypatch, efuse_full):
    tuned = []
    monkeypatch.setattr(driver_mod, "set_channel_20mhz",
                        lambda _t, _mcu, channel, _cal_rx, scan, **_kw: tuned.append((channel, scan)))
    d = MT76x0UDriver(MagicMock(), MagicMock())
    d.efuse_full = efuse_full
    d._set_channel_sync(1, scan=True)
    d._set_channel_sync(1, scan=True)
    d._set_channel_sync(1, scan=False)
    d._set_channel_sync(1, scan=False)
    assert tuned == [(1, True), (1, False)]


def test_set_channel_reads_ch_busy_before_the_tune_then_runs_cc_reset_and_edcca_init(monkeypatch, efuse_full):
    ops: list = []
    monkeypatch.setattr(driver_mod, "set_channel_20mhz", lambda *_a, **_kw: ops.append(("tune",)))
    monkeypatch.setattr(driver_mod, "mt76x02_mac_cc_reset", lambda _t: ops.append(("cc_reset",)))
    monkeypatch.setattr(driver_mod, "mt76x02_edcca_init", lambda _t: ops.append(("edcca_init",)))
    d = MT76x0UDriver(MagicMock(), MagicMock())
    d.efuse_full = efuse_full
    d.transport = _Transport(ops)
    d._set_channel_sync(1, scan=True)
    assert ops == [("rr", MT_CH_BUSY), ("tune",), ("cc_reset",), ("edcca_init",)]


def test_cc_reset_writes_ch_time_cfg_then_reads_busy_and_idle():
    ops: list = []
    mt76x02_mac_cc_reset(_Transport(ops))
    assert ops == [("wr", MT_CH_TIME_CFG, 0x15F), ("rr", MT_CH_BUSY), ("rr", MT_CH_IDLE)]


def test_edcca_init_takes_the_mt76x0_ed_monitor_off_branch_and_enables_tx():
    ops: list = []
    regs = {MT_TXOP_CTRL_CFG: 0x0010_0000, MT_TXOP_HLDR_ET: 0x3, MT_TX_PIN_CFG: 0x0000_0500}
    mt76x02_edcca_init(_Transport(ops, regs))
    assert ops == [
        ("rr", MT_TX_LINK_CFG), ("wr", MT_TX_LINK_CFG, 0x1000),
        ("rr", MT_TXOP_CTRL_CFG), ("wr", MT_TXOP_CTRL_CFG, 0),
        ("wr", MT_BBP_AGC(2), 0x003A6464),
        ("rr", MT_TXOP_HLDR_ET), ("wr", MT_TXOP_HLDR_ET, 0x1),
        ("rr", MT_MAC_SYS_CTRL), ("wr", MT_MAC_SYS_CTRL, 0x4),
        ("rr", MT_AUTO_RSP_CFG), ("wr", MT_AUTO_RSP_CFG, 0x1),
        ("rr", MT_TX_PIN_CFG), ("wr", MT_TX_PIN_CFG, 0x0005_0F0F),
        ("rr", MT_ED_CCA_TIMER),
    ]


_real_sleep = asyncio.sleep


def _sleep_until_the_third_wait(monkeypatch) -> list[float]:
    sleeps: list[float] = []

    async def fake_sleep(delay):
        sleeps.append(delay)
        if len(sleeps) == 3:
            await asyncio.Event().wait()
    monkeypatch.setattr(driver_mod.asyncio, "sleep", fake_sleep)
    return sleeps


async def _until(condition) -> None:
    for _ in range(200):
        if condition():
            return
        await _real_sleep(0.005)
    raise AssertionError("timed out")


@pytest.mark.parametrize("scan, ticks", [(False, [(True, False), (True, False)]), (True, [])])
async def test_cal_work_ticks_1_s_after_start_then_every_4_s_and_not_while_scanning(monkeypatch, scan, ticks):
    calls = []
    monkeypatch.setattr(driver_mod, "mt76x0_phy_update_channel_gain",
                        lambda _t, cal, chan_radar, is_mt7630: calls.append((chan_radar, is_mt7630)))
    monkeypatch.setattr(driver_mod, "mt76x0_phy_temp_sensor", lambda *_a: None)
    sleeps = _sleep_until_the_third_wait(monkeypatch)
    d = MT76x0UDriver(MagicMock(), MagicMock())
    d.efuse_full = SimpleNamespace(nic_conf_1=0, temp_offset=0)
    d.current_channel, d._scanning = 52, scan
    task = asyncio.create_task(d._periodic_calibrate())
    await _until(lambda: len(sleeps) == 3)
    task.cancel()
    assert sleeps == [1.0, 4.0, 4.0]
    assert calls == ticks


async def test_the_cal_tick_waits_for_the_tune_lock(monkeypatch):
    calls = []
    monkeypatch.setattr(driver_mod, "mt76x0_phy_update_channel_gain", lambda *_a: calls.append(1))
    monkeypatch.setattr(driver_mod, "mt76x0_phy_temp_sensor", lambda *_a: None)
    sleeps = _sleep_until_the_third_wait(monkeypatch)
    d = MT76x0UDriver(MagicMock(), MagicMock())
    d.efuse_full = SimpleNamespace(nic_conf_1=0, temp_offset=0)
    d.current_channel = 1
    d._hw_lock.acquire()
    task = asyncio.create_task(d._periodic_calibrate())
    await _real_sleep(0.05)
    assert calls == []
    d._hw_lock.release()
    await _until(lambda: len(sleeps) == 3)
    task.cancel()
    assert calls == [1, 1]


@pytest.mark.parametrize("nic_conf_1, temp_sensor_calls", [(0, [(-10, 6), (-10, 6)]), (MT_EE_NIC_CONF_1_TX_ALC_EN, [])])
async def test_the_cal_tick_reads_the_temperature_sensor_unless_tssi_is_enabled(monkeypatch, nic_conf_1,
                                                                                temp_sensor_calls):
    calls = []
    monkeypatch.setattr(driver_mod, "mt76x0_phy_update_channel_gain", lambda *_a: None)
    monkeypatch.setattr(driver_mod, "mt76x0_phy_temp_sensor",
                        lambda _t, _m, _c, temp_offset, channel, _mt7630: calls.append((temp_offset, channel)))
    sleeps = _sleep_until_the_third_wait(monkeypatch)
    d = MT76x0UDriver(MagicMock(), MagicMock())
    d.efuse_full = SimpleNamespace(nic_conf_1=nic_conf_1, temp_offset=-10)
    d.current_channel = 6
    task = asyncio.create_task(d._periodic_calibrate())
    await _until(lambda: len(sleeps) == 3)
    task.cancel()
    assert calls == temp_sensor_calls


async def test_bringup_starts_cal_work_before_the_first_tune_and_a_failed_tune_runs_mt76x0u_cleanup(monkeypatch):
    class _NoRxDrainer:
        def __init__(self, *_a, **_kw):
            pass

        async def start(self):
            pass

        async def stop(self):
            pass

    async def failing_set_channel(channel, scan=False):
        started.append(d._cal_task)
        raise SetChannelError("tune failed")

    started = []
    monkeypatch.setattr("wifit3.chips.mt76x0u.rx.RxDrainer", _NoRxDrainer)
    d = MT76x0UDriver(MagicMock(), MagicMock())
    d._uploader = MagicMock()
    d._connect_probe = lambda: None
    d._connect_upload_fw = d._connect_init_mac = d._connect_clear_tables = lambda *_a: True
    d._connect_init_phy = lambda: True
    d._periodic_mac_work = d._periodic_calibrate = asyncio.Event().wait
    d.set_channel = failing_set_channel
    d.transport = MagicMock()
    with pytest.raises(BringUpError) as excinfo:
        await d._bringup()
    assert excinfo.value.stage == "channel-tune"
    d._uploader.chip_onoff.assert_called_once_with(False, False)
    d.transport.dispose.assert_called_once()
    assert started[0] is not None
    assert started[0].cancelled()
    assert d._cal_task is None
    d._mac_work_task.cancel()


async def test_a_failed_probe_disposes_the_transport_without_a_second_chip_off():
    def failing_probe():
        raise BringUpError("asic-version", "not mt76x0")

    d = MT76x0UDriver(MagicMock(), MagicMock())
    d._uploader = MagicMock()
    d.transport = MagicMock()
    d._connect_probe = failing_probe
    with pytest.raises(BringUpError):
        await d._bringup()
    d.transport.dispose.assert_called_once()
    d._uploader.chip_onoff.assert_not_called()


async def test_close_cancels_cal_work():
    d = MT76x0UDriver(MagicMock(), MagicMock())
    d._cal_task = task = asyncio.create_task(asyncio.Event().wait())
    await d.close()
    assert task.cancelled()
    assert d._cal_task is None


async def test_set_channel_and_inject_frame_before_connect_raise_not_connected():
    d = MT76x0UDriver(MagicMock(), MagicMock())
    with pytest.raises(SetChannelError, match="MT7610U: driver is not connected"):
        await d.set_channel(6)
    with pytest.raises(BringUpError, match="MT7610U TX: driver is not connected"):
        await d.inject_frame(bytes(24))
