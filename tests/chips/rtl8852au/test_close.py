"""rtl8852au close() (core.c:6800) and the TX LED (led.c:28), which no capture shows: what the stop writes and leaves, a
stuck tune, an unplugged card, a failed bring-up, and the LED's register accesses per burst."""
import asyncio
import errno
import threading
import time

import pytest
import usb.core
import usb.util

from wifit3.chips.rtl8852au import core, driver as driver_module, mac
from wifit3.chips.rtl8852au.coex import rtw89_btc_init
from wifit3.chips.rtl8852au.constants import CHIP_CCV, RTW89_FLAG_PROBE_DONE
from wifit3.chips.rtl8852au.driver import RTL8852AUDriver
from wifit3.chips.rtl8852au.firmware import rtw89_coex_recognize_ver
from wifit3.chips.rtl8852au.state import rtw89_vif_link
from wifit3.chips.rx_reader import RxReaderThread
from wifit3.errors import BringUpError

from .test_core_start import CTRL_PATH, LTE_WDATA, SCOREBOARD, SET_REPORT_EN, _btc_h2cs, _card, _set32
from .test_fw_download import ENODEV
from .test_inject import AUTH
from .test_power_on import OFF, ON, READ, SCOREBOARD_3

REAL_READER_START = RxReaderThread.start    # conftest.py replaces it in every test
MAC_POWER_STATE = 0x3F1
DLE_EMPTY0 = 0x8430
TXQ_EMPTY = 0x07FF079F                      # dle_is_txq_empty's msk32 (mac.c:2393), printed by the compiled C
LED_MODE, LED_OUT = 0x62, 0x61              # led.c:13-14: GPIO8, active low


@pytest.fixture
def disposed(monkeypatch):
    disposed = []
    monkeypatch.setattr(usb.util, "dispose_resources", disposed.append)
    return disposed


@pytest.fixture
def card(monkeypatch, disposed):
    """A card whose bring-up runs rtw89_core_start, from the MAC's power-on to the coex radio state."""
    async def _chip_info_setup(driver, progress_cb):
        pass
    monkeypatch.setattr(RTL8852AUDriver, "_chip_info_setup", _chip_info_setup)
    monkeypatch.setattr(driver_module, "rtw89_core_start", core.rtw89_core_start)
    monkeypatch.setattr(mac, "rtw89_fw_download", lambda rtwdev: 0)
    monkeypatch.setattr(core, "rtw8852a_rfk_init", lambda rtwdev: None)
    now = iter(range(10**9))
    monkeypatch.setattr(time, "perf_counter", lambda: next(now) / 100)
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    return _probed_card()


def _probed_card(mac_on=False):
    card = _card(mac_on=mac_on)
    rtwdev = card.driver.rtwdev
    rtwdev.efuse.rfe_type = 1
    rtwdev.fw.normal.minor_ver, rtwdev.fw.normal.sub_ver = 13, 36
    rtw89_coex_recognize_ver(rtwdev)
    rtw89_btc_init(rtwdev)
    rtwdev.pure_monitor_mode_vif = rtw89_vif_link(0, 0)
    _set32(card, DLE_EMPTY0, TXQ_EMPTY)
    return card


async def _start(card):
    await card.driver._bringup()
    card.regs[MAC_POWER_STATE] = 1      # the model only clears it
    _forget(card)


def _forget(card):
    card.writes.clear()
    card.dev.ctrl_transfer.reset_mock()
    card.dev.write.reset_mock()


def _accesses(card, *addrs):
    return [call.args for call in card.dev.ctrl_transfer.call_args_list if call.args[2] | call.args[3] << 16 in addrs]


async def test_close_hands_the_antenna_to_bluetooth_and_switches_the_mac_off(card, disposed):
    await _start(card)
    await card.driver.close()
    addrs = [addr for addr, _ in card.writes]
    assert card.writes[0][0] == SCOREBOARD and int.from_bytes(card.writes[0][1], "little") & 0x00FFFFFF == 0
    assert [int.from_bytes(data, "little") for addr, data in card.writes if addr == LTE_WDATA] == [0xDD00DD00]
    assert [data[0] & 0x04 for addr, data in card.writes if addr == CTRL_PATH] == [0]
    assert len(_btc_h2cs(card, SET_REPORT_EN)) == 14
    assert addrs.count(SCOREBOARD) == 3     # radio off, the change that the radio's start left pending, power off
    assert len(_accesses(card, DLE_EMPTY0)) == 1
    assert card.byte_writes()[-len(OFF[CHIP_CCV]) - 1:] == OFF[CHIP_CCV] + [SCOREBOARD_3]
    assert card.writes[-1] == (SCOREBOARD_3, b"\x80")
    assert card.regs[MAC_POWER_STATE] == 0
    assert card.driver.rtwdev.flags == {RTW89_FLAG_PROBE_DONE}
    assert disposed == [card.dev]


async def test_the_next_start_finds_the_mac_off(card, caplog):
    await _start(card)
    await card.driver.close()
    again = _probed_card(mac_on=bool(card.regs[MAC_POWER_STATE]))
    await again.driver._bringup()
    assert "MAC has already powered on" not in caplog.text
    assert again.byte_writes()[:len(ON[CHIP_CCV])] == ON[CHIP_CCV]


async def test_frames_that_never_leave_the_queue_do_not_keep_the_mac_on(card):
    await _start(card)
    _set32(card, DLE_EMPTY0, TXQ_EMPTY & ~1)
    await card.driver.close()
    assert 1 < len(_accesses(card, DLE_EMPTY0)) < 30        # 200 ms on a clock of 10 ms per look
    assert card.regs[MAC_POWER_STATE] == 0


async def test_after_close_nothing_reaches_the_card(card, disposed):
    await _start(card)
    await card.driver.close()
    _forget(card)
    await card.driver.close()
    await card.driver.exit_active_monitor()
    for call in card.driver.inject_frame(AUTH), card.driver.set_channel(6):
        with pytest.raises(usb.core.USBError) as e:
            await call
        assert e.value.errno == errno.ENODEV
    card.dev.ctrl_transfer.assert_not_called()
    card.dev.write.assert_not_called()


async def test_close_waits_for_a_tune(card, monkeypatch):
    await _start(card)
    release = threading.Event()
    monkeypatch.setattr(driver_module, "ieee80211_hw_conf_chan", lambda rtwdev, chandef, scan: release.wait(10))
    tune = asyncio.create_task(card.driver.set_channel(6))
    await asyncio.sleep(0.02)
    _forget(card)
    closing = asyncio.create_task(card.driver.close())
    await asyncio.sleep(0.05)
    assert card.writes == [] and not closing.done()
    release.set()
    await asyncio.wait_for(closing, 10)
    await tune
    assert card.regs[MAC_POWER_STATE] == 0


@pytest.mark.parametrize("cancels", [1, 2])
async def test_a_cancelled_close_releases_the_card_after_the_stop(card, monkeypatch, disposed, cancels):
    await _start(card)
    stopping, release = threading.Event(), threading.Event()
    stop = driver_module.rtw89_core_stop

    def core_stop(rtwdev):
        stopping.set()
        release.wait(10)
        stop(rtwdev)
    monkeypatch.setattr(driver_module, "rtw89_core_stop", core_stop)
    closing = asyncio.create_task(card.driver.close())
    await asyncio.to_thread(stopping.wait, 10)
    for _ in range(cancels):
        closing.cancel()
        await asyncio.sleep(0.02)
    assert card.driver._tx_lock.locked() and card.driver.rtwdev.wiphy_lock.locked()
    assert disposed == [] and not closing.done()
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(closing, 10)
    assert card.regs[MAC_POWER_STATE] == 0
    assert disposed == [card.dev]
    assert not card.driver._tx_lock.locked() and not card.driver.rtwdev.wiphy_lock.locked()


async def test_close_ends_a_stuck_tune_and_leaves_the_mac_on(card, monkeypatch, disposed, caplog):
    monkeypatch.setattr(driver_module, "CLOSE_TIMEOUT", 0.05)
    await _start(card)

    def stuck(rtwdev, chandef, scan):
        while True:
            rtwdev.read32(0)
    monkeypatch.setattr(driver_module, "ieee80211_hw_conf_chan", stuck)
    tune = asyncio.create_task(card.driver.set_channel(6))
    await asyncio.sleep(0.02)
    _forget(card)
    await asyncio.wait_for(card.driver.close(), 10)
    with pytest.raises(usb.core.USBError):
        await tune
    assert "was not switched off within" in caplog.text
    assert card.writes == []
    assert card.regs[MAC_POWER_STATE] == 1
    assert disposed == [card.dev]


@pytest.mark.parametrize("after", [0, 1, 40])
async def test_a_card_that_goes_away_while_it_closes_raises_nothing(card, disposed, after):
    await _start(card)
    lost = []
    card.driver.register_disconnect_callback(lost.append)
    answer = card.dev.ctrl_transfer.side_effect

    def ctrl_transfer(*args):
        if card.dev.ctrl_transfer.call_count > after:
            raise ENODEV
        return answer(*args)
    card.dev.ctrl_transfer.side_effect = ctrl_transfer
    await card.driver.close()
    assert card.dev.ctrl_transfer.call_count == after + 1
    assert lost == []
    assert disposed == [card.dev]


async def test_an_unplugged_card_is_only_released(card, disposed):
    await _start(card)
    card.driver._on_rx_fatal(ENODEV)
    await card.driver.close()
    card.dev.ctrl_transfer.assert_not_called()
    assert disposed == [card.dev]


async def test_the_reader_runs_until_the_mac_is_off(card, monkeypatch):
    monkeypatch.setattr(RxReaderThread, "start", REAL_READER_START)
    card.dev.read.side_effect = usb.core.USBTimeoutError("nothing", errno=errno.ETIMEDOUT)
    await _start(card)
    reader = card.driver._rx_reader
    stop = driver_module.rtw89_core_stop

    def core_stop(rtwdev):
        assert reader.running
        stop(rtwdev)
    monkeypatch.setattr(driver_module, "rtw89_core_stop", core_stop)
    await card.driver.close()
    assert not reader.running
    assert card.regs[MAC_POWER_STATE] == 0


async def test_a_bring_up_that_fails_after_the_start_is_switched_off_too(card, monkeypatch):
    """mac80211 calls drv_stop after a failed add_interface (iface.c:1546)."""
    monkeypatch.setattr(driver_module, "ieee80211_do_open", lambda rtwdev: -errno.ENOSPC)
    with pytest.raises(BringUpError, match="add interface: ENOSPC"):
        await card.driver._bringup()
    card.regs[MAC_POWER_STATE] = 1
    await card.driver.close()
    assert card.regs[MAC_POWER_STATE] == 0


async def _led_is_off(driver):
    await asyncio.wait_for(driver._tx_led_task, 10)


def _led(card):
    return [(args[0] != READ, args[2]) for args in _accesses(card, LED_MODE, LED_OUT)]


@pytest.mark.parametrize("frames", [1, 200])
async def test_the_led_costs_6_accesses_per_burst(card, frames):
    await _start(card)
    for _ in range(frames):
        await card.driver.inject_frame(AUTH)
    await _led_is_off(card.driver)
    assert card.dev.write.call_count == frames
    assert _led(card) == [(False, LED_MODE), (True, LED_MODE), (False, LED_OUT), (True, LED_OUT),
                          (False, LED_MODE), (True, LED_MODE)]
    assert card.dev.ctrl_transfer.call_count == 6
    assert [data for addr, data in card.writes if addr == LED_MODE] == [b"\x01\x01", b"\x00\x00"]


async def test_close_switches_a_lit_led_off(card, monkeypatch):
    monkeypatch.setattr(driver_module, "TX_LED_TIME", 60)
    await _start(card)
    await card.driver.inject_frame(AUTH)
    await asyncio.sleep(0.05)
    assert card.regs[LED_MODE] == 1
    await card.driver.close()
    assert card.regs[LED_MODE] == card.regs[LED_MODE + 1] == 0
    card.driver._tx_led_task.cancel()
