"""rtl8852au track_work (core.c:5557): which steps run after a scan, DFS and calibrated tune, the DIG on a noisy channel,
which no capture has, and its timer: when it starts, a failed tick, an unplug, a tune in the way and close()."""
import asyncio
import errno
import threading

import pytest
import usb.core

from wifit3.chips.rtl8852au import core, driver as driver_module
from wifit3.chips.rtl8852au.driver import RTL8852AUDriver
from wifit3.chips.rtl8852au.mac80211 import ieee80211_hw_conf_chan
from wifit3.chips.rtl8852au.phy import rtw89_phy_dig_init, rtw89_phy_env_monitor_init

from .test_power_on import Card
from .test_rfk import CR_BASE, RfkCard

THERMAL = (0x1C10, 0x3C10)                  # rtw8852a_get_thermal
IFSCNT, IFS_CLM_FA, CCX, IFS_COUNTER = 0x1AEC, 0x1AD4, 0x0C00, 0x0C28
SEG0R_PD, EDCCA_LVL, FOLLOW_BY_PAGCUGC = 0x481C, 0x4840, (0x46A0, 0x46A4, 0x4774, 0x4778)
DPD_BND, TXAGC_BB = (0x81B4, 0x82B4), (0x1C60, 0x3C60)


@pytest.fixture
def card(monkeypatch):
    card = RfkCard()
    rtwdev = card.rtwdev
    rtw89_phy_env_monitor_init(rtwdev)
    rtw89_phy_dig_init(rtwdev)
    rtwdev.is_tssi_mode[:2] = [True, True]
    for addr in THERMAL:
        card.set_phy(addr, {3: 24})
    for addr in TXAGC_BB:
        card.set_phy(addr, {0: 1, 1: 0xFF})      # a TX power index: the DPK's scaling gets written
    monkeypatch.setattr(core, "__rtw89_set_channel", lambda rtwdev, scan: None)
    monkeypatch.setattr(driver_module, "ieee80211_hw_conf_chan", ieee80211_hw_conf_chan)
    card.writes.clear()
    return card


def _written(card):
    return {addr - CR_BASE for addr, _ in card.writes}


@pytest.mark.parametrize("channel, scan, track, dpk_track", [
    (36, True, False, False), (52, False, True, False), (36, False, True, True)])
async def test_the_steps_of_a_tick_depend_on_the_last_tune(channel, scan, track, dpk_track, card):
    await card.driver.set_channel(channel, scan=scan)
    await card.driver._track_work()
    assert [ewma.internal for ewma in card.rtwdev.phystat.avg_thermal[:2]] == [24 << 4] * 2
    assert _written(card) >= ({CCX, IFS_COUNTER, SEG0R_PD, EDCCA_LVL} if track else {EDCCA_LVL})
    assert bool(_written(card) & set(DPD_BND)) == dpk_track
    assert (_written(card) == {EDCCA_LVL}) == scan


async def test_a_noisy_channel_raises_the_receive_threshold_and_a_quiet_one_leaves_it(card):
    dig = card.rtwdev.bbs[0].dig
    await card.driver.set_channel(6)
    card.set_phy(IFSCNT, {2: 1})        # B_IFSCNT_DONE_MSK
    raised = []
    # The first tick has no period yet to measure against: its ratio is 0.
    for false_alarms in 0xFFFF, 0xFFFF, 0xFFFF, 0, 0, 0, 0:
        card.set_phy(IFS_CLM_FA, dict(enumerate(false_alarms.to_bytes(4, "little"))))
        card.writes.clear()
        await card.driver._track_work()
        follow = {val >> 5 & 1 for _, val in card.phy_writes(*FOLLOW_BY_PAGCUGC)}
        raised.append((dig.fa_rssi_ofst, dig.igi_fa_rssi, follow))
    # phy.c:7551-7863: +6 a tick above 52.8 %, -2 below 19.6 %; igi_fa_rssi only adds up, from 12 to 37.
    assert raised == [(0, 12, {0}), (6, 18, {0}), (12, 30, {1}), (10, 37, {1}), (8, 37, {1}), (6, 37, {1}), (4, 37, {1})]


async def test_the_first_dig_run_after_scan_tunes_is_skipped(card):
    """core.c:7193 and phy.c:8001: that tick's measurement spans the scan's channels."""
    dig = card.rtwdev.bbs[0].dig
    await card.driver.set_channel(6)
    await card.driver._track_work()     # starts a measurement
    await card.driver.set_channel(36, scan=True)
    await card.driver._track_work()     # while hopping: doesn't use up the skip
    await card.driver.set_channel(6)
    card.set_phy(IFSCNT, {2: 1})
    card.set_phy(IFS_CLM_FA, dict.fromkeys(range(4), 0xFF))
    runs = []
    for _ in range(2):
        card.writes.clear()
        await card.driver._track_work()
        assert _written(card) >= {CCX, IFS_COUNTER}     # the next measurement starts either way
        runs.append((dig.igi_fa_rssi, bool(card.phy_writes(SEG0R_PD))))
    assert runs == [(12, False), (18, True)]


@pytest.mark.parametrize("scan", [True, False])
async def test_only_the_first_tick_writes_the_edcca_threshold(scan, card):
    await card.driver.set_channel(6, scan=scan)
    await card.driver._track_work()
    assert [val for _, val in card.phy_writes(EDCCA_LVL)][-1] & 0xFF00FFFF == 0xF900F9F9      # EDCCA_MAX: phy.h:149
    card.writes.clear()
    await card.driver.set_channel(6)
    await card.driver._track_work()
    assert card.phy_writes(EDCCA_LVL) == []


async def _until(condition):
    async with asyncio.timeout(10):
        while not condition():
            await asyncio.sleep(0)


@pytest.fixture
def driver(monkeypatch):
    """Connected, with a track_work period of 0. ticks: what each tick does, in order; it goes on with None."""
    driver = Card().driver
    monkeypatch.setattr(driver_module, "RTW89_TRACK_WORK_PERIOD", 0)
    monkeypatch.setattr(RTL8852AUDriver, "_claim_interface", lambda driver: None)

    async def _bringup(driver, progress_cb):
        await asyncio.sleep(0.02)
        assert driver.ran == 0
        return True
    monkeypatch.setattr(RTL8852AUDriver, "_bringup", _bringup)

    def track_work(rtwdev, scan, skip_rfk):
        driver.ran += 1
        error = driver.errors.pop(0) if driver.errors else None
        if isinstance(error, threading.Event):
            error.wait(10)
        elif error:
            rtwdev.unplugged = getattr(error, "errno", None) == errno.ENODEV
            raise error
    monkeypatch.setattr(driver_module, "rtw89_track_work", track_work)
    driver.ran, driver.errors = 0, []
    return driver


async def test_a_failed_tick_is_logged_and_the_next_one_runs(driver, caplog):
    error = ValueError("a bug")
    driver.errors = [error]
    await driver.connect()
    await _until(lambda: driver.ran >= 3)
    await driver.close()
    assert [r.exc_info[1] for r in caplog.records if r.exc_info] == [error]


async def test_an_unplugged_card_ends_the_ticks(driver):
    driver.errors = [usb.core.USBError("No such device", errno=errno.ENODEV)]
    await driver.connect()
    await asyncio.wait_for(driver._track_task, 10)
    assert driver.ran == 1
    await driver.close()


async def test_a_tick_waits_for_a_tune(driver):
    await driver.connect()
    async with driver.rtwdev.wiphy_lock:
        ran = driver.ran
        await asyncio.sleep(0.05)
        assert driver.ran == ran
    await _until(lambda: driver.ran > ran)
    await driver.close()


async def test_close_waits_for_a_running_tick_and_ends_the_timer(driver):
    release = threading.Event()
    driver.errors = [release]
    await driver.connect()
    await _until(lambda: driver.ran == 1)
    closing = asyncio.create_task(driver.close())
    await asyncio.sleep(0.02)
    assert not closing.done()
    release.set()
    await asyncio.wait_for(closing, 10)
    ran = driver.ran
    await asyncio.sleep(0.02)
    assert driver.ran == ran
    assert not driver.rtwdev.wiphy_lock.locked()
