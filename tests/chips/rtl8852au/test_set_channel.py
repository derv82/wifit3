"""rtl8852au set_channel: the channel parameters of every channel (core.c:410, chan.c:131), the record of the previous
one (chan.c:201), the failures, and the wiphy lock when a caller is cancelled, with a stub as the hardware part. Then
whole tunes: a TX scheduler that doesn't stop (rtw8852a.c:1442), and scan=True, which leaves out the calibrations."""
import asyncio
import errno
import threading

import pytest
import usb.core

from wifit3.chips.rtl8852au import core, driver as driver_module
from wifit3.chips.rtl8852au.driver import RTL8852AUDriver
from wifit3.chips.rtl8852au.firmware import rtw89_fw_recognize, rtw89_fw_recognize_elements
from wifit3.chips.rtl8852au.mac80211 import ieee80211_hw_conf_chan
from wifit3.chips.rtl8852au.state import rtw89_chan, rtw89_chan_rcd, rtw89_vif_link
from wifit3.errors import SetChannelError

from .test_power_on import Card
from .test_rfk import CMAC_FUNC_EN, CTN_TXEN, PMAC_TX_PRD, TX_PAUSE_RPT, RfkCard

PPDU_STAT, PHY = 0xCE40, 0x10000            # PHY: cr_base, phy.c:9134
UPD_P0, RSTB_ASYNC, ADC_FIFO, RSTB_ASYNC_ALL = 0x0000, 0x0704, 0x20FC, 1 << 1
BAND_2G, BAND_5G = 0, 1                     # enum rtw89_band
# Printed by rtw89_get_channel_params compiled from the C: channel: (freq, subband_type).
CHANNELS_2G = {
    1: (2412, 0), 2: (2417, 0), 3: (2422, 0), 4: (2427, 0), 5: (2432, 0), 6: (2437, 0),
    7: (2442, 0), 8: (2447, 0), 9: (2452, 0), 10: (2457, 0), 11: (2462, 0), 12: (2467, 0),
    13: (2472, 0), 14: (2484, 0),
}
CHANNELS_5G = {
    36: (5180, 1), 40: (5200, 1), 44: (5220, 1), 48: (5240, 1), 52: (5260, 1), 56: (5280, 1),
    60: (5300, 1), 64: (5320, 1), 100: (5500, 3), 104: (5520, 3), 108: (5540, 3), 112: (5560, 3),
    116: (5580, 3), 120: (5600, 3), 124: (5620, 3), 128: (5640, 3), 132: (5660, 3), 136: (5680, 3),
    140: (5700, 3), 144: (5720, 3), 149: (5745, 4), 153: (5765, 4), 157: (5785, 4), 161: (5805, 4),
    165: (5825, 4),
}


@pytest.fixture(autouse=True)
def _tune(monkeypatch):
    monkeypatch.setattr(driver_module, "ieee80211_hw_conf_chan", ieee80211_hw_conf_chan)


@pytest.fixture
def tuned(monkeypatch):
    """The channel of each run of the hardware part."""
    channels = []
    monkeypatch.setattr(core, "__rtw89_set_channel",
                        lambda rtwdev, scan: channels.append(rtwdev.hal.chanctx[0].chan.channel))
    return channels


@pytest.fixture
def driver(tuned):
    return Card().driver


async def test_the_parameters_of_every_channel(driver):
    assert sorted(CHANNELS_2G | CHANNELS_5G) == sorted(RTL8852AUDriver.SUPPORTED_CHANNELS)
    for band, channels in (BAND_2G, CHANNELS_2G), (BAND_5G, CHANNELS_5G):
        for channel, (freq, subband_type) in channels.items():
            await driver.set_channel(channel)
            chanctx = driver.rtwdev.hal.chanctx[0]
            assert chanctx.chan == rtw89_chan(
                channel=channel, primary_channel=channel, band_type=band, band_width=0, freq=freq,
                subband_type=subband_type)
            assert (chanctx.chandef.chan.center_freq, chanctx.chandef.chan.band) == (freq, band)


async def test_each_tune_records_the_channel_before_it(driver):
    records = []
    for channel in 11, 36, 40, 1:
        await driver.set_channel(channel)
        records.append(driver.rtwdev.hal.chanctx[0].rcd)
    assert records == [
        rtw89_chan_rcd(0, BAND_2G, False), rtw89_chan_rcd(11, BAND_2G, True), rtw89_chan_rcd(36, BAND_5G, False),
        rtw89_chan_rcd(40, BAND_5G, True)]


@pytest.mark.parametrize("channel", [0, 15, 38, 169, 177])
async def test_an_unsupported_channel_changes_nothing(channel, driver, tuned):
    await driver.set_channel(6)
    with pytest.raises(SetChannelError):
        await driver.set_channel(channel)
    assert tuned == [6]
    assert driver.rtwdev.hal.chanctx[0].chandef.chan.hw_value == 6
    driver.dev.ctrl_transfer.assert_not_called()


async def test_an_unplugged_card_raises_enodev(driver, tuned):
    driver.rtwdev.unplugged = True
    with pytest.raises(usb.core.USBError) as e:
        await driver.set_channel(6)
    assert e.value.errno == errno.ENODEV
    assert tuned == []


async def test_a_failed_tune_is_not_taken_for_done(driver, tuned, monkeypatch):
    def fail(rtwdev, scan):
        raise usb.core.USBError("No such device", errno=errno.ENODEV)

    with monkeypatch.context() as patch:
        patch.setattr(core, "__rtw89_set_channel", fail)
        with pytest.raises(usb.core.USBError):
            await driver.set_channel(6)
    await asyncio.sleep(0)      # Python 3.13.18 and 3.14.4 can release the lock one loop step after the error
    assert not driver.rtwdev.wiphy_lock.locked()
    await driver.set_channel(6)
    await driver.set_channel(6)
    assert tuned == [6, 6]


@pytest.mark.parametrize("error", [None, usb.core.USBError("No such device", errno=errno.ENODEV)])
@pytest.mark.parametrize("entry", ["_bringup", "set_channel"])
async def test_a_cancelled_step_keeps_the_lock_until_its_thread_ends(entry, error, driver, monkeypatch, caplog):
    started, release = threading.Event(), threading.Event()

    def step(rtwdev, scan=False):
        started.set()
        release.wait(10)
        if error:
            raise error
        return 0

    async def _chip_info_setup(driver, progress_cb):
        pass
    monkeypatch.setattr(RTL8852AUDriver, "_chip_info_setup", _chip_info_setup)
    monkeypatch.setattr(driver_module, "rtw89_core_register", lambda rtwdev: None)
    if entry == "_bringup":
        monkeypatch.setattr(driver_module, "rtw89_core_start", step)
        task = asyncio.create_task(driver._bringup())
    else:
        monkeypatch.setattr(core, "__rtw89_set_channel", step)
        task = asyncio.create_task(driver.set_channel(6))
    wiphy_lock = driver.rtwdev.wiphy_lock
    try:
        assert await asyncio.to_thread(started.wait, 10)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert wiphy_lock.locked()
    finally:
        release.set()
    await asyncio.wait_for(wiphy_lock.acquire(), 10)
    logged = [r.exc_info[1] for r in caplog.records if r.name == driver_module.__name__ and r.exc_info]
    assert logged == ([error] if error else [])


@pytest.fixture
def card():
    """A started card with its TX power tables and monitor interface, whose TX queues are 0x1234."""
    card = RfkCard()
    rtwdev = card.rtwdev
    assert rtw89_fw_recognize(rtwdev) == rtw89_fw_recognize_elements(rtwdev) == 0
    core.rtw89_core_setup_rfe_parms(rtwdev)
    rtwdev.pure_monitor_mode_vif = rtw89_vif_link(0, 0)
    card.regs |= {CTN_TXEN: 0x34, CTN_TXEN + 1: 0x12, PPDU_STAT: 0xFF}
    card.regs |= {PHY + addr + i: 0xFF for addr in (UPD_P0, RSTB_ASYNC) for i in range(4)}
    return card


STOP, RESUME = (2 << 8 | 5, 0xFFFF), (0x1234 << 16 | 2 << 8 | 5, 0xFFFF)     # struct rtw89_h2creg_sch_tx_en


@pytest.mark.parametrize("c2h_id, cmac, h2cregs", [
    (TX_PAUSE_RPT, 0x40, [STOP, RESUME] * 2),      # the tune, then the BB reset that ends it
    (3, 0x40, [STOP, RESUME] * 2),      # the firmware's answer is not the one to a stop
    (TX_PAUSE_RPT, 0, []),          # the CMAC is off: neither the stop nor the resume is sent
])
async def test_a_scan_tune_gives_tx_and_the_baseband_back(c2h_id, cmac, h2cregs, card):
    card.c2h_id = c2h_id
    card.stuck[CMAC_FUNC_EN + 3] = cmac
    await card.driver.set_channel(36, scan=True)
    assert card.h2cregs == h2cregs
    assert [data[0] for addr, data in card.writes if addr == PPDU_STAT] == ([0xFE, 0x2B] if cmac else [])
    ends = {}
    for addr, val in card.phy_writes(UPD_P0, 0x58DC, 0x5818, 0x78DC, 0x7818, ADC_FIFO, RSTB_ASYNC):
        ends.setdefault(addr, []).append(val)
    assert ends[UPD_P0] == [0x7FFFFFFF, 0xFFFFFFFF]
    assert ends[ADC_FIFO] == [0xF << 24, 0]
    for addr in 0x58DC, 0x5818, 0x78DC, 0x7818:
        assert (ends[addr][0], ends[addr][-1]) == (1 << 30, 0)
    in_reset = 0xFFFFFFFF & ~RSTB_ASYNC_ALL
    assert ends[RSTB_ASYNC][0] == in_reset
    # The BB reset that ends a scan tune, with TSSI tracking paused around it: rtw8852a_bbrst_for_rfk, rtw8852a.c:1342.
    assert card.phy_writes(0x5818, 0x7818, RSTB_ASYNC)[-7:] == [
        (0x5818, 1 << 30), (0x7818, 1 << 30), (RSTB_ASYNC, 0xFFFFFFFF), (RSTB_ASYNC, in_reset),
        (RSTB_ASYNC, 0xFFFFFFFF), (0x5818, 0), (0x7818, 0)]


@pytest.mark.parametrize("channel, scan, calibrates", [(36, True, False), (36, False, True), (52, False, False)])
async def test_scan_tunes_and_dfs_channels_leave_out_the_calibrations(channel, scan, calibrates, card, monkeypatch):
    h2cregs_before = []
    monkeypatch.setattr(core, "rtw8852a_rfk_channel", lambda rtwdev: h2cregs_before.append(list(card.h2cregs)))
    await card.driver.set_channel(channel, scan=scan)
    await card.driver.set_channel(channel, scan=scan)
    assert h2cregs_before == ([[STOP, RESUME], [STOP, RESUME] * 2] if calibrates else [])
    assert card.rtwdev.hal.entity_active[0]


async def test_a_scan_tune_to_the_other_band_sets_tssi_up_again_without_sending(card):
    await card.driver.set_channel(1, scan=True)
    card.rtwdev.is_tssi_mode[:2] = [True, True]
    card.writes.clear()
    await card.driver.set_channel(36, scan=True)
    assert len(card.phy_writes(0x5C00, 0x7C00)) == 2        # the thermal table of each path
    assert card.phy_writes(PMAC_TX_PRD) == []
    assert card.rtwdev.is_tssi_mode[:2] == [True, True]


@pytest.mark.parametrize("scan", [True, False])
async def test_a_tune_keeps_the_active_monitor_address(scan, card):
    await card.driver.enter_active_monitor(bytes.fromhex("021122334455"))
    await card.driver.set_channel(36, scan=scan)
    await card.driver.set_channel(1, scan=scan)
    h2cs = [call.args[1][24:26] for call in card.dev.write.call_args_list]      # class, category and function
    assert h2cs.count(bytes((6 << 2 | 1, 0x0))) == 1        # ADDR_CAM_UPD
