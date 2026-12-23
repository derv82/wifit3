"""rtl8852au set_channel: the channel parameters of every channel (core.c:410, chan.c:131), the record of the previous
one (chan.c:201), the failures, and the wiphy lock when a caller is cancelled, with a stub as the hardware part. Then
rtw8852a_set_channel_help (rtw8852a.c:1435) when the TX scheduler doesn't stop."""
import asyncio
import errno
import threading

import pytest
import usb.core

from wifit3.chips.rtl8852au import core, driver as driver_module
from wifit3.chips.rtl8852au.driver import RTL8852AUDriver
from wifit3.chips.rtl8852au.state import rtw89_chan, rtw89_chan_rcd, rtw89_channel_help_params
from wifit3.errors import SetChannelError

from .test_power_on import Card
from .test_rfk import CMAC_FUNC_EN, CTN_TXEN, TX_PAUSE_RPT, RfkCard

PPDU_STAT, PHY = 0xCE40, 0x10000            # PHY: cr_base, phy.c:9134
UPD_P0, RSTB_ASYNC, ADC_FIFO, RSTB_ASYNC_ALL = 0x0000, 0x0704, 0x20FC, 1 << 1
BAND_2G, BAND_5G = 0, 1                     # enum rtw89_band
# Printed by rtw89_get_channel_params compiled from the C: channel: (freq, subband_type, tx_comp_band).
CHANNELS_2G = {
    1: (2412, 0, 0), 2: (2417, 0, 0), 3: (2422, 0, 0), 4: (2427, 0, 0), 5: (2432, 0, 0), 6: (2437, 0, 0),
    7: (2442, 0, 0), 8: (2447, 0, 0), 9: (2452, 0, 0), 10: (2457, 0, 0), 11: (2462, 0, 0), 12: (2467, 0, 0),
    13: (2472, 0, 0), 14: (2484, 0, 0),
}
CHANNELS_5G = {
    36: (5180, 1, 1), 40: (5200, 1, 1), 44: (5220, 1, 1), 48: (5240, 1, 1), 52: (5260, 1, 1), 56: (5280, 1, 1),
    60: (5300, 1, 1), 64: (5320, 1, 1), 100: (5500, 3, 1), 104: (5520, 3, 1), 108: (5540, 3, 1), 112: (5560, 3, 1),
    116: (5580, 3, 1), 120: (5600, 3, 1), 124: (5620, 3, 1), 128: (5640, 3, 1), 132: (5660, 3, 1), 136: (5680, 3, 1),
    140: (5700, 3, 1), 144: (5720, 3, 1), 149: (5745, 4, 2), 153: (5765, 4, 2), 157: (5785, 4, 2), 161: (5805, 4, 2),
    165: (5825, 4, 2),
}


@pytest.fixture
def tuned(monkeypatch):
    """The channel of each run of the hardware part."""
    channels = []
    monkeypatch.setattr(core, "__rtw89_set_channel",
                        lambda rtwdev: channels.append(rtwdev.hal.chanctx[0].chan.channel))
    return channels


@pytest.fixture
def driver(tuned):
    return Card().driver


async def test_the_parameters_of_every_channel(driver):
    assert sorted(CHANNELS_2G | CHANNELS_5G) == sorted(RTL8852AUDriver.SUPPORTED_CHANNELS)
    for band, channels in (BAND_2G, CHANNELS_2G), (BAND_5G, CHANNELS_5G):
        for channel, (freq, subband_type, tx_comp_band) in channels.items():
            await driver.set_channel(channel)
            chanctx = driver.rtwdev.hal.chanctx[0]
            assert chanctx.chan == rtw89_chan(
                channel=channel, primary_channel=channel, band_type=band, band_width=0, freq=freq,
                subband_type=subband_type, tx_comp_band=tx_comp_band, pri_ch_idx=0, pri_sb_idx=0,
                rfsi_band=int(band == BAND_2G))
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
    def fail(rtwdev):
        raise usb.core.USBError("No such device", errno=errno.ENODEV)

    with monkeypatch.context() as patch:
        patch.setattr(core, "__rtw89_set_channel", fail)
        with pytest.raises(usb.core.USBError):
            await driver.set_channel(6)
    assert not driver.rtwdev.wiphy_lock.locked()
    await driver.set_channel(6)
    await driver.set_channel(6)
    assert tuned == [6, 6]


@pytest.mark.parametrize("error", [None, usb.core.USBError("No such device", errno=errno.ENODEV)])
@pytest.mark.parametrize("entry", ["_bringup", "set_channel"])
async def test_a_cancelled_step_keeps_the_lock_until_its_thread_ends(entry, error, driver, monkeypatch, caplog):
    started, release = threading.Event(), threading.Event()

    def step(rtwdev):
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


@pytest.mark.parametrize("c2h_id, cmac", [(3, 0x40), (TX_PAUSE_RPT, 0)])
def test_a_tx_scheduler_that_does_not_stop_does_not_end_the_tune(c2h_id, cmac):
    """rtw8852a.c:1442 drops the error of rtw89_chip_stop_sch_tx."""
    card = RfkCard()
    card.c2h_id = c2h_id
    card.stuck[CMAC_FUNC_EN + 3] = cmac
    card.regs |= {CTN_TXEN: 0x34, CTN_TXEN + 1: 0x12, PPDU_STAT: 0xFF}
    card.regs |= {PHY + addr + i: 0xFF for addr in (UPD_P0, RSTB_ASYNC) for i in range(4)}
    bak = rtw89_channel_help_params()
    core.rtw8852a_set_channel_help(card.rtwdev, True, bak)
    assert bak.tx_en == 0x1234
    assert [data[0] for addr, data in card.writes if addr == PPDU_STAT] == ([0xFE] if cmac else [])
    assert [(addr - PHY, int.from_bytes(data, "little")) for addr, data in card.writes if addr >= PHY] == [
        (UPD_P0, 0x7FFFFFFF), (0x58DC, 1 << 30), (0x5818, 1 << 30), (0x78DC, 1 << 30), (0x7818, 1 << 30),
        (ADC_FIFO, 0xF << 24), (RSTB_ASYNC, 0xFFFFFFFF & ~RSTB_ASYNC_ALL)]
