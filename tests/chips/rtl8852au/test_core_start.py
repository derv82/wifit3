"""rtl8852au interface start (core.c:6731): what the captures don't reach or show. Its failures, a bulk-IN stall while it
runs, the firmware's AFE element (phy.c:1968), the page counts read back (mac.c:1000, 1053), cut B's RMAC setup
(mac.c:2967) and the bulk size at each USB speed (usb.c:901)."""
import errno
import struct
import threading
import time

import pytest
import usb.core
import usb.util

from wifit3.chips.rtl8852au import core, driver as driver_module, mac
from wifit3.chips.rtl8852au.constants import (
    CHIP_CBV, CHIP_CCV, RTW89_FLAG_CMAC0_FUNC, RTW89_FLAG_DMAC_FUNC, RTW89_FLAG_POWERON, RTW89_FLAG_PROBE_DONE,
    RTW89_FLAG_RUNNING,
)
from wifit3.chips.rtl8852au.driver import RTL8852AUDriver
from wifit3.chips.rx_reader import RxReaderThread
from wifit3.errors import BringUpError

from .test_mac_pre_init import DMAC_FUNC_EN, INI_RDY, PLE_INI_STATUS, WDE_INI_STATUS
from .test_power_on import ADDR_CAM_CTRL, OFF, ON, RESPBA_CAM_CTRL, SCOREBOARD_3, Card
from .test_probe import _device

REAL_READER_START = RxReaderThread.start    # conftest.py replaces it in every test
SS_CTRL, ACTION_FWD0 = 0x9E10, 0x9C04
ACH_PAGE_CTRL, ACH_PAGE_INFO = 0x8A10, 0x8A50
PUB_PAGE_INFO3, PUB_PAGE_INFO1, PUB_PAGE_INFO2, WP_PAGE_INFO1 = 0x8A8C, 0x8A98, 0x8A9C, 0x8AA8
RXDMA_SETTING = 0x8908
RCR, DLK_PROTECT_CTL, MGNT_FLTR, AGG_LEN_VHT_0 = 0xCE00, 0xCE02, 0xCE28, 0xC618
CR_BASE = 0x10000                           # phy.c:9134
SS_INIT_DONE_1_BYTE = 0x80                  # BIT(31), in the top byte
WRITE, DELAY, POLL = 0, 1, 2                # enum rtw89_fw_afe_action
BB, BB1, MAC, _MAC1, _AFEDIG, AFEDIG1 = range(6)      # enum rtw89_fw_afe_cat
P0, P1, P2, _P3, _P4, CMN = range(6)                # enum rtw89_fw_afe_class
EPIPE = usb.core.USBError("Pipe error", errno=errno.EPIPE)


@pytest.fixture(autouse=True)
def sleeps(monkeypatch):
    """A clock that moves 10 ms per look, so polls time out without waiting."""
    now = iter(range(10**9))
    slept = []
    monkeypatch.setattr(time, "perf_counter", lambda: next(now) / 100)
    monkeypatch.setattr(time, "sleep", slept.append)
    return slept


@pytest.fixture(autouse=True)
def _core_start_only(monkeypatch, core_start):
    async def _chip_info_setup(driver, progress_cb):
        pass
    monkeypatch.setattr(RTL8852AUDriver, "_chip_info_setup", _chip_info_setup)
    monkeypatch.setattr(driver_module, "rtw89_core_register", lambda rtwdev: None)
    monkeypatch.setattr(driver_module, "rtw89_core_start", core.rtw89_core_start)
    monkeypatch.setattr(mac, "rtw89_fw_download", lambda rtwdev: 0)


def _card(cv=CHIP_CCV, **kwargs) -> Card:
    card = Card(cv, **kwargs)
    card.driver.rtwdev.hal.cv = cv
    card.driver.rtwdev.parse(_device(None).get_active_configuration()[0])
    card.dev.write.side_effect = lambda endpoint, data, timeout: len(data)
    card.regs |= {WDE_INI_STATUS: INI_RDY, PLE_INI_STATUS: INI_RDY, SS_CTRL + 3: SS_INIT_DONE_1_BYTE}
    return card


def _set32(card, addr, val):
    card.regs |= dict(zip(range(addr, addr + 4), val.to_bytes(4, "little")))


async def test_a_mac_that_is_still_on_is_reported_and_switched_off_and_on(caplog):
    card = _card(mac_on=True)
    await card.driver._bringup()
    assert "MAC has already powered on" in caplog.text
    power_writes = OFF[CHIP_CCV] + [SCOREBOARD_3] + ON[CHIP_CCV] + [SCOREBOARD_3]
    assert card.byte_writes()[:len(power_writes)] == power_writes
    assert card.driver.rtwdev.flags == {RTW89_FLAG_PROBE_DONE, RTW89_FLAG_POWERON, RTW89_FLAG_DMAC_FUNC,
                                        RTW89_FLAG_CMAC0_FUNC, RTW89_FLAG_RUNNING}


async def test_a_power_on_that_fails_twice_ends_the_start():
    card = _card()
    card.power_on_stuck = True
    with pytest.raises(BringUpError, match="EBUSY"):
        await card.driver._bringup()
    assert card.driver.rtwdev.flags == {RTW89_FLAG_PROBE_DONE}
    assert DMAC_FUNC_EN not in [addr for addr, _ in card.writes]


async def test_a_failed_firmware_download_powers_the_mac_off(monkeypatch):
    card = _card()
    monkeypatch.setattr(mac, "rtw89_fw_download", lambda rtwdev: -errno.ETIMEDOUT)
    with pytest.raises(BringUpError, match="ETIMEDOUT"):
        await card.driver._bringup()
    assert card.byte_writes()[-len(OFF[CHIP_CCV]) - 1:] == OFF[CHIP_CCV] + [SCOREBOARD_3]
    assert ACH_PAGE_CTRL not in [addr for addr, _ in card.writes]
    assert card.driver.rtwdev.flags == {RTW89_FLAG_PROBE_DONE}


async def test_a_sta_scheduler_that_never_gets_ready_powers_the_mac_off(caplog):
    card = _card()
    card.regs[SS_CTRL + 3] = 0
    with pytest.raises(BringUpError, match="ETIMEDOUT"):
        await card.driver._bringup()
    assert "[ERR]STA SCH init" in caplog.text
    assert ACTION_FWD0 not in [addr for addr, _ in card.writes]
    assert card.byte_writes()[-len(OFF[CHIP_CCV]) - 1:] == OFF[CHIP_CCV] + [SCOREBOARD_3]
    assert card.writes[-1] == (SCOREBOARD_3, b"\x80")
    assert card.driver.rtwdev.flags == {RTW89_FLAG_PROBE_DONE}


async def test_an_address_cam_reset_that_never_ends_powers_the_mac_off(caplog):
    card = _card()
    del card.self_clearing[ADDR_CAM_CTRL + 1]
    with pytest.raises(BringUpError, match="ETIMEDOUT"):
        await card.driver._bringup()
    assert "[ERR]CMAC0 ADDR_CAM reset" in caplog.text
    assert MGNT_FLTR not in [addr for addr, _ in card.writes]
    assert card.byte_writes()[-len(OFF[CHIP_CCV]) - 1:] == OFF[CHIP_CCV] + [SCOREBOARD_3]
    assert card.driver.rtwdev.flags == {RTW89_FLAG_PROBE_DONE}


async def test_a_ba_cam_reset_that_never_ends_only_warns(caplog):
    card = _card()
    del card.self_clearing[RESPBA_CAM_CTRL]
    await card.driver._bringup()
    assert "failed to reset BA CAM" in caplog.text
    assert AGG_LEN_VHT_0 in [addr for addr, _ in card.writes]
    assert RTW89_FLAG_RUNNING in card.driver.rtwdev.flags


@pytest.mark.parametrize("cv, dlk_protect, rcr", [
    (CHIP_CBV, [0x20F0, 0x00F0], [0x01, 0x1001]),   # CCA time 32 then 0, data time 15; RCR BIT(12)
    (CHIP_CCV, [0x20F0], [0x01]),
])
async def test_only_cut_b_clears_the_dlk_cca_time(cv, dlk_protect, rcr):
    card = _card(cv)
    await card.driver._bringup()
    assert [int.from_bytes(data, "little") for addr, data in card.writes if addr == DLK_PROTECT_CTL] == dlk_protect
    assert [int.from_bytes(data, "little") for addr, data in card.writes if addr == RCR] == rcr


@pytest.mark.parametrize("speed, bulk_size", [
    (usb.util.SPEED_SUPER, b"\x00"), (usb.util.SPEED_HIGH, b"\x01"), (usb.util.SPEED_FULL, b"\x02"),
])
async def test_the_rx_bulk_size_follows_the_usb_speed(speed, bulk_size):
    card = _card()
    card.dev.speed = speed
    await card.driver._bringup()
    assert [data for addr, data in card.writes if addr == RXDMA_SETTING] == [bulk_size]


async def test_a_bulk_in_stall_ends_the_bring_up(monkeypatch):
    monkeypatch.setattr(RxReaderThread, "start", REAL_READER_START)
    card = _card()
    card.dev.read.side_effect = EPIPE
    lost = []
    stopped = threading.Event()

    def on_disconnect(e):
        lost.append(e)
        stopped.set()

    card.driver.register_disconnect_callback(on_disconnect)
    ctrl_transfer = card.dev.ctrl_transfer.side_effect

    def after_the_reader_stopped(reqtype, request, value, index, data, timeout):
        if value == SS_CTRL:
            assert stopped.wait(5)
        return ctrl_transfer(reqtype, request, value, index, data, timeout)

    card.dev.ctrl_transfer.side_effect = after_the_reader_stopped
    with pytest.raises(usb.core.USBError) as e:
        await card.driver._bringup()
    assert e.value.errno == errno.ENODEV
    assert lost == [EPIPE]
    assert card.dev.read.call_count == 5
    assert ACTION_FWD0 not in [addr for addr, _ in card.writes]
    assert RTW89_FLAG_RUNNING not in card.driver.rtwdev.flags
    await card.driver.close()
    assert card.driver._rx_reader is None


async def test_the_afe_element_runs_before_the_firmware_download(sleeps, caplog):
    card = _card()
    _set32(card, 0x3000, 0x00000500)
    card.driver.rtwdev.fw.elm_info.afe = b"".join(struct.pack("<6I", *info) for info in (
        (WRITE, MAC, P0, 0x2000, 0x0000FF00, 0x12),
        (WRITE, AFEDIG1, CMN, 0x2004, 0xFFFFFFFF, 0x89ABCDEF),
        (WRITE, BB, P1, 0x2008, 0x000000F0, 0x3),
        (WRITE, BB1, P1, 0x200C, 0x000000F0, 0x4),
        (WRITE, MAC, P2, 0x2010, 0xFFFFFFFF, 1),
        (WRITE, 6, P0, 0x2014, 0xFFFFFFFF, 1),
        (POLL, MAC, P0, 0x3000, 0x0000FF00, 0x5),
        (POLL, MAC, P0, 0x3004, 0x0000FF00, 0x5),
        (DELAY, MAC, P0, 2000, 0, 0),
    ))
    await card.driver._bringup()
    writes = [(addr, int.from_bytes(data, "little")) for addr, data in card.writes]
    afe = writes.index((0x2000, 0x1200))
    assert writes[afe:afe + 4] == [(0x2000, 0x1200), (0x2004, 0x89ABCDEF), (CR_BASE + 0x2008, 0x30),
                                   (CR_BASE + 0x200C, 0x40)]
    assert writes[afe - 1][0] == SCOREBOARD_3
    assert not {0x2010, 0x2014} & {addr for addr, _ in writes}
    assert "unexpected AFE class 2" in caplog.text
    assert "unexpected AFE writing action 0" in caplog.text
    assert "failed to poll AFE cat=2 addr=0x3004 mask=0xff00" in caplog.text
    assert "addr=0x3000" not in caplog.text
    polls = [c.args[2] for c in card.dev.ctrl_transfer.call_args_list if c.args[0] == 0xC0]
    assert (polls.count(0x3000), polls.count(0x3004)) == (1, 11)
    assert 0.002 in sleeps


async def test_the_page_counts_are_read_back():
    card = _card()
    _set32(card, ACH_PAGE_INFO + 2 * 4, 5 << 16 | 7)
    _set32(card, PUB_PAGE_INFO1, 2 << 16 | 1)
    _set32(card, PUB_PAGE_INFO3, 4 << 16 | 3)
    _set32(card, PUB_PAGE_INFO2, 6)
    _set32(card, WP_PAGE_INFO1, 8 << 16)
    await card.driver._bringup()
    param = card.driver.rtwdev.mac.hfc_param
    assert param.en and param.h2c_en
    assert (param.ch_info[2].aval, param.ch_info[2].used) == (5, 7)
    info = param.pub_info
    assert (info.g0_used, info.g1_used, info.g0_aval, info.g1_aval, info.pub_aval, info.wp_aval) == (1, 2, 3, 4, 6, 8)
