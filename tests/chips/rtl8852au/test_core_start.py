"""rtl8852au interface start (core.c:6731): what the captures don't reach or show. Its failures, a bulk-IN stall while
it runs, the firmware's AFE element (phy.c:1968), the page counts read back (mac.c:1000, 1053), cut B's RMAC setup
(mac.c:2967), the bulk size at each USB speed (usb.c:901), the BB and RF table parser (phy.c:1402-2101) and the coex
setup of each antenna layout and mode (rtw8852a.c:1836-1935, fw.c:6205, 7403, coex.c:5936-6111, mac.c:6505-6661), and
the coex policy, role and report H2Cs with the firmware's report (coex.c:1878-3096, 5094, 6952-7167, fw.c:6491-6660),
and rtw89_phy_dm_init on other cuts, bands, EFUSE crystal caps and power trims (phy.c:2100, 5165, 5904, 7249, 7361-7806,
rtw8852a.c:786-867, 1317, 1534, 1819)."""
import asyncio
import errno
import struct
import threading
import time

import pytest
import usb.core
import usb.util

from wifit3.chips.rtl8852au import core, driver as driver_module, mac
from wifit3.chips.rtl8852au.coex import rtw89_btc_init, rtw89_btc_ntfy_init, rtw89_btc_ntfy_radio_state
from wifit3.chips.rtl8852au.constants import (
    BTC_MODE_BT, BTC_MODE_COTX, BTC_MODE_NORMAL, BTC_MODE_WL, BTC_MODE_WLOFF, BTC_RFCTRL_WL_OFF, BTC_RFCTRL_WL_ON,
    CHIP_CBV, CHIP_CCV, CHIP_CDV, IEEE80211_CONF_MONITOR, RTW89_BAND_2G, RTW89_BAND_5G, RTW89_CHANCTX_0,
    RTW89_FLAG_CMAC0_FUNC, RTW89_FLAG_DMAC_FUNC, RTW89_FLAG_POWERON, RTW89_FLAG_PROBE_DONE, RTW89_FLAG_RUNNING,
)
from wifit3.chips.rtl8852au.driver import RTL8852AUDriver
from wifit3.chips.rtl8852au.firmware import rtw89_coex_recognize_ver
from wifit3.chips.rtl8852au.phy import rtw89_phy_dig_dyn_pd_th, rtw89_phy_stat_thermal_update
from wifit3.chips.rtl8852au.state import rtw89_phy_table
from wifit3.chips.rx_reader import RxReaderThread
from wifit3.errors import BringUpError

from .test_mac_pre_init import DMAC_FUNC_EN, INI_RDY, PLE_INI_STATUS, WDE_INI_STATUS
from .test_power_on import ADDR_CAM_CTRL, OFF, ON, READ, RESPBA_CAM_CTRL, SCOREBOARD_3, Card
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
HEADLINE, IF, ELIF, ELSE, END, CHECK = (nibble << 28 for nibble in (0xF, 0x8, 0x9, 0xA, 0xB, 0x4))     # phy.h:14-28
RF_BASE = (CR_BASE + 0xC000, CR_BASE + 0xD000)      # rtw8852a.c rf_base_addr
RF_PAGE_SIZE = 500                          # fw.h:4739
OUTSRC_RF_REG_B = 9 << 2 | 2                 # class, category: fw.h:4968
BTFC_SET_DRV_INFO = bytes((0x10 << 2 | 2, 5))       # class, category, function: fw.h:2388-2399
SET_REPORT_EN, SET_CX_POLICY = 0, 3        # enum rtw89_btc_btf_set
LTE_CTRL, LTE_WDATA, WL_PRI_MSK, TDMA_MODE = 0xDAF0, 0xDAF4, 0xDA10, 0xDA4C
CTRL_PATH, BT_PLT = 0x73, 0xC67C
LUTWA, LUTWD0, LUTWE, RR_WLSEL = 0x33, 0x3F, 0xEF, 0x02       # RF registers
SCOREBOARD = 0x00AC
RR_TM, RR_TM2, RR_BIASA = 0x42, 0x43, 0x60    # reg.h:8657-8693
XTAL_ON_CTRL0 = 0x0280
PHY_STS_BITMAP_START = 0x73C                # reg.h, page 0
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
    monkeypatch.setattr(core, "rtw8852a_rfk_init", lambda rtwdev: None)     # test_rfk.py


def _card(cv=CHIP_CCV, **kwargs) -> Card:
    card = Card(cv, **kwargs)
    card.driver.rtwdev.hal.cv = cv
    card.driver.rtwdev.parse(_device(None).get_active_configuration()[0])
    card.dev.write.side_effect = lambda endpoint, data, timeout: len(data)
    elm_info = card.driver.rtwdev.fw.elm_info
    elm_info.bb_tbl = rtw89_phy_table([(0x100, 0)])
    elm_info.rf_radio[:2] = rtw89_phy_table([(0x18, 0)], 0), rtw89_phy_table([(0x18, 0)], 1)
    elm_info.rf_nctl = rtw89_phy_table([(0x8088, 0x81)])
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


async def _load_tables(bb=((0x100, 0),), rf_b=((0x18, 0),)):
    """Starts a cut C card with these tables."""
    card = _card()
    card.driver.rtwdev.efuse.rfe_type = 1
    elm_info = card.driver.rtwdev.fw.elm_info
    elm_info.bb_tbl = rtw89_phy_table(list(bb))
    elm_info.rf_radio[1] = rtw89_phy_table(list(rf_b), 1)
    await card.driver._bringup()
    return card


def _rf_b_writes(card):
    """RF path B's writes, without the three that start rtw89_phy_dm_init's thermal reading and the five of
    rtw8852a_btc_init_cfg."""
    writes = [(addr, int.from_bytes(data, "little")) for addr, data in card.writes
              if RF_BASE[1] <= addr < RF_BASE[1] + 0x400]
    assert [addr for addr, _ in writes[-8:]] == [
        RF_BASE[1] + reg * 4 for reg in (RR_TM, RR_TM, RR_TM, RR_WLSEL, LUTWE, LUTWA, LUTWD0, LUTWE)]
    return writes[:-8]


def _table_writes(card, *addrs):
    return [(addr - CR_BASE, int.from_bytes(data, "little")) for addr, data in card.writes if addr - CR_BASE in addrs]


@pytest.mark.parametrize("headlines, chosen", [
    ((0x0100FF, 0x010003, 0x010002), 2),        # 1: RFE and CV match, wherever it is
    ((0x010003, 0x0100FF, 0xFF0002), 1),        # 2: RFE match, CV don't care
    ((0x010001, 0x010003, 0x010000, 0xFF0009), 1),      # 3: RFE match, highest CV in the table
    ((0x010001, 0x010101), 1),                  # 3: the last one of equal CVs
    ((0x010000,), 0),                           # 3: CV 0 counts
    ((0x020002, 0xFF0001, 0xFF0000), 1),        # 4: RFE don't care, highest CV in the table
    ((0xFF0002, 0xFF0001), 0),
])
async def test_the_headline_picks_the_branch(headlines, chosen):
    """Card: RFE 1, CV 2. A headline's target is RFE << 16 | package << 8 | CV."""
    table = [(HEADLINE | target, 0) for target in headlines]
    for i, target in enumerate(headlines):
        table += [((ELIF if i else IF) | target, 0), (CHECK, 0), (0x200, i)]
    card = await _load_tables([*table, (ELSE, 0), (0x200, 0xEE), (END, 0), (0x204, 1)])
    assert _table_writes(card, 0x200, 0x204) == [(0x200, chosen), (0x204, 1)]


async def test_a_table_without_a_headline_for_the_card_is_skipped(caplog):
    card = await _load_tables([(HEADLINE | 0x020002, 0), (HEADLINE | 0x0300FF, 0), (0x200, 1)])
    assert _table_writes(card, 0x200) == []
    assert "invalid PHY package: 1/2" in caplog.text


async def test_only_the_first_matching_branch_runs():
    card = await _load_tables([
        (HEADLINE | 0x010002, 0),
        (0x200, 1),
        (IF | 0x020002, 0), (CHECK, 0), (0x200, 2),
        (ELIF | 0x010002, 0), (CHECK, 0), (0x200, 3), (0x204, 3),
        (ELIF | 0x010002, 0), (CHECK, 0), (0x200, 4),
        (ELSE, 0), (0x200, 5),
        (END, 0),
        (0x200, 6),
        (IF | 0x010002, 0), (CHECK, 0), (0x200, 7), (END, 0),
        (IF | 0x020002, 0), (CHECK, 0), (0x200, 8), (END, 0),
        (0x200, 9),
    ])
    assert _table_writes(card, 0x200, 0x204) == [(0x200, 1), (0x200, 3), (0x204, 3), (0x200, 6), (0x200, 7), (0x200, 9)]


async def test_an_else_without_a_match_drops_the_rest_of_the_table(caplog):
    card = await _load_tables([
        (HEADLINE | 0x010002, 0), (0x200, 1), (IF | 0x020002, 0), (CHECK, 0), (0x200, 2), (ELSE, 0), (0x200, 3),
        (END, 0), (0x200, 4),
    ])
    assert _table_writes(card, 0x200) == [(0x200, 1)]
    assert "failed to load CR a0000000/0" in caplog.text


async def test_table_delays_and_the_bb_bypass(sleeps):
    delays = [(addr, 0) for addr in (0xFE, 0xFD, 0xFC, 0xFB, 0xFA, 0xF9)]
    card = await _load_tables([*delays, (0x200, 0xBABECAFE), (0x204, 1)], [*delays, (0x19, 2)])
    assert [seconds for seconds in sleeps if seconds in (0.05, 0.005, 0.001)] == [0.05, 0.005, 0.001] * 2
    assert _table_writes(card, *(addr for addr, _ in delays), 0x200, 0x204) == [(0x204, 1)]
    assert _rf_b_writes(card) == [(RF_BASE[1] + 0x19 * 4, 2)]


async def test_the_rf_registers_go_to_the_chip_and_in_pages_to_the_firmware(caplog):
    regs = [(0x100 + i % 0x80, i) for i in range(3 * RF_PAGE_SIZE + 1)]
    card = await _load_tables(rf_b=regs)
    assert _rf_b_writes(card) == [(RF_BASE[1] + (addr & 0xFF) * 4, data) for addr, data in regs]
    pages = []
    for call in card.dev.write.call_args_list:
        h2c = call.args[1][24:]                 # after struct rtw89_txwd_body
        if h2c[0] == OUTSRC_RF_REG_B:
            pages.append((h2c[1], struct.unpack(f"<{RF_PAGE_SIZE}I", h2c[8:])))
    stored = [addr << 20 | data for addr, data in regs]
    assert pages == [(page, tuple(stored[page * RF_PAGE_SIZE:(page + 1) * RF_PAGE_SIZE])) for page in range(3)]
    assert "RF parameters exceed size. path=1, idx=1500" in caplog.text


async def _start_coex(rfe_type, minor_ver=13, sub_ver=36):
    """Starts a cut C card whose probe ran rtw89_coex_recognize_ver and rtw89_btc_init."""
    card = _card()
    rtwdev = card.driver.rtwdev
    rtwdev.efuse.rfe_type = rfe_type
    rtwdev.fw.normal.minor_ver, rtwdev.fw.normal.sub_ver = minor_ver, sub_ver
    rtw89_coex_recognize_ver(rtwdev)
    rtw89_btc_init(rtwdev)
    await card.driver._bringup()
    return card


def _btc_h2cs(card, func):
    """The BTFC_SET H2Cs of one function, without their header."""
    h2cs = [call.args[1][24:] for call in card.dev.write.call_args_list]        # after struct rtw89_txwd_body
    return [h2c[8:] for h2c in h2cs if h2c[:2] == bytes((0x10 << 2 | 2, func))]


def _drv_info(card):
    h2cs = [call.args[1][24:] for call in card.dev.write.call_args_list]        # after struct rtw89_txwd_body
    return [h2c[8:] for h2c in h2cs if h2c[:2] == BTFC_SET_DRV_INFO]


@pytest.mark.parametrize("rfe_type, ant_num", [(0, 2), (1, 2), (2, 3), (51, 2), (52, 3)])
async def test_the_rfe_type_picks_a_shared_or_a_dedicated_antenna(rfe_type, ant_num):
    card = await _start_coex(rfe_type)
    shared = ant_num == 2
    trx_masks = [(0, 0, 0x5FF), (1, 0, 0x5FF), (0, 2, 0x5FF)] if shared else [(0, 0, 0x5DF), (1, 0, 0x5DF)]
    lut = {RF_BASE[path] + reg * 4: (path, reg) for path in (0, 1) for reg in (LUTWA, LUTWD0, LUTWE)}
    assert [(*lut[addr], int.from_bytes(data, "little")) for addr, data in card.writes if addr in lut] == [
        (path, reg, val) for path, group, mask in trx_masks
        for reg, val in ((LUTWE, 0x20000), (LUTWA, group), (LUTWD0, mask), (LUTWE, 0))] * 2       # core.c:6768, 6791
    assert _drv_info(card)[0] == bytes((0, 12, not shared, ant_num, 10, 0, rfe_type, CHIP_CCV, shared << 1, 0, 6, 2, 0,
                                       0))
    assert card.driver.rtwdev.btc.dm.ant_xmap == [[0, 0, 0], [int(shared), 0, 0]]


@pytest.mark.parametrize("sub_ver, ctrl", [(36, 50 << 3), (37, 0)])
async def test_only_firmware_before_0_13_37_gets_the_trace_step(sub_ver, ctrl):
    card = await _start_coex(1, sub_ver=sub_ver)
    assert _drv_info(card)[1] == struct.pack("<BBI", 6, 4, ctrl)


async def test_an_lte_block_that_never_gets_ready_only_ends_the_mac_side(caplog):
    card = await _start_coex(1)
    assert "Read R_AX_LTE_SW_CFG_2 fail!" in caplog.text
    assert "Write LTE fail!" in caplog.text
    addrs = [addr for addr, _ in card.writes]
    assert [int.from_bytes(data, "little") for addr, data in card.writes if addr == LTE_CTRL] == [
        0x800F003C, 0xC00F0038, 0x800F003C]
    assert BT_PLT in addrs
    assert TDMA_MODE not in addrs
    assert WL_PRI_MSK in addrs
    assert len(_drv_info(card)) == 5


@pytest.mark.parametrize("mode, gnt, wl_owns_pta", [
    (BTC_MODE_NORMAL, 0xDD00DD00, True),        # _action_wl_init: WL grant forced low, BT grant forced high
    (BTC_MODE_WL, 0x77007700, True),            # _action_wl_only: WL high, BT low
    (BTC_MODE_BT, 0xDD00DD00, False),           # _action_wl_off
    (BTC_MODE_WLOFF, 0xDD00DD00, False),
    (BTC_MODE_COTX, 0xFF00FF00, True),          # _action_freerun: both high
])
async def test_the_coex_mode_picks_the_grants(mode, gnt, wl_owns_pta):
    card = await _start_coex(1)
    card.regs[CTRL_PATH] = 0x82 if wl_owns_pta else 0x86
    card.writes.clear()
    rtw89_btc_ntfy_init(card.driver.rtwdev, mode)
    assert [(addr, int.from_bytes(data, "little")) for addr, data in card.writes
            if addr in (LTE_WDATA, CTRL_PATH, BT_PLT)] == [
        (LTE_WDATA, gnt), (CTRL_PATH, 0x86 if wl_owns_pta else 0x82), (BT_PLT, 0x0111)]


async def test_without_btc_init_only_the_radio_state_sets_the_coex_registers():
    card = _card()
    await card.driver._bringup()
    assert [addr for addr, _ in card.writes].count(WL_PRI_MSK) == 1
    assert _drv_info(card) == []


@pytest.mark.parametrize("scoreboard, gnt", [
    (0x00000000, 0x77007700),                   # Bluetooth off: _action_bt_off, WL high, BT low
    (0x40000002, 0x00000000),                   # BTC_BSCB_PATCH_CODE, BTC_BSCB_ON: _action_wl_nc, the hardware decides
    (0xFFFFFFFF, 0x00000000),                   # invalid: Bluetooth stays as it was
])
async def test_a_radio_that_comes_back_on_follows_the_scoreboard(scoreboard, gnt):
    card = await _start_coex(1)
    rtwdev = card.driver.rtwdev
    card.writes.clear()
    card.dev.write.reset_mock()
    rtw89_btc_ntfy_radio_state(rtwdev, BTC_RFCTRL_WL_OFF)
    # BTC_WSCB_ALL cleared at once: only the toggle bit and the firmware's bits stay
    assert [addr for addr, _ in card.writes][0] == SCOREBOARD
    assert int.from_bytes(card.writes[0][1], "little") & 0x00FFFFFF == 0
    assert [int.from_bytes(data, "little") for addr, data in card.writes if addr == LTE_WDATA] == [0xDD00DD00]
    assert _btc_h2cs(card, SET_CX_POLICY) == [_slot_off(0xFFFFFFFF)]            # BTC_CXP_OFF_EQ0

    bt0 = rtwdev.btc.cx.bt0
    bt0.enable.now = bt0.run_patch_code = True
    _set32(card, SCOREBOARD, scoreboard)
    card.writes.clear()
    rtw89_btc_ntfy_radio_state(rtwdev, BTC_RFCTRL_WL_ON)
    assert [int.from_bytes(data, "little") for addr, data in card.writes if addr == LTE_WDATA] == [gnt]
    assert bt0.run_patch_code is (scoreboard != 0)


async def test_a_radio_state_that_did_not_change_runs_no_coex():
    card = await _start_coex(1)
    card.writes.clear()
    card.dev.write.reset_mock()
    rtw89_btc_ntfy_radio_state(card.driver.rtwdev, BTC_RFCTRL_WL_ON)
    assert SCOREBOARD not in [addr for addr, _ in card.writes]
    assert LTE_WDATA not in [addr for addr, _ in card.writes]
    card.dev.write.assert_not_called()


def _slot_off(cxtbl):
    """The CXPOLICY_SLOT TLV of CXST_OFF: s_def's duration (coex.c:85) and type, with this table."""
    return bytes((1, 10, 1, 0)) + struct.pack("<HIH", 100, cxtbl, 0)


@pytest.mark.parametrize("sub_ver, tdma", [
    (36, bytes((0, 8, 0, 0, 0, 1, 0, 0, 0, 0))),
    (37, bytes((0, 12, 3, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0))),       # struct rtw89_btc_fbtc_tdma_v3
])
async def test_the_first_policy_binds_the_mac_and_a_repeated_one_is_not_sent(sub_ver, tdma):
    card = await _start_coex(1, sub_ver=sub_ver)
    assert _btc_h2cs(card, SET_CX_POLICY) == [tdma + _slot_off(0xE5555555)]
    rtw89_btc_ntfy_init(card.driver.rtwdev, BTC_MODE_NORMAL)
    assert len(_btc_h2cs(card, SET_CX_POLICY)) == 1


@pytest.mark.parametrize("mode, policies, preagc_writes", [
    (BTC_MODE_NORMAL, [], 8), (BTC_MODE_WL, [], 0), (BTC_MODE_COTX, [], 0),
    (BTC_MODE_BT, [_slot_off(0xFFFFFFFF)], 0), (BTC_MODE_WLOFF, [_slot_off(0xFFFFFFFF)], 0),       # BTC_CXP_OFF_EQ0
])
async def test_the_coex_mode_picks_the_policy_and_the_pre_agc(mode, policies, preagc_writes):
    card = await _start_coex(1)
    card.dev.write.reset_mock()
    card.writes.clear()
    rtw89_btc_ntfy_init(card.driver.rtwdev, mode)
    assert _btc_h2cs(card, SET_CX_POLICY) == policies
    assert sum(CR_BASE + 0x4624 <= addr <= CR_BASE + 0x475C for addr, _ in card.writes) == preagc_writes


@pytest.mark.parametrize("sub_ver, size", [(36, 66), (37, 98)])
async def test_the_role_h2c_has_the_size_of_the_firmware_version(sub_ver, size):
    card = await _start_coex(1, sub_ver=sub_ver)
    assert _drv_info(card)[-1] == bytes((1, size - 2)) + bytes(size - 2)


def _report(rpt_type, content, length=None):
    return struct.pack("<BH", rpt_type, len(content) if length is None else length) + content


CTRL_V1 = _report(0, bytes(16) + struct.pack("<I", 0xD) + bytes(56))
CTRL_V4 = _report(0, bytes(8) + struct.pack("<I", 0xED) + bytes(116))


@pytest.mark.parametrize("sub_ver, reports, resent", [
    (36, CTRL_V1, True),
    (37, CTRL_V4, True),
    (36, _report(1, bytes(8)) + CTRL_V1, True),
    (36, _report(12, bytes(8)) + CTRL_V1, False),       # no such type
    (36, CTRL_V4, False), (37, CTRL_V1, False),         # the other version's length
    (36, CTRL_V1[:-1], False), (36, CTRL_V1[:2], False), (36, b"", False),
])
async def test_a_control_report_with_another_map_has_the_reports_enabled_again(sub_ver, reports, resent):
    card = await _start_coex(1, sub_ver=sub_ver)
    enables = [struct.pack("<BII", 1 if sub_ver == 36 else 4, i, i < 5) for i in range(14)]
    assert _btc_h2cs(card, SET_REPORT_EN) == enables
    card.dev.write.reset_mock()
    skb = struct.pack("<2I", 2 | 0x12 << 2, 8 + len(reports)) + reports             # BTFC_FW_EVENT, BTF_EVNT_RPT
    card.driver._rx_reader._dispatch_batch([struct.pack("<4I", len(skb) | 10 << 24, 0, 0, 0) + skb])
    await asyncio.sleep(0)
    rtw89_btc_ntfy_init(card.driver.rtwdev, BTC_MODE_NORMAL)
    assert _btc_h2cs(card, SET_REPORT_EN) == (enables if resent else [])


async def test_radio_off_disables_every_report():
    card = await _start_coex(1)
    card.dev.write.reset_mock()
    rtw89_btc_ntfy_init(card.driver.rtwdev, BTC_MODE_WLOFF)
    assert _btc_h2cs(card, SET_REPORT_EN) == [struct.pack("<BII", 1, i, 0) for i in range(14)]


@pytest.mark.parametrize("tssi_mode, thermal_a, thermal_b, averages, highest", [
    (False, 40, 50, [40 << 4, 50 << 4], 50),
    (False, 0, 50, [0, 50 << 4], 50),           # a reading of 0 isn't averaged
    (True, 30, 20, [30 << 4, 20 << 4], 30),
])
async def test_the_thermal_reading_follows_the_tssi_mode(tssi_mode, thermal_a, thermal_b, averages, highest):
    card = _card()
    rtwdev = card.driver.rtwdev
    rtwdev.is_tssi_mode[:2] = [tssi_mode] * 2
    for path, thermal in enumerate((thermal_a, thermal_b)):
        if tssi_mode:
            _set32(card, CR_BASE + 0x1C10 + (path << 13), thermal << 24)
        else:
            _set32(card, RF_BASE[path] + RR_TM * 4, thermal << 1)
    await card.driver._bringup()
    assert [average.internal for average in rtwdev.phystat.avg_thermal[:2]] == averages
    assert rtwdev.phystat.last_thermal_max == highest
    triggers = [data[2] >> 3 for addr, data in card.writes if addr == RF_BASE[1] + RR_TM * 4]
    assert triggers == ([] if tssi_mode else [1, 0, 1])         # RR_TM_TRI, BIT(19)


async def test_the_thermal_average_gives_a_new_reading_a_quarter():
    card = _card()
    rtwdev = card.driver.rtwdev
    _set32(card, RF_BASE[0] + RR_TM * 4, 40 << 1)
    await card.driver._bringup()
    _set32(card, RF_BASE[0] + RR_TM * 4, 47 << 1)
    rtw89_phy_stat_thermal_update(rtwdev)
    assert rtwdev.phystat.avg_thermal[0].internal == (3 * (40 << 4) + (47 << 4)) // 4


@pytest.mark.parametrize("cv, resets", [
    (CHIP_CBV, [(0xDC0, 0x864FA000), (0xDC4, 0x43F), (0xDC8, 0x7FFF)]),
    (CHIP_CDV, []),
])
async def test_only_cuts_up_to_c_set_up_the_async_resets(cv, resets):
    card = _card(cv)
    await card.driver._bringup()
    assert _table_writes(card, 0xDC0, 0xDC4, 0xDC8) == resets
    assert _table_writes(card, 0x000C) == ([(0x000C, 1)] if resets else [])     # R_RSTB_WATCH_DOG


@pytest.mark.parametrize("flags, mu, su", [
    (0, 1 << 13, 1 << 20),
    (IEEE80211_CONF_MONITOR, 1 << 13 | 1 << 9 | 1 << 10, 1 << 20 | 1 << 9),
])
async def test_monitor_mode_adds_the_sig_a_and_sig_b_to_the_phy_status(flags, mu, su):
    card = _card()
    card.driver.rtwdev.conf.flags = flags
    for page in range(15):
        _set32(card, CR_BASE + PHY_STS_BITMAP_START + page * 4, 0xFFFFFFFF if page in (0, 11) else 0)
    await card.driver._bringup()
    everything = 0x337CFF3F                     # B_PHY_STS_BITMAP_MSK_52A
    pages = [everything, 0, 0, 0, 0, 0, mu, mu, 0,
             1 << 13 | 1 << 1,                  # trigger-based: enum value 10
             1 << 1,                            # CCK
             everything & ~0xF0,                # legacy OFDM, without IE04-IE07
             1 << 20, su, su]                   # HT, VHT, HE
    bitmaps = [PHY_STS_BITMAP_START + page * 4 for page in range(15)]
    assert _table_writes(card, *bitmaps) == list(zip(bitmaps, pages))


@pytest.mark.parametrize("band, force_gaincode, lna_gain, tia_gain", [
    # 0x462C all ones: a 6-bit field reads as -1. Its neighbours are 0. LNA steps from -24, TIA from 16 (2G) or 12 (5G).
    (RTW89_BAND_2G, False, [-25, -16, -8, 0, 8, 16, 24], [16 + 7, 24]),
    (RTW89_BAND_5G, True, [-25, -17, -8, 0, 8, 16, 24], [12, 20 - 8]),
])
async def test_cut_b_reads_the_gain_tables_and_sets_the_initial_gain(band, force_gaincode, lna_gain, tia_gain):
    card = _card(CHIP_CBV)
    rtwdev = card.driver.rtwdev
    core.rtw89_core_setup_phycap(rtwdev)
    rtwdev.hal.chanctx[RTW89_CHANCTX_0].chan.band_type = band
    _set32(card, CR_BASE + 0x462C, 0xFFFFFFFF)
    _set32(card, CR_BASE + 0x4640, 0x1C << 18)
    _set32(card, CR_BASE + 0x4644, 0x20)
    _set32(card, CR_BASE + 0x4628, 0x3F << 6)
    _set32(card, CR_BASE + 0x4650, 0x15 << 10)
    await card.driver._bringup()
    dig = rtwdev.bbs[0].dig
    assert (dig.lna_gain, dig.tia_gain, dig.force_gaincode_idx_en) == (lna_gain, tia_gain, force_gaincode)
    assert (dig.ib_pkpwr, dig.ib_pbk) == (0xF, 0x15)
    assert _table_writes(card, 0x4668, 0x473C, 0x4674, 0x4748, 0x4658, 0x472C) == [
        (0x4668, 6 << 24), (0x473C, 6 << 24), (0x4674, 1 << 17), (0x4748, 1 << 17), (0x4658, 31 << 5),
        (0x472C, 31 << 5)]
    assert _table_writes(card, 0x4B74, 0x4B64) == []


async def test_cut_c_sets_the_cck_threshold_instead_of_the_gain():
    card = _card()
    core.rtw89_core_setup_phycap(card.driver.rtwdev)
    await card.driver._bringup()
    assert _table_writes(card, 0x4668, 0x4B74, 0x4B64) == [(0x4B74, 0), (0x4B64, 0x80000000)]     # -18 - 110


@pytest.mark.parametrize("igi_rssi, rssi, enable, pd_val, cck", [
    (60, 80, True, (60 - 23 - 8) >> 1, 60 - 23 - 110),
    (110, 70, True, (70 - 23 - 8) >> 1, 70 - 23 - 110),
    (2, 80, True, 0, -18 - 110),                # clamped to 8 + 23 and to -18
    (110, 110, True, (93 - 23 - 8) >> 1, 110 - 23 - 110),       # clamped to 70 + 23
    (60, 80, False, 0, 60 - 23 - 110),
])
async def test_the_packet_detection_threshold_follows_the_rssi(igi_rssi, rssi, enable, pd_val, cck):
    card = _card()
    rtwdev = card.driver.rtwdev
    core.rtw89_core_setup_phycap(rtwdev)
    await card.driver._bringup()
    card.writes.clear()
    rtwdev.bbs[0].dig.igi_rssi = igi_rssi
    rtw89_phy_dig_dyn_pd_th(rtwdev, rtwdev.bbs[0], rssi, enable)
    assert _table_writes(card, 0x481C)[-1] == (0x481C, pd_val << 6 | enable << 29)
    assert _table_writes(card, 0x4B74, 0x4B64) == [(0x4B74, enable << 30), (0x4B64, (cck & 0xFF) << 24)]
    assert rtwdev.bbs[0].dig.dyn_pd_th_max == igi_rssi


@pytest.mark.parametrize("xtal_cap, crystal_cap, bounds", [
    (0xFF, 0x7F, (0x3F, 0x7F)),                 # a blank EFUSE
    (0x00, 0x00, (0x01, 0x40)),
    (0x40, 0x40, (0x01, 0x7F)),
    (0xCA, 0x4A, (0x0A, 0x7F)),
])
async def test_the_crystal_cap_comes_from_the_efuse(xtal_cap, crystal_cap, bounds):
    card = _card()
    rtwdev = card.driver.rtwdev
    rtwdev.efuse.xtal_cap = xtal_cap
    _set32(card, XTAL_ON_CTRL0, 0xFF0003FF)
    await card.driver._bringup()
    writes = [int.from_bytes(data, "little") for addr, data in card.writes if addr == XTAL_ON_CTRL0]
    xo = 0xFF0003FF & ~0xFE0000 | crystal_cap << 17
    assert writes[-2:] == [xo, xo | crystal_cap << 10]
    cfo = rtwdev.cfo_tracking
    assert (cfo.crystal_cap, cfo.crystal_cap_default, cfo.def_x_cap) == (crystal_cap,) * 3
    assert (cfo.x_cap_lb, cfo.x_cap_ub) == bounds


@pytest.mark.parametrize("answers", [True, False])
async def test_the_nctl_table_loads_whether_or_not_the_block_answers(answers, caplog):
    card = _card()
    if not answers:
        read = card.dev.ctrl_transfer.side_effect

        def _ctrl_transfer(reqtype, request, value, index, data, timeout):
            if reqtype == READ and value | index << 16 == CR_BASE + 0x8080:
                return bytes(4)
            return read(reqtype, request, value, index, data, timeout)

        card.dev.ctrl_transfer.side_effect = _ctrl_transfer
    await card.driver._bringup()
    writes = _table_writes(card, 0x8000, 0x8080, 0x8088)
    assert (writes[0], writes[1], writes[-1]) == ((0x8000, 8), (0x8080, 4), (0x8088, 0x81))
    assert ("failed to poll nctl block" in caplog.text) is not answers


async def test_the_tx_power_reference_is_0_dbm():
    card = _card()
    await card.driver._bringup()
    # TSSI codeword 0x12C - 128, then RF 0x27 and BB 0, then the reference (rtw8852a.c:1534-1558)
    ref = (0x12C - 128) << 18 | 0x27 << 12
    assert _table_writes(card, 0x5804, 0x7804, 0x5808, 0x7808) == [
        (0x5804, ref), (0x7804, ref), (0x5808, ref), (0x7808, ref)]


@pytest.mark.parametrize("programmed", [True, False])
async def test_only_a_programmed_efuse_trims_the_thermal_meter_and_the_pa_bias(programmed):
    card = _card()
    pwr_trim = card.driver.rtwdev.pwr_trim
    pwr_trim.pg_thermal_trim = pwr_trim.pg_pa_bias_trim = programmed
    pwr_trim.thermal_trim[:2] = 0x15, 0xFF      # the C checks one flag for both paths: a blank path is written too
    pwr_trim.pa_bias_trim[:2] = 0x5A, 0xFF
    await card.driver._bringup()
    rf = {RF_BASE[path] + reg * 4: (path, reg) for path in (0, 1) for reg in (RR_TM2, RR_BIASA)}
    writes = [(*rf[addr], int.from_bytes(data, "little")) for addr, data in card.writes if addr in rf]
    assert writes == ([
        (0, RR_TM2, 0b1010 << 16), (1, RR_TM2, 0b1111 << 16),
        (0, RR_BIASA, 0xA << 12), (0, RR_BIASA, 0xA << 12 | 0x5 << 16),
        (1, RR_BIASA, 0xF << 12), (1, RR_BIASA, 0xF << 12 | 0xF << 16)] if programmed else [])
