"""rtl8852au monitor interface (mac80211.c:177): the state it leaves, what a failure gives back, and what the captures
don't reach: a port that is still on (mac.c:4574), other ports, mac_ids and antennas, a secure-boot card (mac.c:4409,
4424), an address in the CAM (cam.c:817), active monitor and the other filter flags (mac80211.c:316)."""
import asyncio
import errno
import struct
import time

import pytest
import usb.core

from wifit3.chips.rtl8852au import driver as driver_module, mac80211
from wifit3.chips.rtl8852au.constants import (
    FIF_ALLMULTI, FIF_BCN_PRBRESP_PROMISC, FIF_CONTROL, FIF_FCSFAIL, FIF_OTHER_BSS, FIF_PROBE_REQ, RF_A,
    RTW89_FLAG_FW_RDY, RTW89_FLAG_POWERON,
)
from wifit3.chips.rtl8852au.driver import RTL8852AUDriver
from wifit3.chips.rtl8852au.firmware import rtw89_fw_h2c_cam
from wifit3.chips.rtl8852au.mac80211 import rtw89_ops_configure_filter
from wifit3.chips.rtl8852au.state import rtw89_addr_cam_entry, rtw89_bssid_cam_entry, rtw89_vif_link
from wifit3.errors import BringUpError

from .test_fw_download import ENODEV
from .test_inject import AUTH
from .test_power_on import Card
from .test_probe import _device

MONITOR = 7                                 # enum rtw89_wifi_role
CMAC_FUNC_EN_3 = 0xC003                     # B_AX_CMAC_EN is BIT(30)
FILTER_MODEL_ADDR = 0x0C04
PORT_CFG, TBTT_PROHIB, BCNERLYINT_CFG, TBTTERLYINT_CFG, BCN_CNT_TMR = 0xC400, 0xC404, 0xC40C, 0xC40E, 0xC434    # reg.h
RX_FLTR_OPT = 0xCE20
PORT_FUNC_EN, TSFTR_RST = 1 << 2, 1 << 5
MACID_PAUSE = bytes((9 << 2 | 1, 0x8))      # class, category, function: fw.h:4767, 4841-4844
FWROLE_MAINTAIN, JOININFO = bytes((8 << 2 | 1, 0x4)), bytes((8 << 2 | 1, 0x0))
ADDR_CAM_UPD, CCTLINFO_UD = bytes((6 << 2 | 1, 0x0)), bytes((5 << 2 | 1, 0x2))
STATION, OTHER_STATION, AP = bytes.fromhex("021122334455"), bytes.fromhex("02aabbccddee"), bytes.fromhex("020000000001")
# Printed by rtw89_cam_fill_addr_cam_info and rtw89_cam_fill_bssid_cam_info compiled from the C, for STATION.
C_ADDR_CAM = (0, 0x00400000, 0x00130001, 0, 0x33221102, 0x00005544, 0, 0, 0, 0x00020000, 0, 0, 0x00080000, 0xFD, 0)


@pytest.fixture
def card(monkeypatch):
    """A card whose bring-up runs only ieee80211_do_open."""
    async def _chip_info_setup(driver, progress_cb):
        pass
    monkeypatch.setattr(RTL8852AUDriver, "_chip_info_setup", _chip_info_setup)
    monkeypatch.setattr(driver_module, "rtw89_core_register", lambda rtwdev: None)
    monkeypatch.setattr(driver_module, "ieee80211_do_open", mac80211.ieee80211_do_open)
    card = Card()
    card.driver.rtwdev.parse(_device(None).get_active_configuration()[0])
    card.dev.write.side_effect = lambda endpoint, data, timeout: len(data)
    card.driver.rtwdev.flags |= {RTW89_FLAG_POWERON, RTW89_FLAG_FW_RDY}
    card.regs[CMAC_FUNC_EN_3] = 0x40
    return card


def _h2cs(card, header):
    """The H2Cs of one class and function, as 32-bit words without their header."""
    h2cs = [call.args[1][24:] for call in card.dev.write.call_args_list]        # after struct rtw89_txwd_body
    return [struct.unpack(f"<{len(h2c) // 4 - 2}I", h2c[8:]) for h2c in h2cs if h2c[:2] == header]


def _writes(card, *addrs):
    return [(addr, int.from_bytes(data, "little")) for addr, data in card.writes if addr in addrs]


async def test_the_interface_takes_the_first_free_ids_and_no_address(card):
    rtwdev = card.driver.rtwdev
    rtwdev.efuse.addr = bytes((2, 0, 0, 0, 0, 1))
    rtwdev.mac_id_map = {0, 2}
    rtwdev.hw_port = {0}
    rtwdev.cam_info.addr_cam_map, rtwdev.cam_info.bssid_cam_map = {0, 1}, {0}
    await card.driver._bringup()
    assert rtwdev.rtwvifs_list == [rtw89_vif_link(
        mac_id=1, port=1, mac_idx=0, phy_idx=0, mac_addr=bytes(6), bssid=bytes(6), net_type=0, wifi_role=MONITOR,
        self_role=0,
        addr_cam=rtw89_addr_cam_entry(addr_cam_idx=2, len=0x40, valid=True, bssid_cam_idx=1, sec_ent_mode=2),
        bssid_cam=rtw89_bssid_cam_entry(bssid=bytes(6), phy_idx=0, bssid_cam_idx=1, len=8, valid=True))]
    assert rtwdev.pure_monitor_mode_vif is rtwdev.rtwvifs_list[0]
    assert (rtwdev.mac_id_map, rtwdev.hw_port) == ({0, 1, 2}, {0, 1})
    assert (rtwdev.cam_info.addr_cam_map, rtwdev.cam_info.bssid_cam_map) == ({0, 1, 2}, {0, 1})


@pytest.mark.parametrize("mac_ids, ports", [(range(128), ()), ((), range(5))])
async def test_no_free_mac_id_or_port_ends_the_bring_up(card, mac_ids, ports):
    rtwdev = card.driver.rtwdev
    rtwdev.mac_id_map, rtwdev.hw_port = set(mac_ids), set(ports)
    with pytest.raises(BringUpError, match="ENOSPC"):
        await card.driver._bringup()
    assert (rtwdev.mac_id_map, rtwdev.hw_port) == (set(mac_ids), set(ports))
    assert rtwdev.rtwvifs_list == []


@pytest.mark.parametrize("cmac_func_en, addr_cams, bssid_cams, error", [
    (0x00, 0, 0, "EFAULT"),                 # rtw89_mac_check_mac_en: the CMAC is off
    (0x40, 128, 0, "EBUSY"),
    (0x40, 0, 10, "EBUSY"),
])
async def test_a_failed_vif_setup_gives_the_ids_back(card, cmac_func_en, addr_cams, bssid_cams, error):
    rtwdev = card.driver.rtwdev
    card.regs[CMAC_FUNC_EN_3] = cmac_func_en
    rtwdev.cam_info.addr_cam_map, rtwdev.cam_info.bssid_cam_map = set(range(addr_cams)), set(range(bssid_cams))
    with pytest.raises(BringUpError, match=error):
        await card.driver._bringup()
    assert (rtwdev.mac_id_map, rtwdev.hw_port, rtwdev.rtwvifs_list) == (set(), set(), [])
    assert rtwdev.pure_monitor_mode_vif is None
    assert _h2cs(card, ADDR_CAM_UPD) == []


@pytest.mark.parametrize("port", [0, 1])
async def test_a_port_that_is_still_on_is_switched_off_first(card, monkeypatch, port):
    slept = []
    monkeypatch.setattr(time, "sleep", slept.append)
    card.driver.rtwdev.hw_port = set(range(port))
    base = port * 0x40
    card.regs |= {PORT_CFG + base: PORT_FUNC_EN, TBTT_PROHIB + base: 0x02, TBTT_PROHIB + base + 2: 0xC8,
                  TBTTERLYINT_CFG + base: 0x05, BCNERLYINT_CFG + base: 0xA0}
    await card.driver._bringup()
    writes = _writes(card, *(reg + base for reg in (PORT_CFG, TBTT_PROHIB, BCNERLYINT_CFG, TBTTERLYINT_CFG,
                                                    BCN_CNT_TMR)))
    restored = [(TBTT_PROHIB + base, 0x00C80002)] if port else []       # not on port 0
    switched_off = [(TBTT_PROHIB + base, 0x00C80000), (TBTT_PROHIB + base, 0x00010000),
                    (TBTTERLYINT_CFG + base, 0), (BCNERLYINT_CFG + base, 0), (PORT_CFG + base, 0),
                    (PORT_CFG + base, TSFTR_RST), (BCN_CNT_TMR + base, 0)] + restored
    assert writes[:len(switched_off)] == switched_off
    assert 0.001 in slept


async def test_the_last_port_has_registers_of_its_own(card):
    card.driver.rtwdev.hw_port = set(range(4))
    card.regs |= {addr + i: 0xFF for addr in (0xC568, 0xC63C, 0xC6A0, 0xC6A4, 0xCE84, 0xCE94) for i in range(4)}
    await card.driver._bringup()
    assert _writes(card, 0xC568, 0xC590, 0xC5A3, 0xC63C, 0xC6A0, 0xC6A4, 0xCE84, 0xCE94) == [
        (0xC5A3, 0),                        # hiq_win[4]
        (0xC63C, 0xFFEFFFFF),               # MBSSID_DROP_0: port 4's bit, not port 0's BIT(0)
        (0xC6A4, 0xFFFFFFC0),               # PTCL_BSS_COLOR_1: port 4
        (0xCE94, 0xFFFFF800),               # BCN_PSR_RPT_P0 + 4 * 4; no MBSSID_CTRL write: only on port 0
    ]
    port, macid = 4, 0
    assert _h2cs(card, FWROLE_MAINTAIN) == [(macid | MONITOR << 13 | port << 19,)]
    assert _h2cs(card, JOININFO) == [(macid | 1 << 8 | port << 21 | MONITOR << 26,)]
    assert _h2cs(card, ADDR_CAM_UPD)[0][8] == macid | port << 8 | port << 11


async def test_a_mac_id_past_31_has_its_own_pause_group_and_tables(card):
    card.driver.rtwdev.mac_id_map = set(range(37))
    await card.driver._bringup()
    assert _h2cs(card, MACID_PAUSE) == [(0, 0, 0, 0, 0, 1 << 5, 0, 0)]
    assert _writes(card, FILTER_MODEL_ADDR) == [
        (FILTER_MODEL_ADDR, 0x18800000 + 37 * 16 + i * 4) for i in range(4)] + [
        (FILTER_MODEL_ADDR, 0x18840000 + 37 * 32)]
    assert _h2cs(card, CCTLINFO_UD)[0][0] == 37 | 1 << 7


async def test_a_secure_boot_card_leaves_the_tables_to_the_firmware(card):
    card.driver.rtwdev.fw.sec.secure_boot = True
    await card.driver._bringup()
    assert _writes(card, FILTER_MODEL_ADDR) == []
    assert len(_h2cs(card, CCTLINFO_UD)) == 1


async def test_a_card_with_one_tx_path_maps_no_path_b(card):
    card.driver.rtwdev.hal.antenna_tx = RF_A
    await card.driver._bringup()
    assert _h2cs(card, CCTLINFO_UD)[0][6] == RF_A << 16


async def test_the_address_cam_takes_the_addresses_of_the_interface(card):
    await card.driver._bringup()
    rtwvif_link = card.driver.rtwdev.rtwvifs_list[0]
    rtwvif_link.mac_addr = bytes((0x02, 0x11, 0x22, 0x33, 0x44, 0x55))
    rtwvif_link.bssid = rtwvif_link.bssid_cam.bssid = bytes((0x02, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5))
    assert rtw89_fw_h2c_cam(card.driver.rtwdev, rtwvif_link) == 0
    h2c = _h2cs(card, ADDR_CAM_UPD)[-1]
    sma_hash, tma_hash = 0x02 ^ 0x11 ^ 0x22 ^ 0x33 ^ 0x44 ^ 0x55, 0x02 ^ 0xA1 ^ 0xB2 ^ 0xC3 ^ 0xD4 ^ 0xE5
    assert h2c[2] == 1 | sma_hash << 16 | tma_hash << 24
    assert h2c[4:7] == (0x33221102, 0xA1025544, 0xE5D4C3B2)
    assert h2c[13:] == (1 | 0x3F << 2 | 0xA102 << 16, 0xE5D4C3B2)


async def test_active_monitor_programs_each_address_and_goes_back(card):
    await card.driver._bringup()
    [before] = _h2cs(card, ADDR_CAM_UPD)
    card.writes.clear()
    assert await card.driver.enter_active_monitor(STATION, AP) == STATION
    assert await card.driver.enter_active_monitor(OTHER_STATION) == OTHER_STATION
    await card.driver.exit_active_monitor()
    _, first, second, after = _h2cs(card, ADDR_CAM_UPD)
    assert first == C_ADDR_CAM
    assert struct.pack("<2I", *second[4:6]) == OTHER_STATION + bytes(2)
    assert after == before
    assert card.writes == []                # no register: the RX filter stays as it is


async def test_active_monitor_waits_for_a_tune_and_a_frame_does_not(card):
    await card.driver._bringup()
    async with card.driver.rtwdev.wiphy_lock:
        enter = asyncio.create_task(card.driver.enter_active_monitor(STATION))
        await card.driver.inject_frame(AUTH)
        assert not enter.done()
        assert len(_h2cs(card, ADDR_CAM_UPD)) == 1
    assert await enter == STATION
    assert _h2cs(card, ADDR_CAM_UPD)[1:] == [C_ADDR_CAM]


async def test_active_monitor_on_an_unplugged_card_raises_enodev(card):
    await card.driver._bringup()
    card.dev.write.side_effect = ENODEV
    for step in card.driver.enter_active_monitor(STATION), card.driver.exit_active_monitor():
        with pytest.raises(usb.core.USBError) as e:
            await step
        assert e.value.errno == errno.ENODEV


@pytest.mark.parametrize("changed, new, rx_fltr", [     # from the monitor's 0x03004439
    (FIF_ALLMULTI, FIF_ALLMULTI, 0x03004431),
    (FIF_ALLMULTI, 0, 0x03004439),
    (FIF_FCSFAIL, FIF_FCSFAIL, 0x03004C39),
    (FIF_FCSFAIL, 0, 0x03004439),
    (FIF_PROBE_REQ, FIF_PROBE_REQ, 0x03004409),
    (FIF_PROBE_REQ, 0, 0x03004439),
    (FIF_OTHER_BSS, 0, 0x0300443B),
    (FIF_BCN_PRBRESP_PROMISC, 0, 0x030044BF),
    (0, FIF_ALLMULTI | FIF_FCSFAIL | FIF_PROBE_REQ, 0x03004439),
])
async def test_each_filter_flag_changes_its_own_bits(card, changed, new, rx_fltr):
    card.regs[RX_FLTR_OPT + 2] = 0x17                   # the longest MPDU, bits 16-21
    await card.driver._bringup()
    card.writes.clear()
    assert rtw89_ops_configure_filter(card.driver.rtwdev, changed, new | FIF_CONTROL) == new
    assert card.driver.rtwdev.hal.rx_fltr == rx_fltr
    assert _writes(card, RX_FLTR_OPT) == [(RX_FLTR_OPT, rx_fltr | 0x17 << 16)]


async def test_without_monitor_mode_the_sniffer_bit_is_off(card):
    await card.driver._bringup()
    card.driver.rtwdev.conf.flags = 0
    rtw89_ops_configure_filter(card.driver.rtwdev, 0, 0)
    assert _writes(card, RX_FLTR_OPT)[-1] == (RX_FLTR_OPT, 0x03004438)
