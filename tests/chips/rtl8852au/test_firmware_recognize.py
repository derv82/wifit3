"""rtl8852au firmware selection the shipped file and the captured cut C card don't reach (fw.c:645-1192)."""
import struct

import pytest

from wifit3.chips.rtl8852au import SUPPORTED_IDS, driver as driver_module
from wifit3.chips.rtl8852au.constants import (
    CHIP_CAV, CHIP_CBV, CHIP_CCV, CHIP_CDV, RTW89_FW_FEATURE_CRASH_TRIGGER_TYPE_0, RTW89_FW_FEATURE_NO_PACKET_DROP,
    RTW89_FW_FEATURE_NO_WOW_CPU_IO_RX, RTW89_FW_FEATURE_OLD_HT_RA_FORMAT, RTW89_FW_FEATURE_SCAN_OFFLOAD,
    RTW89_FW_FEATURE_TX_WAKE, RTW89_FW_NORMAL, RTW89_FW_WOWLAN,
)
from wifit3.chips.rtl8852au.driver import RTL8852AUDriver
from wifit3.errors import BringUpError

ALWAYS_LT_37 = {RTW89_FW_FEATURE_NO_WOW_CPU_IO_RX, RTW89_FW_FEATURE_NO_PACKET_DROP}


def _suit(version=(0, 13, 36, 2), hdr_ver=0, w7=0) -> bytes:
    """w0-w7 of struct rtw89_fw_hdr (fw.h:605)."""
    return struct.pack("<I4BI3xBIIII", 0, *version, 0xABCD, hdr_ver, 0, 0, 0, w7)


def _mfw(*entries) -> bytes:
    """A multi-firmware file (fw.h:4607-4631) of (cv, type, mp, suit) entries."""
    infos, suits = b"", b""
    for cv, fw_type, mp, suit in entries:
        infos += struct.pack("<4BII4x", cv, fw_type, mp, 0, 16 + 16 * len(entries) + len(suits), len(suit))
        suits += suit
    return struct.pack("<2B14x", 0xFF, len(entries)) + infos + suits


@pytest.fixture
def bringup(monkeypatch):
    def set_cv(cv):
        def rtw89_read_chip_ver(rtwdev):
            rtwdev.hal.cv = cv
        monkeypatch.setattr(driver_module, "rtw89_read_chip_ver", rtw89_read_chip_ver)

    async def run(firmware=None, cv=CHIP_CCV):
        set_cv(cv)
        driver = RTL8852AUDriver.from_usb_device(type("Device", (), {"speed": 3})(), SUPPORTED_IDS[0])
        if firmware is not None:
            driver.rtwdev.fw.req.firmware = firmware
        await driver._bringup()
        return driver.rtwdev

    monkeypatch.setattr(driver_module, "rtw89_mac_pwr_on", lambda rtwdev: 0)
    monkeypatch.setattr(driver_module, "rtw89_chip_efuse_info_setup", lambda rtwdev: 0)
    monkeypatch.setattr(driver_module, "rtw89_fw_recognize_elements", lambda rtwdev: 0)
    monkeypatch.setattr(driver_module, "rtw89_core_setup_rfe_parms", lambda rtwdev: None)
    monkeypatch.setattr(driver_module, "rtw89_mac_pwr_off", lambda rtwdev: None)
    monkeypatch.setattr(driver_module, "rtw89_core_register", lambda rtwdev: None)
    return run


async def test_the_shipped_file_has_a_firmware_for_cuts_b_and_c(bringup):
    cut_b = await bringup(cv=CHIP_CBV)
    cut_c = await bringup(cv=CHIP_CCV)
    assert cut_b.fw.normal.data != cut_c.fw.normal.data
    for rtwdev in (cut_b, cut_c):
        suit = rtwdev.fw.normal
        assert (suit.major_ver, suit.minor_ver, suit.sub_ver, suit.sub_idex) == (0, 13, 36, 2)


async def test_the_shipped_file_has_no_firmware_for_cut_a(bringup):
    with pytest.raises(BringUpError, match="failed to recognize firmware: ENOENT"):
        await bringup(cv=CHIP_CAV)


async def test_the_closest_cut_at_or_below_the_chips_wins_in_any_file_order(bringup):
    firmware = _mfw((CHIP_CDV, RTW89_FW_NORMAL, 0, _suit((0, 0, 0, 3))),
                    (CHIP_CBV, RTW89_FW_NORMAL, 0, _suit((0, 0, 0, 1))),
                    (CHIP_CCV, RTW89_FW_NORMAL, 1, _suit((0, 0, 0, 9))),
                    (CHIP_CCV, RTW89_FW_WOWLAN, 0, _suit((0, 0, 0, 8))),
                    (CHIP_CAV, RTW89_FW_NORMAL, 0, _suit((0, 0, 0, 0))))
    assert (await bringup(firmware, CHIP_CCV)).fw.normal.sub_idex == 1
    assert (await bringup(firmware, CHIP_CDV)).fw.normal.sub_idex == 3
    assert (await bringup(firmware, CHIP_CAV)).fw.normal.sub_idex == 0


async def test_a_file_without_the_container_is_the_firmware_itself(bringup):
    firmware = _suit()
    assert (await bringup(firmware)).fw.normal.data == firmware


@pytest.mark.parametrize("firmware, error", [
    (_mfw(), "ENOENT"),
    (_mfw((CHIP_CCV, RTW89_FW_NORMAL, 0, b""))[:-1], "EFAULT"),
    (_mfw((CHIP_CCV, RTW89_FW_NORMAL, 0, _suit()))[:-1], "EFAULT"),
    (_suit(hdr_ver=2), "ENOENT"),
])
async def test_a_broken_file_fails_the_bring_up(bringup, firmware, error):
    with pytest.raises(BringUpError, match=f"failed to recognize firmware: {error}"):
        await bringup(firmware)


async def test_a_missing_file_fails_the_bring_up(bringup, monkeypatch):
    monkeypatch.setattr("wifit3.chips.rtl8852au.core.rtw89_early_fw_feature_recognize", lambda chip: (None, -1))
    with pytest.raises(BringUpError, match="failed to wait firmware completion: EINVAL"):
        await bringup()


@pytest.mark.parametrize("hdr_ver, cmd_ver", [(0, 0x12), (1, 0x34)])
async def test_the_command_version_field_depends_on_the_header_version(bringup, hdr_ver, cmd_ver):
    suit = (await bringup(_suit((1, 2, 3, 4), hdr_ver, w7=0x12345678))).fw.normal
    assert (suit.major_ver, suit.minor_ver, suit.sub_ver, suit.sub_idex) == (1, 2, 3, 4)
    assert (suit.hdr_ver, suit.commitid, suit.cmd_ver) == (hdr_ver, 0xABCD, cmd_ver)


@pytest.mark.parametrize("version, features, btc_ver", [
    ((0, 12, 0, 0), {RTW89_FW_FEATURE_OLD_HT_RA_FORMAT} | ALWAYS_LT_37, 0),
    ((0, 13, 29, 0), {RTW89_FW_FEATURE_OLD_HT_RA_FORMAT} | ALWAYS_LT_37, 0x000D0000),
    ((0, 13, 29, 1), ALWAYS_LT_37, 0x000D0000),
    ((0, 13, 35, 0), {RTW89_FW_FEATURE_SCAN_OFFLOAD, RTW89_FW_FEATURE_TX_WAKE} | ALWAYS_LT_37, 0x000D0000),
    ((0, 13, 37, 0), {RTW89_FW_FEATURE_SCAN_OFFLOAD, RTW89_FW_FEATURE_TX_WAKE,
                      RTW89_FW_FEATURE_CRASH_TRIGGER_TYPE_0, RTW89_FW_FEATURE_NO_PACKET_DROP}, 0x000D2500),
    ((0, 13, 38, 0), {RTW89_FW_FEATURE_SCAN_OFFLOAD, RTW89_FW_FEATURE_TX_WAKE,
                      RTW89_FW_FEATURE_CRASH_TRIGGER_TYPE_0}, 0x000D2500),
])
async def test_features_and_coex_version_follow_the_firmware_version(bringup, version, features, btc_ver):
    rtwdev = await bringup(_suit(version))
    assert rtwdev.fw.feature_map == features
    assert rtwdev.btc.ver.fw_ver_code == btc_ver
