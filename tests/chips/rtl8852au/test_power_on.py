"""rtl8852au power-on paths the captures don't reach: a card that is off at plug-in, cuts A and B, poll timeouts
(mac.c:1249-1604, rtw8852a.c:221-441) and the EFUSE secure-boot bytes (efuse.c:42-63, 113-142, 400-520)."""
import time
from unittest.mock import MagicMock

import pytest

from wifit3.chips.rtl8852au import SUPPORTED_IDS, driver as driver_module
from wifit3.chips.rtl8852au.constants import (
    CHIP_CAV, CHIP_CBV, CHIP_CCV, RTW89_FLAG_CMAC0_FUNC, RTW89_FLAG_DMAC_FUNC, RTW89_FLAG_POWERON,
    RTW89_FLAG_PROBE_DONE,
)
from wifit3.chips.rtl8852au.driver import RTL8852AUDriver
from wifit3.chips.rtl8852au.state import rtw89_fw_secure
from wifit3.errors import BringUpError

READ = 0xC0
EFUSE_CTRL, EFUSE_CTRL_1, SCOREBOARD_3 = 0x0030, 0x0038, 0x00AF
ADDR_CAM_CTRL, RESPBA_CAM_CTRL = 0xCE34, 0xCE3C
EF_RDY = 1 << 29

ON_START = [0x05, 0x05, 0x05, 0x06, 0x05]
ON_END = [0x88] * 5 + [0x83, 0x80, 0x24, 0x2A0, 0x2A2]
ON = {CHIP_CAV: ON_START + ON_END + [0x2A0],
      CHIP_CBV: ON_START + [0x106D] + ON_END,
      CHIP_CCV: ON_START + [0x106D] + ON_END}
OFF_START = [0x2F0, 0x2F1, 0x06, 0x02, 0x82]
OFF = {CHIP_CAV: OFF_START + [0x05, 0x07],
       CHIP_CBV: OFF_START + [0x106D, 0x05, 0x07],
       CHIP_CCV: OFF_START + [0x106D, 0x05, 0x07, 0x05]}


class Card:
    """Register model: the power bits the sequences poll, the EFUSE behind R_AX_EFUSE_CTRL and the reset bits
    that clear themselves."""

    def __init__(self, cv=CHIP_CCV, mac_on=False, efuse=(0xFF, 0xFF)):
        self.regs = {0x06: 0x02, 0xF1: cv << 4, 0x3F1: int(mac_on)}
        if cv == CHIP_CAV:
            self.regs |= dict(zip(range(0x2D0, 0x2D4), (0xDEADBEEF).to_bytes(4, "little")))
        self.efuse = dict(zip((0x5EC, 0x5ED), efuse))
        self.efuse_not_ready_dumps = 0
        self.power_on_stuck = False
        self.self_clearing = {ADDR_CAM_CTRL + 1: 0x01, RESPBA_CAM_CTRL: 0x03}     # ADDR_CAM_CLR, BACAM_RST
        self.writes = []
        self.dev = MagicMock(speed=3)
        self.dev.ctrl_transfer.side_effect = self._ctrl_transfer
        self.driver = RTL8852AUDriver.from_usb_device(self.dev, SUPPORTED_IDS[0])

    def _ctrl_transfer(self, reqtype, request, value, index, data, timeout):
        addr = value | index << 16
        if reqtype == READ:
            return bytes(self.regs.get(addr + i, 0) for i in range(data))
        self.writes.append((addr, data))
        self.regs |= {addr + i: byte for i, byte in enumerate(data)}
        for reg, bits in self.self_clearing.items():
            self.regs[reg] = self.regs.get(reg, 0) & ~bits
        if addr == 0x05:
            if data[0] & 0x02:                              # APFM_OFFMAC: the MAC powers off, the bit clears
                self.regs[0x3F1] = 0
            self.regs[0x05] &= ~0x03 | self.power_on_stuck  # APFN_ONMAC clears once the MAC is on
        elif addr == EFUSE_CTRL:
            efuse_ctl = int.from_bytes(data, "little")
            if self.efuse_not_ready_dumps:
                self.efuse_not_ready_dumps -= 1
            else:
                efuse_ctl |= EF_RDY | self.efuse.get(efuse_ctl >> 16 & 0x7FF, 0xFF)
            self.regs |= dict(zip(range(EFUSE_CTRL, EFUSE_CTRL + 4), efuse_ctl.to_bytes(4, "little")))
        return len(data)

    def byte_writes(self):
        return [addr for addr, data in self.writes if len(data) == 1]


@pytest.fixture(autouse=True)
def _clock(monkeypatch):
    """A clock that moves 10 ms per look, so polls time out without waiting."""
    now = iter(range(10**9))
    monkeypatch.setattr(time, "perf_counter", lambda: next(now) / 100)
    monkeypatch.setattr(time, "sleep", lambda seconds: None)


@pytest.fixture(autouse=True)
def _power_on_only(monkeypatch):
    monkeypatch.setattr(driver_module, "rtw89_fw_recognize", lambda rtwdev: 0)
    monkeypatch.setattr(driver_module, "rtw89_chip_efuse_info_setup", lambda rtwdev: 0)
    monkeypatch.setattr(driver_module, "rtw89_fw_recognize_elements", lambda rtwdev: 0)
    monkeypatch.setattr(driver_module, "rtw89_core_setup_rfe_parms", lambda rtwdev: None)
    monkeypatch.setattr(driver_module, "rtw89_mac_pwr_off", lambda rtwdev: None)
    monkeypatch.setattr(driver_module, "rtw89_core_register", lambda rtwdev: None)


@pytest.mark.parametrize("cv", [CHIP_CAV, CHIP_CBV, CHIP_CCV])
async def test_a_card_that_is_off_runs_the_power_on_entries_of_its_cut(cv):
    card = Card(cv)
    await card.driver._bringup()
    assert card.byte_writes() == ON[cv] + [SCOREBOARD_3]
    assert card.writes[-1] == (SCOREBOARD_3, b"\x81")
    assert card.driver.rtwdev.flags == {RTW89_FLAG_POWERON, RTW89_FLAG_DMAC_FUNC, RTW89_FLAG_CMAC0_FUNC,
                                        RTW89_FLAG_PROBE_DONE}


@pytest.mark.parametrize("cv", [CHIP_CAV, CHIP_CBV, CHIP_CCV])
async def test_a_card_left_on_is_switched_off_and_on(cv):
    card = Card(cv, mac_on=True)
    await card.driver._bringup()
    assert card.byte_writes() == OFF[cv] + [SCOREBOARD_3] + ON[cv] + [SCOREBOARD_3]
    assert [data for addr, data in card.writes if addr == SCOREBOARD_3] == [b"\x80", b"\x81"]


async def test_a_power_poll_timeout_retries_once_then_fails():
    card = Card()
    card.power_on_stuck = True
    with pytest.raises(BringUpError, match="failed to power on: EBUSY"):
        await card.driver._bringup()
    assert card.byte_writes() == ON_START + OFF[CHIP_CCV] + [SCOREBOARD_3] + ON_START
    assert card.driver.rtwdev.flags == set()


async def test_the_efuse_bank_is_switched_to_wifi():
    card = Card()
    card.regs |= {EFUSE_CTRL_1: 0x31, EFUSE_CTRL_1 + 1: 0x61}   # CELL_SEL = 1, the BT bank
    await card.driver._bringup()
    assert (EFUSE_CTRL_1, b"\x31\x60\x00\x00") in card.writes


async def test_an_efuse_byte_that_never_gets_ready_restarts_the_dump():
    card = Card(efuse=(0xFF, 0x8F))
    card.efuse_not_ready_dumps = 4
    await card.driver._bringup()
    assert [data[2:] for addr, data in card.writes if addr == EFUSE_CTRL] == [b"\xec\x05"] * 5 + [b"\xed\x05"]
    assert card.driver.rtwdev.fw.sec.secure_boot


async def test_an_unreadable_efuse_does_not_stop_the_power_on():
    card = Card(efuse=(0xFF, 0x7F))
    card.efuse_not_ready_dumps = 5
    await card.driver._bringup()
    assert len([addr for addr, _ in card.writes if addr == EFUSE_CTRL]) == 5
    assert card.driver.rtwdev.fw.sec == rtw89_fw_secure()
    assert card.writes[-1] == (SCOREBOARD_3, b"\x81")


@pytest.mark.parametrize("efuse, sec", [
    ((0xFF, 0xFF), rtw89_fw_secure()),
    # externalPN 0, customer 0, serialNum 0: key 0. cust_idx = 0x1F - (0xF | 1 << 4), key_num = 0xF - 0xF.
    ((0xFF, 0x7F), rtw89_fw_secure(True, True, True, mss_dev_type=0xF)),
    # customer 1, serialNum 1: key 1.
    ((0xFF, 0x6E), rtw89_fw_secure(True, True, True, mss_dev_type=0xF, mss_key_num=1, mss_idx=1)),
    ((0x2C, 0x35), rtw89_fw_secure(True, True, False, mss_dev_type=0, mss_cust_idx=0x1D, mss_key_num=0xA)),
    ((0xFA, 0x7F), rtw89_fw_secure(True, True, False, mss_dev_type=1)),
    ((0xF9, 0x7F), rtw89_fw_secure(True, True, False, mss_dev_type=2)),
    ((0xF6, 0x7F), rtw89_fw_secure(True, True, False, mss_dev_type=3)),
    ((0xF0, 0x7F), rtw89_fw_secure(False, False, False, mss_dev_type=0xFF)),
])
async def test_secure_boot_state_from_the_efuse_bytes(efuse, sec):
    card = Card(efuse=efuse)
    await card.driver._bringup()
    assert card.driver.rtwdev.fw.sec == sec
