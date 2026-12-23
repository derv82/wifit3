"""rtl8852au probe paths the captures don't reach: register I/O failures (usb.c:20-111), endpoint checks
(usb.c:1017-1075), the USB 3 mode switch (usb.c:1116-1194) and the 8852A cut fixup (core.c:7207-7215)."""
import errno
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import usb.core
import usb.util

from wifit3.chips.rtl8852au import SUPPORTED_IDS, driver as driver_module
from wifit3.chips.rtl8852au.constants import (
    CHIP_CAV, CHIP_CBV, CHIP_CCV, RTW89_HCI_DLE_TYPE_USB2, RTW89_HCI_DLE_TYPE_USB3,
)
from wifit3.chips.rtl8852au.driver import RTL8852AUDriver
from wifit3.errors import BringUpError

EIO = usb.core.USBError("Input/Output Error", errno=errno.EIO)
ENODEV = usb.core.USBError("No such device", errno=errno.ENODEV)
READ, WRITE = 0xC0, 0x40
SYS_CFG1, PAD_CTRL2, GPIO0_7_FUNC_SEL, CK_EN = 0x00F0, 0x00C4, 0x02D0, 0xC004
CUT_C = (0x2000).to_bytes(4, "little")
DEAD = (0xDEADBEEF).to_bytes(4, "little")


class Interface(list):
    bInterfaceClass = bInterfaceSubClass = bInterfaceProtocol = 0xFF
    bInterfaceNumber = 0

    @property
    def bNumEndpoints(self):
        return len(self)


def _device(ctrl_transfer, speed=usb.util.SPEED_HIGH, address=5, endpoints=(0x84, 5, 6, 7, 9, 10, 11, 12)):
    dev = MagicMock(bus=1, address=address, speed=speed)
    dev.ctrl_transfer.side_effect = ctrl_transfer
    dev.is_kernel_driver_active.return_value = False
    dev.get_active_configuration.return_value = [Interface(
        SimpleNamespace(bEndpointAddress=ep, bmAttributes=usb.util.ENDPOINT_TYPE_BULK, wMaxPacketSize=512)
        for ep in endpoints)]
    return dev


def _driver(dev) -> RTL8852AUDriver:
    return RTL8852AUDriver.from_usb_device(dev, SUPPORTED_IDS[0])


def _requests(dev) -> list[tuple]:
    """(bmRequestType, register, length or data) of every vendor request."""
    return [(c.args[0], c.args[2] | c.args[3] << 16, c.args[4]) for c in dev.ctrl_transfer.call_args_list]


@pytest.fixture(autouse=True)
def _no_usb(monkeypatch):
    monkeypatch.setattr(usb.util, "claim_interface", lambda dev, intf: None)
    monkeypatch.setattr(usb.util, "dispose_resources", lambda dev: None)
    monkeypatch.setattr(driver_module.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(driver_module, "rtw89_mac_pwr_on", lambda rtwdev: 0)
    monkeypatch.setattr(driver_module, "rtw89_fw_recognize", lambda rtwdev: 0)
    monkeypatch.setattr(driver_module, "rtw89_chip_efuse_info_setup", lambda rtwdev: 0)
    monkeypatch.setattr(driver_module, "rtw89_fw_recognize_elements", lambda rtwdev: 0)
    monkeypatch.setattr(driver_module, "rtw89_core_setup_rfe_parms", lambda rtwdev: None)
    monkeypatch.setattr(driver_module, "rtw89_mac_pwr_off", lambda rtwdev: None)
    monkeypatch.setattr(driver_module, "rtw89_core_register", lambda rtwdev: None)


async def test_a_failed_read_warns_and_is_retried(caplog):
    driver = _driver(_device([EIO, CUT_C]))
    await driver._bringup()
    assert driver.rtwdev.hal.cv == CHIP_CCV
    assert _requests(driver.dev) == [(READ, SYS_CFG1, 4)] * 2
    assert "usb read32 0xf0 fail ret=-5 value=0x0 attempt=0" in caplog.text
    assert driver.rtwdev.continual_io_error == 0


async def test_a_short_read_is_retried():
    driver = _driver(_device([b"\x00\x10", CUT_C]))
    await driver._bringup()
    assert driver.rtwdev.hal.cv == CHIP_CCV


async def test_five_failures_in_a_row_mark_the_device_unplugged():
    driver = _driver(_device(EIO))
    with pytest.raises(usb.core.USBError) as e:
        await driver._bringup()
    assert e.value.errno == errno.ENODEV
    assert driver.dev.ctrl_transfer.call_count == 5
    with pytest.raises(usb.core.USBError):
        driver.rtwdev.write32(SYS_CFG1, 0)
    assert driver.dev.ctrl_transfer.call_count == 5


async def test_enodev_is_not_retried():
    driver = _driver(_device(ENODEV))
    with pytest.raises(usb.core.USBError) as e:
        await driver._bringup()
    assert e.value.errno == errno.ENODEV
    assert driver.dev.ctrl_transfer.call_count == 1


def test_a_dead_cmac_read_enables_the_clock_and_rereads_the_aligned_word():
    driver = _driver(_device([DEAD, 4, bytes([0x11, 0x22, 0x33, 0x44])]))
    assert driver.rtwdev.read8(0xCE22) == 0x33
    assert _requests(driver.dev) == [(READ, 0xCE20, 4), (WRITE, CK_EN, b"\xff" * 4), (READ, 0xCE20, 4)]


def test_a_cmac_read_that_stays_dead_gives_up_after_ten_clock_enables():
    driver = _driver(_device(lambda reqtype, *_: DEAD if reqtype == READ else 4))
    assert driver.rtwdev.read16(0xCE22) == 0xDEAD
    assert [r[0] for r in _requests(driver.dev)] == [READ, WRITE] * 10 + [READ]


@pytest.mark.parametrize("cut", [CHIP_CAV, CHIP_CBV])
@pytest.mark.parametrize("func_sel, cv", [(DEAD, CHIP_CAV), (bytes(4), CHIP_CBV)])
async def test_cuts_up_to_b_are_told_apart_by_the_gpio_register(cut, func_sel, cv):
    driver = _driver(_device([(cut << 12).to_bytes(4, "little"), func_sel]))
    await driver._bringup()
    assert driver.rtwdev.hal.cv == cv
    assert _requests(driver.dev)[1:] == [(READ, GPIO0_7_FUNC_SEL, 4)]


@pytest.mark.parametrize("endpoints, error", [
    ((0x84, 5, 6, 7, 8, 9, 10, 11, 12, 13), "found 10 endpoints, expected 9 max"),
    ((0x81, 0x82, 0x83, 5), "found more than 2 bulk in endpoint"),
    ((0x84, 5, 6, 7, 8, 9, 10, 11, 12), "found more than 7 bulk out endpoints"),
    ((5, 6), "no bulk in endpoints found"),
    ((0x84,), "no bulk out endpoints found"),
    ((0x84, 5, 6, 7, 9, 10, 11), "found 6 bulk out endpoints, expected 7"),
])
async def test_connect_fails_on_unexpected_endpoints(endpoints, error):
    driver = _driver(_device([], endpoints=endpoints))
    with pytest.raises(BringUpError, match=error):
        await driver.connect()
    driver.dev.ctrl_transfer.assert_not_called()


async def test_connect_keeps_the_bulk_endpoints_in_descriptor_order():
    driver = _driver(_device([CUT_C]))
    await driver.connect()
    assert driver.rtwdev.in_pipe == [0x84]
    assert driver.rtwdev.out_pipe == [5, 6, 7, 9, 10, 11, 12]


async def test_the_mode_switch_reacquires_the_card_at_superspeed(monkeypatch):
    # MATCH_CNT, FORCE_U3_CK, USB2_FORCE, USB3_FORCE, USB3_USB2_TRANSITION and SW_MODE start set.
    pad_ctrl2 = (0x80FC0100).to_bytes(4, "little")
    old = _device([pad_ctrl2, ENODEV])
    other_card = _device([], address=9)
    new = _device([CUT_C], speed=usb.util.SPEED_SUPER, address=6)
    found = iter([[old, other_card], [other_card], [other_card, new]])
    monkeypatch.setattr(driver_module, "usb_backend", lambda: SimpleNamespace(find_all=lambda *_: next(found)))
    driver = _driver(old)
    driver.switch_usb_mode = True
    await driver.connect()
    assert _requests(old) == [(READ, PAD_CTRL2, 4), (WRITE, PAD_CTRL2, (0x800B0F00).to_bytes(4, "little"))]
    assert driver.dev is new
    assert _requests(new) == [(READ, SYS_CFG1, 4)]
    assert driver.rtwdev.hci.dle_type == RTW89_HCI_DLE_TYPE_USB3
    other_card.ctrl_transfer.assert_not_called()


async def test_no_second_mode_switch_on_a_usb2_port(monkeypatch):
    dev = _device([(0x0F00).to_bytes(4, "little"), CUT_C])
    monkeypatch.setattr(driver_module, "usb_backend", lambda: SimpleNamespace(find_all=lambda *_: [dev]))
    driver = _driver(dev)
    driver.switch_usb_mode = True
    await driver.connect()
    assert _requests(dev) == [(READ, PAD_CTRL2, 4), (READ, SYS_CFG1, 4)]
    assert driver.rtwdev.hci.dle_type == RTW89_HCI_DLE_TYPE_USB2


async def test_a_failed_mode_switch_write_is_tried_once_and_bring_up_goes_on_at_usb2(monkeypatch):
    dev = _device([bytes(4)] + [EIO] * 5 + [CUT_C])
    monkeypatch.setattr(driver_module, "usb_backend", lambda: SimpleNamespace(find_all=lambda *_: [dev]))
    driver = _driver(dev)
    driver.switch_usb_mode = True
    await driver.connect()
    assert [r[:2] for r in _requests(dev)] == (
        [(READ, PAD_CTRL2)] + [(WRITE, PAD_CTRL2)] * 5 + [(READ, SYS_CFG1)])
    assert driver.rtwdev.hal.cv == CHIP_CCV
    assert driver.rtwdev.hci.dle_type == RTW89_HCI_DLE_TYPE_USB2
