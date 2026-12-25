"""mt76x0u close: no mt76x0u_stop / cleanup chip writes; cal_work, mac_work, TX and tune threads finish
before the handle is disposed (mt76x0/usb.c:80-100, usb.c:994, :1038)."""
import asyncio
import errno
import struct
import threading
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import usb.core

import wifit3.chips.mt76x0u.driver as driver_mod
from wifit3.chips.mt76x0u import SUPPORTED_IDS
from wifit3.chips.mt76x0u import rx as rx_mod
from wifit3.chips.mt76x0u.constants import (
    MT_ASIC_VERSION,
    MT_CMB_CTRL,
    MT_CMB_CTRL_PLL_LD,
    MT_CMB_CTRL_XTAL_RDY,
    MT_EFUSE_CTRL,
    MT_EFUSE_CTRL_SEL,
    MT_MAC_CSR0,
    MT_MCU_COM_REG0,
    MT_VEND_DEV_MODE,
    MT_VEND_MULTI_WRITE,
    MT_WLAN_FUN_CTRL,
    MT_WLAN_FUN_CTRL_WLAN_CLK_EN,
    MT_WLAN_FUN_CTRL_WLAN_EN,
)
from wifit3.chips.mt76x0u.driver import MT76x0UDriver


def _usb_device(monkeypatch, regs: dict[int, int]) -> tuple[MagicMock, list]:
    events = []

    def ctrl_transfer(bmRequestType, bRequest, wValue, wIndex, data_or_wLength, timeout):
        addr = wValue << 16 | wIndex
        events.append(("ctrl", bRequest, addr))
        if bmRequestType & 0x80:
            return struct.pack("<I", regs.get(addr, 0))
        if bRequest == MT_VEND_MULTI_WRITE and len(data_or_wLength) == 4:
            regs[addr] = struct.unpack("<I", bytes(data_or_wLength))[0]
        return len(data_or_wLength) if data_or_wLength else 0

    dev = MagicMock()
    dev.ctrl_transfer.side_effect = ctrl_transfer
    monkeypatch.setattr(driver_mod.usb.util, "dispose_resources", lambda _dev: events.append("dispose"))
    return dev, events


def _driver(dev, efuse_full) -> MT76x0UDriver:
    d = MT76x0UDriver(dev, SUPPORTED_IDS[0])
    d.transport.out_ep = [0x08, 0x04, 0x05, 0x06, 0x07, 0x09]
    d.current_channel = 6
    d.efuse_full = efuse_full
    return d


class _IdleRxDrainer:
    def __init__(self, *_a, **_kw):
        pass

    async def start(self) -> None:
        pass

    async def stop(self) -> None:
        pass


async def test_connect_close_connect_on_a_warm_chip_skips_the_upload_and_close_writes_nothing(monkeypatch, efuse_full):
    regs = {MT_MCU_COM_REG0: 1, MT_WLAN_FUN_CTRL: MT_WLAN_FUN_CTRL_WLAN_EN | MT_WLAN_FUN_CTRL_WLAN_CLK_EN,
            MT_MAC_CSR0: 0x76502000, MT_ASIC_VERSION: 0x76500044, MT_EFUSE_CTRL: MT_EFUSE_CTRL_SEL,
            MT_CMB_CTRL: MT_CMB_CTRL_XTAL_RDY | MT_CMB_CTRL_PLL_LD}
    dev, events = _usb_device(monkeypatch, regs)
    monkeypatch.setattr(rx_mod, "RxDrainer", _IdleRxDrainer)
    monkeypatch.setattr(driver_mod, "set_channel_20mhz", lambda *_a, **_kw: None)
    drivers = []
    for _ in range(2):
        d = MT76x0UDriver(dev, SUPPORTED_IDS[0])
        d._connect_reset_claim = lambda: None
        d._connect_init_mac = d._connect_clear_tables = d._connect_init_phy = lambda: True
        d.efuse_full = efuse_full
        assert await d.connect()
        assert d.is_warm
        closing_from = len(events)
        await d.close()
        assert events[closing_from:] == ["dispose"]
        drivers.append(d)
    assert not [e for e in events if e != "dispose" and e[1] == MT_VEND_DEV_MODE]
    dev.write.assert_not_called()
    with pytest.raises(usb.core.USBError) as excinfo:
        drivers[0].transport.read32(MT_MCU_COM_REG0)
    assert excinfo.value.errno == errno.ENODEV


async def test_close_waits_for_a_tune_in_flight_and_the_tune_sends_nothing_after_it(monkeypatch, efuse_full):
    dev, events = _usb_device(monkeypatch, {})
    tune_started = threading.Event()
    tune_release = threading.Event()

    def blocking_tune(*_a, **_kw):
        tune_started.set()
        tune_release.wait(2)
        events.append("tune end")

    monkeypatch.setattr(driver_mod, "set_channel_20mhz", blocking_tune)
    d = _driver(dev, efuse_full)
    tune = asyncio.create_task(d.set_channel(1))
    assert await asyncio.to_thread(tune_started.wait, 2)
    events.clear()
    closing = asyncio.create_task(d.close())
    await asyncio.sleep(0.05)
    assert events == []
    tune_release.set()
    with pytest.raises(usb.core.USBError):
        await tune
    await closing
    assert events == ["tune end", "dispose"]


async def test_close_waits_for_an_inject_in_flight_and_its_tx_status_pass_reads_nothing(monkeypatch, efuse_full):
    dev, events = _usb_device(monkeypatch, {})
    tx_started = threading.Event()
    tx_release = threading.Event()

    def blocking_write(_ep, data, timeout):
        tx_started.set()
        tx_release.wait(2)
        events.append("tx end")
        return len(data)

    dev.write.side_effect = blocking_write
    d = _driver(dev, efuse_full)
    tx = asyncio.create_task(d.inject_frame(bytes([0xC0, 0, 0, 0, 0x01]) + bytes(21)))
    assert await asyncio.to_thread(tx_started.wait, 2)
    closing = asyncio.create_task(d.close())
    await asyncio.sleep(0.05)
    assert events == []
    tx_release.set()
    await tx
    await closing
    assert events == ["tx end", "dispose"]


@pytest.mark.parametrize("work", ["cal_work", "mac_work"])
async def test_close_waits_for_a_cal_or_mac_work_tick_in_its_thread(monkeypatch, work, efuse_full):
    dev, events = _usb_device(monkeypatch, {})
    tick_started = threading.Event()
    tick_release = threading.Event()

    def blocking_tick(transport, *_a):
        tick_started.set()
        tick_release.wait(2)
        events.append("tick end")
        transport.read32(MT_MCU_COM_REG0)

    monkeypatch.setattr(driver_mod, "MT_CALIBRATE_INTERVAL_S", 0)
    monkeypatch.setattr(driver_mod, "MT_MAC_WORK_INTERVAL_S", 0)
    d = _driver(dev, efuse_full)
    if work == "cal_work":
        monkeypatch.setattr(driver_mod, "mt76x0_phy_update_channel_gain", blocking_tick)
        d.efuse_full = SimpleNamespace(nic_conf_1=0, temp_offset=0)
        d._cal_task = asyncio.create_task(d._periodic_calibrate())
    else:
        monkeypatch.setattr(driver_mod, "mt76x02_mac_work", blocking_tick)
        d._mac_work_task = asyncio.create_task(d._periodic_mac_work())
    assert await asyncio.to_thread(tick_started.wait, 2)
    closing = asyncio.create_task(d.close())
    await asyncio.sleep(0.05)
    assert events == []
    tick_release.set()
    await closing
    assert events == ["tick end", "dispose"]
    assert d._cal_task is None and d._mac_work_task is None
