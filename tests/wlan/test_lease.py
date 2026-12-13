"""Unit tests for the interface Lease: config on enter, restore on exit."""
import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import usb.core

from wifit3.chips.driver import FakeMacSupport
from wifit3.dot11 import mac_to_str
from wifit3.wlan.lease import Lease


class FakeIface:
    def __init__(self, channel=1, active_monitor_mac="02:aa:bb:cc:dd:ee", mac_address=None,
                 fake_mac_support=FakeMacSupport.SPOOFABLE):
        self.driver = SimpleNamespace(FAKE_MAC=fake_mac_support)
        self.current_channel = channel
        self._active_monitor_mac = active_monitor_mac
        self.mac_address = mac_address
        self.calls = []

    async def set_channel(self, ch, scan=False):
        self.current_channel = ch
        self.calls.append(("set_channel", ch))
        return True

    async def set_fake_mac(self, mac=None, bssid=None):
        self.calls.append(("set_fake_mac", mac, bssid))
        return mac or self._active_monitor_mac

    async def clear_fake_mac(self):
        self.calls.append(("clear_fake_mac",))

    async def enable_rx_acks(self):
        self.calls.append(("enable_rx_acks",))

    async def disable_rx_acks(self):
        self.calls.append(("disable_rx_acks",))


class FakeArray:
    def __init__(self):
        self.own = set()
        self.leased = set()

    def mark_leased(self, iface):
        if iface in self.leased:
            raise RuntimeError("already leased")
        self.leased.add(iface)

    def unmark_leased(self, iface):
        self.leased.discard(iface)

    def register_own_mac(self, mac):
        mac_str = mac_to_str(mac) if isinstance(mac, bytes) else mac.lower()
        self.own.add(mac_str)
        return mac_str

    def unregister_own_mac(self, mac):
        self.own.discard(mac.lower())


async def test_lease_enters_active_monitor_and_restores():
    iface, arr = FakeIface(channel=1), FakeArray()
    async with Lease(arr, iface, channel=6,
                     bssid=bytes.fromhex("aabbccddeeff"), enable_rx_acks=True) as got:
        assert got is iface
        assert iface.current_channel == 6
        assert "02:aa:bb:cc:dd:ee" in arr.own
        assert ("enable_rx_acks",) in iface.calls
    assert iface.current_channel == 1              # channel restored
    assert arr.own == set()                        # own MAC released
    assert ("clear_fake_mac",) in iface.calls
    assert ("disable_rx_acks",) in iface.calls


async def test_lease_without_active_monitor_never_touches_own():
    iface, arr = FakeIface(channel=6), FakeArray()
    async with Lease(arr, iface, channel=6, active_monitor=False) as got:
        assert got is iface
    assert arr.own == set()
    assert not any(c[0] == "set_fake_mac" for c in iface.calls)


async def test_lease_channel_only_restores_original():
    iface, arr = FakeIface(channel=3), FakeArray()
    async with Lease(arr, iface, channel=11, active_monitor=False):
        assert iface.current_channel == 11
    assert iface.current_channel == 3


async def test_lease_registers_the_cards_own_mac_when_active_monitor_fails():
    iface, arr = FakeIface(active_monitor_mac=None, mac_address="00:11:22:33:44:55"), FakeArray()
    lease = Lease(arr, iface)
    async with lease:
        assert arr.own == {"00:11:22:33:44:55"}
    assert arr.own == set()


async def test_lease_registers_a_random_mac_when_the_cards_own_mac_is_unknown():
    iface, arr = FakeIface(active_monitor_mac=None), FakeArray()
    lease = Lease(arr, iface)
    async with lease:
        assert lease.active_monitor_mac is not None
        assert arr.own == {mac_to_str(lease.active_monitor_mac)}   # still transmit from it, un-ACKed
    assert arr.own == set()


async def test_set_random_mac_replaces_the_mac_on_a_spoofable_device():
    iface, arr = FakeIface(), FakeArray()
    lease = Lease(arr, iface)
    async with lease:
        first = lease.active_monitor_mac
        second = await lease.set_random_mac()
        assert second != first
        assert arr.own == {mac_to_str(second)}               # old released, new registered
        assert lease.active_monitor_mac == second
    assert arr.own == set()                                  # released on exit


async def test_set_random_mac_does_nothing_on_a_fixed_mac_device():
    iface, arr = FakeIface(fake_mac_support=FakeMacSupport.FIXED_MAC), FakeArray()
    lease = Lease(arr, iface)
    async with lease:
        assert mac_to_str(await lease.set_random_mac()) == "02:aa:bb:cc:dd:ee"
        assert ("clear_fake_mac",) not in iface.calls
        assert arr.own == {"02:aa:bb:cc:dd:ee"}



async def test_lease_enters_active_monitor_as_the_given_mac():
    iface, arr = FakeIface(), FakeArray()
    async with Lease(arr, iface, fake_mac="02:11:22:33:44:55", bssid=bytes.fromhex("aabbccddeeff")):
        assert ("set_fake_mac", "02:11:22:33:44:55", bytes.fromhex("aabbccddeeff")) in iface.calls


async def test_lease_without_register_mac_leaves_own_empty():
    iface, arr = FakeIface(), FakeArray()
    lease = Lease(arr, iface, register_mac=False)
    async with lease:
        assert lease.active_monitor_mac == bytes.fromhex("02aabbccddee")
        assert arr.own == set()
    assert ("clear_fake_mac",) in iface.calls

class UnpluggedIface(FakeIface):
    """Every write after ``unplug()`` raises, as a pulled USB device does."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.name = "wlan0"
        self.unplugged = False

    def unplug(self):
        self.unplugged = True

    def _write(self, *call):
        if self.unplugged:
            raise usb.core.USBError("No such device", errno=19)
        self.calls.append(call)

    async def set_channel(self, ch, scan=False):
        self._write("set_channel", ch)
        self.current_channel = ch

    async def clear_fake_mac(self):
        self._write("clear_fake_mac")

    async def enable_rx_acks(self):
        self._write("enable_rx_acks")

    async def disable_rx_acks(self):
        self._write("disable_rx_acks")


async def test_lease_enter_failure_undoes_the_steps_that_ran():
    iface, arr = UnpluggedIface(channel=1), FakeArray()
    iface.enable_rx_acks = AsyncMock(side_effect=usb.core.USBError("Pipe error", errno=32))
    with pytest.raises(usb.core.USBError):
        async with Lease(arr, iface, channel=6, enable_rx_acks=True):
            pass
    assert ("clear_fake_mac",) in iface.calls
    assert arr.own == set()
    assert iface.current_channel == 1


async def test_lease_exit_on_an_unplugged_device_logs_and_releases_the_own_mac(caplog):
    iface, arr = UnpluggedIface(channel=1), FakeArray()
    async with Lease(arr, iface, channel=6, enable_rx_acks=True):
        iface.unplug()
    assert arr.own == set()
    assert len([r for r in caplog.records if r.levelname == "ERROR"]) == 3


async def test_lease_keeps_a_channel_someone_else_tuned_during_it():
    iface, arr = FakeIface(channel=9), FakeArray()
    async with Lease(arr, iface, channel=9, active_monitor=False):
        await iface.set_channel(1)                 # Focus followed the AP's channel switch
    assert iface.current_channel == 1


async def test_a_second_lease_on_a_leased_device_raises_and_leaves_it_alone():
    iface, arr = FakeIface(channel=1), FakeArray()
    async with Lease(arr, iface, channel=6):
        calls_before = list(iface.calls)
        with pytest.raises(RuntimeError):
            async with Lease(arr, iface, channel=11):
                pass
        assert iface.calls == calls_before and iface.current_channel == 6
    assert arr.leased == set()
    async with Lease(arr, iface, channel=11):        # free again after the first lease exits
        assert iface.current_channel == 11


async def test_cancel_during_exit_retune_still_frees_the_device():
    iface, arr = FakeIface(channel=1), FakeArray()
    lease = Lease(arr, iface, channel=6)
    await lease.acquire()

    async def cancelled_set_channel(ch, scan=False):
        raise asyncio.CancelledError

    iface.set_channel = cancelled_set_channel
    with pytest.raises(asyncio.CancelledError):
        await lease.release()
    assert arr.leased == set()
