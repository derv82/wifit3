"""WlanInterface is a pure radio now (channel/hop/inject + raw RX fan-out); the 802.11
picture lives in WlanSink (see test_sink.py). These cover the radio behaviors: disconnect latching,
and the hopper's device-gone guard."""
import asyncio

import pytest
import usb.core

from wifit3.errors import SetChannelError
from wifit3.wlan.interface import WlanInterface


def test_rx_callback_can_unregister_without_skipping_next_subscriber(mocker):
    iface = WlanInterface(driver_instance=mocker.MagicMock(), name="wlan0", description="t")
    seen = []

    def remove_self(pkt):
        seen.append(("first", pkt))
        iface.unregister_rx_callback(remove_self)

    iface.register_rx_callback(remove_self)
    iface.register_rx_callback(lambda pkt: seen.append(("second", pkt)))

    iface._fire_rx_callbacks("packet")

    assert seen == [("first", "packet"), ("second", "packet")]


def test_on_device_lost_latches_and_fans_once(mocker):
    """The disconnect sink fires subscribers exactly once (latched) and trips the hop flag."""
    iface = WlanInterface(driver_instance=mocker.MagicMock(), name="wlan0", description="t")
    iface._is_hopping = True
    seen = []
    iface.register_disconnect_callback(seen.append)

    first = usb.core.USBError("gone", errno=19)
    iface._on_device_lost(first)
    iface._on_device_lost(usb.core.USBError("again", errno=19))  # latched → ignored

    assert seen == [first]
    assert iface._device_lost is True
    assert iface._is_hopping is False


async def test_start_hopping_retargets_a_running_hopper(mocker):
    """Calling start_hopping again while hopping replaces the channel set, not a no-op. The array
    relies on this to re-spread coverage when a card is added or removed."""
    driver = mocker.MagicMock()
    tuned = []

    async def rec(channel, scan=False):
        tuned.append(channel)
        return True

    driver.set_channel = rec
    iface = WlanInterface(driver_instance=driver, name="wlan0", description="t")

    await iface.start_hopping(channels=[1], interval=0.01)
    for _ in range(100):
        if 1 in tuned:
            break
        await asyncio.sleep(0.01)

    await iface.start_hopping(channels=[6], interval=0.01)   # retarget while hopping
    tuned.clear()
    for _ in range(100):
        if 6 in tuned:
            break
        await asyncio.sleep(0.01)
    await iface.stop_hopping()

    assert 6 in tuned and 1 not in tuned   # now covering the new set, not the old


async def test_hopper_surfaces_device_gone_and_stops(mocker):
    """An unplug mid-hop: the hopper's tune raises device-gone, the guard routes it to the
    disconnect sink and stops hopping instead of killing the hop task with an unhandled raise."""
    driver = mocker.MagicMock()

    async def boom(channel, scan=False):
        raise usb.core.USBError("no dev", errno=19)   # LIBUSB_ERROR_NO_DEVICE

    driver.set_channel = boom
    iface = WlanInterface(driver_instance=driver, name="wlan0", description="t")
    seen = []
    iface.register_disconnect_callback(seen.append)

    await iface.start_hopping(channels=[1], interval=0.01)
    for _ in range(100):
        if seen:
            break
        await asyncio.sleep(0.01)

    assert len(seen) == 1 and isinstance(seen[0], usb.core.USBError)
    assert iface._is_hopping is False
    await iface.stop_hopping()


async def test_failed_tune_raises_and_clears_current_channel(mocker):
    driver = mocker.MagicMock()
    driver.set_channel = mocker.AsyncMock()
    iface = WlanInterface(driver_instance=driver, name="wlan0", description="t")
    await iface.set_channel(6)

    driver.set_channel.side_effect = SetChannelError("tune failed")
    with pytest.raises(SetChannelError):
        await iface.set_channel(11)

    assert iface.current_channel is None


@pytest.mark.parametrize("error", [SetChannelError("tune failed"),
                                   usb.core.USBTimeoutError("Operation timed out")])
async def test_hopper_keeps_hopping_after_a_failed_tune(mocker, caplog, error):
    driver = mocker.MagicMock()
    tuned = []

    async def fail_on_6(channel, scan=False):
        if channel == 6:
            raise error
        tuned.append(channel)

    driver.set_channel = fail_on_6
    iface = WlanInterface(driver_instance=driver, name="wlan0", description="t")

    await iface.start_hopping(channels=[1, 6, 11], interval=0.001)
    for _ in range(100):
        if 1 in tuned and 11 in tuned:
            break
        await asyncio.sleep(0.01)

    assert 1 in tuned and 11 in tuned
    assert iface._is_hopping is True
    assert "hop to channel 6 failed" in caplog.text
    await iface.stop_hopping()
