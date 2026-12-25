import errno
import threading
import time
from unittest.mock import MagicMock

import pytest
import usb.core
import usb.util

from wifit3.chips.mt76x2u.mcu import McuChannel
from wifit3.chips.mt76x2u.transport import MT76x2UTransport
from wifit3.errors import is_device_gone


def test_vendor_request_retries_a_failed_transfer():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = [usb.core.USBError("pipe", errno=errno.EPIPE), bytes([1, 0, 0, 0])]
    assert MT76x2UTransport(dev).read32(0x1000) == 1
    assert dev.ctrl_transfer.call_count == 2


def test_a_failed_read_returns_all_ones_and_carries_on():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("pipe", errno=errno.EPIPE)
    transport = MT76x2UTransport(dev)
    assert transport.read32(0x1000) == 0xFFFFFFFF
    assert dev.ctrl_transfer.call_count == 10
    assert transport.removed is False


def test_a_failed_write_carries_on():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("pipe", errno=errno.EPIPE)
    MT76x2UTransport(dev).write32(0x1000, 1)


def test_enodev_marks_the_device_removed_and_later_ops_skip_usb():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("no device", errno=errno.ENODEV)
    transport = MT76x2UTransport(dev)
    with pytest.raises(usb.core.USBError):
        transport.write32(0x1000, 1)
    dev.ctrl_transfer.reset_mock()
    with pytest.raises(usb.core.USBError) as excinfo:
        transport.read32(0x1000)
    assert is_device_gone(excinfo.value)
    dev.ctrl_transfer.assert_not_called()
    with pytest.raises(usb.core.USBError):
        transport.write_bulk(0x04, bytes(8))
    dev.write.assert_not_called()


def test_eproto_marks_the_device_removed_without_a_retry():
    # usb.c:36-38: -EPROTO (libusb EIO) sets MT76_REMOVED and returns, no retry
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("io", errno=errno.EIO)
    transport = MT76x2UTransport(dev)
    with pytest.raises(usb.core.USBError):
        transport.read32(0x1000)
    assert dev.ctrl_transfer.call_count == 1
    assert transport.removed is True


def _copy_transport(data_len: int) -> tuple[MagicMock, MT76x2UTransport]:
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = lambda **kw: len(kw["data_or_wLength"])
    transport = MT76x2UTransport(dev)
    transport.data_len = data_len
    return dev, transport


def _ctrl_calls(dev: MagicMock) -> list[tuple]:
    return [(c.kwargs["bmRequestType"], c.kwargs["bRequest"], c.kwargs["wValue"],
             c.kwargs["wIndex"], bytes(c.kwargs["data_or_wLength"]))
            for c in dev.ctrl_transfer.call_args_list]


def test_mt76u_copy_sends_one_multi_write_per_data_len_batch():
    # usb.c:158-188: len rounded up to 4, MULTI_WRITE wValue 0 / wIndex offset + i per data_len batch
    dev, transport = _copy_transport(32)
    data = bytes(range(70))
    transport.mt76u_copy(0xAC00, data)
    padded = data + bytes(2)
    assert _ctrl_calls(dev) == [
        (0x40, 0x06, 0, 0xAC00, padded[0:32]),
        (0x40, 0x06, 0, 0xAC20, padded[32:64]),
        (0x40, 0x06, 0, 0xAC40, padded[64:72]),
    ]


def test_mt76u_copy_stops_at_the_first_failed_batch():
    dev, transport = _copy_transport(32)
    dev.ctrl_transfer.side_effect = usb.core.USBError("pipe", errno=errno.EPIPE)
    transport.mt76u_copy(0xAC00, bytes(64))
    assert {c.kwargs["wIndex"] for c in dev.ctrl_transfer.call_args_list} == {0xAC00}


async def test_an_unplug_during_an_mcu_command_raises_instead_of_failing_the_tune():
    dev = MagicMock()
    dev.write.side_effect = usb.core.USBError("no device", errno=errno.ENODEV)
    transport = MT76x2UTransport(dev)
    transport.out_ep = [0x08, 0x04, 0x05, 0x06, 0x07, 0x09]
    with pytest.raises(usb.core.USBError) as excinfo:
        await McuChannel(transport).send(1, bytes(4))
    assert is_device_gone(excinfo.value)


def _mcu_transport(responses) -> tuple[MagicMock, MT76x2UTransport]:
    dev = MagicMock()
    dev.write.side_effect = lambda ep, data, timeout: len(data)
    dev.read.side_effect = responses
    transport = MT76x2UTransport(dev)
    transport.in_ep = [0x84, 0x85]
    transport.out_ep = [0x08, 0x04, 0x05, 0x06, 0x07, 0x09]
    return dev, transport


def _rxfce(seq: int, evt: int) -> bytes:
    return ((evt << 20) | (seq << 16)).to_bytes(4, "little") + bytes(4)


async def test_mcu_wait_resp_returns_success_after_five_non_matching_reads():
    # mt76x02_usb_mcu.c:44-66: ret is 0 after the last successful read
    dev, transport = _mcu_transport([_rxfce(seq=2, evt=0)] * 5)
    assert await McuChannel(transport).send(1, bytes(4), wait_resp=True)
    assert dev.read.call_count == 5


async def test_mcu_wait_resp_fails_after_five_timeouts():
    timeout = usb.core.USBTimeoutError("timeout", errno=errno.ETIMEDOUT)
    dev, transport = _mcu_transport([timeout] * 5)
    assert not await McuChannel(transport).send(1, bytes(4), wait_resp=True)
    assert dev.read.call_count == 5
    assert all(c.kwargs["timeout"] == 300 for c in dev.read.call_args_list)


async def test_mcu_wait_resp_aborts_on_a_non_timeout_error():
    dev, transport = _mcu_transport([usb.core.USBError("pipe", errno=errno.EPIPE), _rxfce(seq=1, evt=0)])
    assert not await McuChannel(transport).send(1, bytes(4), wait_resp=True)
    assert dev.read.call_count == 1


async def test_mcu_wait_resp_keeps_reading_past_a_matching_seq_with_another_evt():
    dev, transport = _mcu_transport([_rxfce(seq=1, evt=1), _rxfce(seq=1, evt=0)])
    assert await McuChannel(transport).send(1, bytes(4), wait_resp=True)
    assert dev.read.call_count == 2


async def test_mcu_send_on_a_removed_device_skips_the_send_and_succeeds():
    dev, transport = _mcu_transport([])
    transport.removed = True
    assert await McuChannel(transport).send(1, bytes(4), wait_resp=True)
    dev.write.assert_not_called()
    dev.read.assert_not_called()


def _endpoint(address: int, attributes: int = 0x02) -> MagicMock:
    return MagicMock(bEndpointAddress=address, bmAttributes=attributes)


def test_set_endpoints_assigns_bulk_endpoints_in_descriptor_order():
    dev = MagicMock(bMaxPacketSize0=9, speed=usb.util.SPEED_SUPER)
    dev.get_active_configuration.return_value = {(0, 0): [
        _endpoint(0x81), _endpoint(0x83, attributes=0x03), _endpoint(0x82),
        _endpoint(0x01), _endpoint(0x02), _endpoint(0x03), _endpoint(0x04), _endpoint(0x05),
        _endpoint(0x06), _endpoint(0x07),
    ]}
    transport = MT76x2UTransport(dev)
    transport.set_endpoints()
    assert transport.in_ep == [0x81, 0x82]
    assert transport.out_ep == [0x01, 0x02, 0x03, 0x04, 0x05, 0x06]
    assert transport.data_len == 512


def test_set_endpoints_data_len_is_ep0_maxpacket_at_least_32():
    # usb.c:1083-1085
    dev = MagicMock(bMaxPacketSize0=8, speed=usb.util.SPEED_FULL)
    dev.get_active_configuration.return_value = {(0, 0): [_endpoint(0x81)]}
    transport = MT76x2UTransport(dev)
    with pytest.raises(RuntimeError):
        transport.set_endpoints()
    assert transport.data_len == 32


def test_set_endpoints_rejects_too_few_bulk_endpoints():
    dev = MagicMock(bMaxPacketSize0=64, speed=usb.util.SPEED_HIGH)
    dev.get_active_configuration.return_value = {(0, 0): [_endpoint(0x81), _endpoint(0x02)]}
    with pytest.raises(RuntimeError):
        MT76x2UTransport(dev).set_endpoints()


def test_rmw32_holds_usb_ctrl_mtx_against_a_write32_from_another_thread():
    # mt76u_rmw reads and writes under one usb_ctrl_mtx hold (usb.c:150-153)
    transfers = []
    rmw_read_started = threading.Event()

    def ctrl_transfer(bmRequestType, bRequest, wValue, wIndex, data_or_wLength, timeout):
        if bmRequestType == 0xC0:
            transfers.append(("read", wIndex))
            rmw_read_started.set()
            time.sleep(0.05)
            return bytes([0xAB, 0, 0, 0])
        transfers.append(("write", wIndex, bytes(data_or_wLength)))
        return len(data_or_wLength)

    dev = MagicMock()
    dev.ctrl_transfer = ctrl_transfer
    transport = MT76x2UTransport(dev)

    def write_from_other_thread():
        rmw_read_started.wait()
        transport.write32(0x2000, 1)

    other = threading.Thread(target=write_from_other_thread)
    other.start()
    transport.rmw32(0x1000, 0x0F, 0x01)
    other.join()
    assert transfers == [
        ("read", 0x1000),
        ("write", 0x1000, bytes([0xA1, 0, 0, 0])),
        ("write", 0x2000, bytes([1, 0, 0, 0])),
    ]
