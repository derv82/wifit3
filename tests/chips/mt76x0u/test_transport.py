import errno
import struct
import threading
import time
from unittest.mock import MagicMock

import pytest
import usb.core

from wifit3.chips.mt76x0u.constants import (
    CMD_FUN_SET_OP,
    MT_EP_IN_CMD_RESP,
    MT_EP_OUT_AC_VO,
    MT_EP_OUT_INBAND_CMD,
    MT_RX_FCE_INFO_CMD_SEQ_SHIFT,
)
from wifit3.chips.mt76x0u.driver import MT76x0UDriver
from wifit3.chips.mt76x0u.mac import mac_set_bssid
from wifit3.chips.mt76x0u.mcu import MCUChannel
from wifit3.chips.mt76x0u.transport import MT76x0UTransport
from wifit3.chips.mt76x0u.tx import TXWI_RATE_OFDM_6MBPS, inject_80211_frame
from wifit3.errors import SetChannelError, is_device_gone


def test_vendor_request_retries_a_failed_transfer():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = [usb.core.USBError("pipe", errno=errno.EPIPE), bytes([1, 0, 0, 0])]
    assert MT76x0UTransport(dev).read32(0x1000) == 1
    assert dev.ctrl_transfer.call_count == 2


def test_a_failed_read_returns_all_ones_and_carries_on():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("pipe", errno=errno.EPIPE)
    transport = MT76x0UTransport(dev)
    assert transport.read32(0x1000) == 0xFFFFFFFF
    assert dev.ctrl_transfer.call_count == 10
    assert transport.removed is False


def test_eproto_marks_the_device_removed_without_a_retry():
    # usb.c:36-38: -EPROTO (libusb EIO) sets MT76_REMOVED and returns, no retry
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("io", errno=errno.EIO)
    transport = MT76x0UTransport(dev)
    with pytest.raises(usb.core.USBError):
        transport.read32(0x1000)
    assert dev.ctrl_transfer.call_count == 1
    assert transport.removed is True


@pytest.mark.parametrize("rmw", [
    lambda t: t.rmw32(0x1000, 0x0F, 0x01),
    lambda t: t.set_bits(0x1000, 0x01),
    lambda t: mac_set_bssid(t, 0, bytes(6)),
])
def test_a_read_modify_write_holds_usb_ctrl_mtx_against_a_write32_from_another_thread(rmw):
    # mt76u_rmw reads and writes under one usb_ctrl_mtx hold (usb.c:147-156)
    transfers = []
    rmw_read_started = threading.Event()

    def ctrl_transfer(bmRequestType, bRequest, wValue, wIndex, data_or_wLength, timeout):
        if bmRequestType == 0xC0:
            transfers.append(("read", wIndex))
            rmw_read_started.set()
            time.sleep(0.05)
            return bytes([0xAB, 0, 0, 0])
        transfers.append(("write", wIndex))
        return len(data_or_wLength)

    dev = MagicMock()
    dev.ctrl_transfer = ctrl_transfer
    transport = MT76x0UTransport(dev)

    def write_from_other_thread():
        rmw_read_started.wait(timeout=1)
        transport.write32(0x2000, 1)

    other = threading.Thread(target=write_from_other_thread)
    other.start()
    rmw(transport)
    other.join()
    read_index = next(i for i, op in enumerate(transfers) if op[0] == "read")
    assert transfers[read_index + 1] == ("write", transfers[read_index][1])
    assert transfers[-1] == ("write", 0x2000)


def test_rmw32_ors_val_into_the_read_value_outside_mask():
    # mt76u_rmw: val |= __mt76u_rr(dev, addr) & ~mask (usb.c:151)
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = [bytes([0xAB, 0, 0, 0]), 4]
    assert MT76x0UTransport(dev).rmw32(0x1000, 0x0F, 0x01) == 0xA1
    assert bytes(dev.ctrl_transfer.call_args.kwargs["data_or_wLength"]) == bytes([0xA1, 0, 0, 0])


def test_a_short_bulk_out_write_does_not_raise():
    # mt76u_bulk_msg passes no actual_len on OUT (mt76.h:1837-1851)
    dev = MagicMock()
    dev.write.return_value = 4
    assert MT76x0UTransport(dev).bulk_out(0x04, bytes(8)) == 4


def test_a_failed_write_carries_on():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("pipe", errno=errno.EPIPE)
    MT76x0UTransport(dev).write32(0x1000, 1)


def test_enodev_marks_the_device_removed_and_later_ops_skip_usb():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("no device", errno=errno.ENODEV)
    transport = MT76x0UTransport(dev)
    with pytest.raises(usb.core.USBError):
        transport.write32(0x1000, 1)
    dev.ctrl_transfer.reset_mock()
    with pytest.raises(usb.core.USBError) as excinfo:
        transport.read32(0x1000)
    assert is_device_gone(excinfo.value)
    dev.ctrl_transfer.assert_not_called()
    with pytest.raises(usb.core.USBError):
        transport.bulk_out(0x04, b"\x00" * 8)
    dev.write.assert_not_called()


async def test_set_channel_rejects_an_unsupported_channel_before_any_write():
    drv = object.__new__(MT76x0UDriver)
    drv.transport = MagicMock()
    with pytest.raises(SetChannelError):
        await drv.set_channel(200)
    assert drv.transport.method_calls == []


def _endpoint(address: int, attributes: int = 0x02) -> MagicMock:
    return MagicMock(bEndpointAddress=address, bmAttributes=attributes)


def _transport_with_endpoints(*endpoints: MagicMock) -> tuple[MagicMock, MT76x0UTransport]:
    dev = MagicMock()
    transport = MT76x0UTransport(dev)
    transport.usb_intf = list(endpoints)
    transport.set_endpoints()
    return dev, transport


_SHUFFLED_ENDPOINTS = (
    _endpoint(0x81), _endpoint(0x83, attributes=0x03), _endpoint(0x82),
    _endpoint(0x01), _endpoint(0x02), _endpoint(0x03), _endpoint(0x04), _endpoint(0x05),
    _endpoint(0x06), _endpoint(0x07),
)


def test_set_endpoints_assigns_bulk_endpoints_in_descriptor_order():
    _, transport = _transport_with_endpoints(*_SHUFFLED_ENDPOINTS)
    assert transport.in_ep == [0x81, 0x82]
    assert transport.out_ep == [0x01, 0x02, 0x03, 0x04, 0x05, 0x06]


def test_set_endpoints_rejects_too_few_bulk_endpoints():
    with pytest.raises(RuntimeError):
        _transport_with_endpoints(_endpoint(0x81), _endpoint(0x02))


def test_mcu_command_and_response_use_the_inband_cmd_and_cmd_resp_endpoints():
    dev, transport = _transport_with_endpoints(*_SHUFFLED_ENDPOINTS)
    dev.write.side_effect = lambda ep, data, timeout: len(data)
    dev.read.return_value = struct.pack("<I", 1 << MT_RX_FCE_INFO_CMD_SEQ_SHIFT) + bytes(4)
    MCUChannel(transport).send_msg(CMD_FUN_SET_OP, bytes(8), wait_resp=True)
    assert dev.write.call_args.args[0] == transport.out_ep[MT_EP_OUT_INBAND_CMD] == 0x01
    assert dev.read.call_args.args[0] == transport.in_ep[MT_EP_IN_CMD_RESP] == 0x82


def test_inject_sends_on_the_ac_vo_endpoint():
    dev, transport = _transport_with_endpoints(*_SHUFFLED_ENDPOINTS)
    dev.write.side_effect = lambda ep, data, timeout: len(data)
    inject_80211_frame(transport, bytes(24), rate=TXWI_RATE_OFDM_6MBPS)
    assert dev.write.call_args.args[0] == transport.out_ep[MT_EP_OUT_AC_VO] == 0x05
