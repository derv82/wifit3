import errno
import struct
from unittest.mock import MagicMock

import pytest
import usb.core

from wifit3.chips.mt76x0u.constants import CMD_FUN_SET_OP, MT_MCU_MEMMAP_RF
from wifit3.chips.mt76x0u.mcu import MCUChannel, MCUError
from wifit3.chips.mt76x0u.transport import MT76x0UTransport

_TIMEOUT = usb.core.USBTimeoutError("timeout", errno=errno.ETIMEDOUT)


def _mcu(responses) -> tuple[MagicMock, MCUChannel]:
    dev = MagicMock()
    dev.write.side_effect = lambda ep, data, timeout: len(data)
    dev.read.side_effect = responses
    transport = MT76x0UTransport(dev)
    transport.in_ep = [0x84, 0x85]
    transport.out_ep = [0x08, 0x04, 0x05, 0x06, 0x07, 0x09]
    return dev, MCUChannel(transport)


def _rxfce(seq: int, evt: int, body: bytes = b"") -> bytes:
    return struct.pack("<I", (evt << 20) | (seq << 16)) + body + bytes(4)


def test_wait_resp_succeeds_when_the_last_of_five_reads_is_a_mismatch_after_timeouts():
    # mt76x02_usb_mcu.c:44-66: ret is the last read's, 0 after a successful read
    dev, mcu = _mcu([_TIMEOUT] * 4 + [_rxfce(seq=2, evt=0)])
    mcu.send_msg(CMD_FUN_SET_OP, bytes(8), wait_resp=True)
    assert dev.read.call_count == 5


def test_wait_resp_fails_when_the_last_of_five_reads_times_out():
    dev, mcu = _mcu([_rxfce(seq=2, evt=0)] + [_TIMEOUT] * 4)
    with pytest.raises(MCUError):
        mcu.send_msg(CMD_FUN_SET_OP, bytes(8), wait_resp=True)
    assert dev.read.call_count == 5


def test_wait_resp_reads_again_after_a_short_response():
    dev, mcu = _mcu([bytes(2), _rxfce(seq=1, evt=0)])
    mcu.send_msg(CMD_FUN_SET_OP, bytes(8), wait_resp=True)
    assert dev.read.call_count == 2


def test_a_removed_device_skips_the_send_and_random_read_returns_zeros():
    dev, mcu = _mcu([])
    mcu.t.removed = True
    mcu.send_msg(CMD_FUN_SET_OP, bytes(8), wait_resp=True)
    assert mcu.random_read(MT_MCU_MEMMAP_RF, [0x10]) == [0]
    dev.write.assert_not_called()
    dev.read.assert_not_called()


def test_random_read_of_25_registers_is_refused_before_any_send():
    dev, mcu = _mcu([])
    with pytest.raises(MCUError):
        mcu.random_read(MT_MCU_MEMMAP_RF, list(range(25)))
    dev.write.assert_not_called()


def test_random_read_stores_the_value_of_a_mismatched_register():
    body = struct.pack("<II", MT_MCU_MEMMAP_RF + 0x20, 0x41)
    _, mcu = _mcu([_rxfce(seq=1, evt=0, body=body)])
    assert mcu.random_read(MT_MCU_MEMMAP_RF, [0x10]) == [0x41]
