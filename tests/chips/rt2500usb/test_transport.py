import errno
import itertools
import logging
from unittest.mock import MagicMock

import pytest
import usb.core

import wifit3.chips.rt2500usb.transport as transport_module
from wifit3.chips.rt2500usb import bbp, chan
from wifit3.chips.rt2500usb import constants as C
from wifit3.chips.rt2500usb.transport import RT2500USBTransport
from wifit3.errors import is_device_gone


@pytest.fixture(autouse=True)
def _fake_monotonic_clock(monkeypatch):
    """Each clock read moves it 10 ms, so the 100 ms retry window runs out without a real wait."""
    clock = itertools.count(step=0.01)
    monkeypatch.setattr(transport_module.time, "monotonic", lambda: next(clock))


def test_vendor_request_retries_a_failed_transfer():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = [usb.core.USBError("pipe", errno=errno.EPIPE), bytes([1, 0, 0, 0])]
    assert RT2500USBTransport(dev).read16(0x1000) == 1
    assert dev.ctrl_transfer.call_count == 2


def test_a_failed_register_read_reads_0_and_carries_on():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("pipe", errno=errno.EPIPE)
    transport = RT2500USBTransport(dev)
    assert transport.read16(0x1000) == 0
    assert transport.device_present is True


def test_a_failed_register_write_carries_on():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("pipe", errno=errno.EPIPE)
    RT2500USBTransport(dev).write16(0x1000, 1)


def test_enodev_marks_the_device_gone_and_later_ops_skip_usb():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("no device", errno=errno.ENODEV)
    transport = RT2500USBTransport(dev)
    with pytest.raises(usb.core.USBError):
        transport.write16(0x1000, 1)
    dev.ctrl_transfer.reset_mock()
    with pytest.raises(usb.core.USBError) as excinfo:
        transport.read16(0x1000)
    assert is_device_gone(excinfo.value)
    dev.ctrl_transfer.assert_not_called()


def test_four_eio_in_a_row_after_bring_up_mark_the_device_gone():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("io", errno=errno.EIO)
    transport = RT2500USBTransport(dev)
    transport.device_started = True
    with pytest.raises(usb.core.USBError) as excinfo:
        transport.write16(0x1000, 1)
    assert is_device_gone(excinfo.value)
    assert dev.ctrl_transfer.call_count == 4


def test_eio_during_bring_up_never_marks_the_device_gone():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("io", errno=errno.EIO)
    transport = RT2500USBTransport(dev)
    transport.write16(0x1000, 1)
    assert transport.device_present is True


@pytest.mark.parametrize("write", [
    lambda t: bbp.bbp_write(t, 2, 0x10),        # rt2500usb.c:122-143
    lambda t: chan.rf_write(t, 1, 0x1234),      # rt2500usb.c:179-206
])
def test_a_busy_timeout_logs_once_and_skips_the_write(monkeypatch, caplog, write):
    """The only log is rt2500usb_regbusy_read's rt2x00_err (rt2500usb.c:110-111); udelay is sub-ms (no sleep)."""
    monkeypatch.setattr(transport_module.time, "sleep", MagicMock(side_effect=AssertionError))
    dev = MagicMock()
    dev.ctrl_transfer.return_value = (0xFFFF).to_bytes(2, "little")
    write(RT2500USBTransport(dev))
    assert dev.ctrl_transfer.call_count == C.REGISTER_USB_BUSY_COUNT
    assert [r.levelno for r in caplog.records] == [logging.ERROR]


def test_init_bbp_fails_after_20_bbp_reads_of_0(monkeypatch):
    """rt2500usb_wait_bbp_ready: REGISTER_USB_BUSY_COUNT bbp_read(0), udelay is sub-ms (no sleep) (rt2500usb.c:882-895)."""
    monkeypatch.setattr(transport_module.time, "sleep", MagicMock(side_effect=AssertionError))
    dev = MagicMock()
    dev.ctrl_transfer.return_value = bytes(2)
    with pytest.raises(IOError):
        bbp.init_bbp(RT2500USBTransport(dev), bytes(C.EEPROM_SIZE))
    # bbp_read: PHY_CSR8, PHY_CSR7 write, PHY_CSR8, PHY_CSR7 (rt2500usb.c:151-174)
    assert dev.ctrl_transfer.call_count == C.REGISTER_USB_BUSY_COUNT * 4


@pytest.mark.parametrize("access", [
    lambda t: t.read16(0x1000),                 # rt2x00usb.c:123-139
    lambda t: t.write16(0x1000, 1),
    lambda t: bbp.bbp_write(t, 2, 0x10),        # rt2500usb.c:127-142
    lambda t: bbp.bbp_read(t, 2),               # rt2500usb.c:151-174
    lambda t: chan.rf_write(t, 1, 0x1234),      # rt2500usb.c:184-205
])
def test_every_transfer_runs_under_csr_mutex(access):
    dev = MagicMock()
    transport = RT2500USBTransport(dev)
    held = []

    def ctrl_transfer(*_args):
        held.append(transport.csr_mutex.locked())
        return bytes(2)

    dev.ctrl_transfer.side_effect = ctrl_transfer
    access(transport)
    assert held and all(held)
    assert not transport.csr_mutex.locked()


def test_a_failed_vendor_request_logs_the_negative_errno(caplog):
    """rt2x00usb_vendor_request logs the status with %d (rt2x00usb.c:75-77)."""
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("pipe", errno=errno.EPIPE)
    RT2500USBTransport(dev).write16(0x1000, 1)
    assert [r.getMessage() for r in caplog.records] == [
        "Vendor Request 0x06 failed for offset 0x1000 with error -32"]


def test_enoent_marks_the_device_gone():
    """rt2x00usb_check_usb_error: -ENODEV or -ENOENT (rt2x00usb.c:25-26)."""
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("not found", errno=errno.ENOENT)
    transport = RT2500USBTransport(dev)
    with pytest.raises(usb.core.USBError) as excinfo:
        transport.write16(0x1000, 1)
    assert is_device_gone(excinfo.value)
    assert dev.ctrl_transfer.call_count == 1


def test_a_short_register_read_keeps_the_stale_csr_cache_tail():
    """rt2x00usb_vendor_req_buff_lock copies buffer_length bytes out of csr.cache (rt2x00usb.c:104-108)."""
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = [None, bytes([0x55])]
    transport = RT2500USBTransport(dev)
    transport.write16(0x1000, 0x2211)
    assert transport.read16(0x1002) == 0x2255


def test_a_short_eeprom_read_is_zero_filled():
    """rt2x00usb_eeprom_read into the kzalloc'd eeprom (rt2500usb.c:1323, rt2x00usb.c:779)."""
    dev = MagicMock()
    dev.ctrl_transfer.return_value = bytes([0x72, 0x28])
    assert RT2500USBTransport(dev).read_eeprom() == bytes([0x72, 0x28]) + bytes(C.EEPROM_SIZE - 2)
