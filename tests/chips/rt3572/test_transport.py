import errno
import itertools
import logging
from unittest.mock import MagicMock

import pytest
import usb.core

import wifit3.chips.rt3572.transport as transport_module
from wifit3.chips.rt3572 import bbp, eeprom, firmware
from wifit3.chips.rt3572 import constants as C
from wifit3.chips.rt3572.transport import RT3572Transport
from wifit3.errors import is_device_gone


@pytest.fixture(autouse=True)
def _fake_monotonic_clock(monkeypatch):
    """Each clock read moves it 10 ms, so the 100 ms retry window runs out without a real wait."""
    clock = itertools.count(step=0.01)
    monkeypatch.setattr(transport_module.time, "monotonic", lambda: next(clock))


def test_vendor_request_retries_a_failed_transfer():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = [usb.core.USBError("pipe", errno=errno.EPIPE), bytes([1, 0, 0, 0])]
    assert RT3572Transport(dev).read32(0x1000) == 1
    assert dev.ctrl_transfer.call_count == 2


def test_a_failed_register_read_reads_0_and_carries_on():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("pipe", errno=errno.EPIPE)
    transport = RT3572Transport(dev)
    assert transport.read32(0x1000) == 0
    assert transport.device_present is True


def test_a_failed_register_write_carries_on():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("pipe", errno=errno.EPIPE)
    RT3572Transport(dev).write32(0x1000, 1)


def test_enodev_marks_the_device_gone_and_later_ops_skip_usb():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("no device", errno=errno.ENODEV)
    transport = RT3572Transport(dev)
    with pytest.raises(usb.core.USBError):
        transport.write32(0x1000, 1)
    dev.ctrl_transfer.reset_mock()
    with pytest.raises(usb.core.USBError) as excinfo:
        transport.read32(0x1000)
    assert is_device_gone(excinfo.value)
    dev.ctrl_transfer.assert_not_called()


def test_four_eio_in_a_row_after_bring_up_mark_the_device_gone():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("io", errno=errno.EIO)
    transport = RT3572Transport(dev)
    transport.device_started = True
    with pytest.raises(usb.core.USBError) as excinfo:
        transport.write32(0x1000, 1)
    assert is_device_gone(excinfo.value)
    assert dev.ctrl_transfer.call_count == 4


def test_eio_during_bring_up_never_marks_the_device_gone():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("io", errno=errno.EIO)
    transport = RT3572Transport(dev)
    transport.write32(0x1000, 1)
    assert transport.device_present is True


def test_a_bbp_stuck_busy_is_polled_20_times_then_logged_and_the_write_skipped(caplog):
    """rt2x00usb_regbusy_read: REGISTER_USB_BUSY_COUNT tries, then rt2x00_err (rt2x00usb.c:155-163)."""
    dev = MagicMock()
    dev.ctrl_transfer.return_value = C.BBP_CSR_CFG_BUSY.to_bytes(4, "little")
    bbp.bbp_write(RT3572Transport(dev), 4, 0x40)
    assert dev.ctrl_transfer.call_count == C.REGISTER_USB_BUSY_COUNT
    assert [r.levelno for r in caplog.records] == [logging.ERROR]
    assert caplog.records[0].getMessage() == "Indirect register access failed: offset=0x0000101c, value=0x00020000"


def test_a_failed_vendor_request_logs_the_negative_errno(caplog):
    """rt2x00usb_vendor_request logs the status with %d (rt2x00usb.c:75-77)."""
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("pipe", errno=errno.EPIPE)
    RT3572Transport(dev).write32(0x1000, 1)
    assert [r.getMessage() for r in caplog.records] == [
        "Vendor Request 0x06 failed for offset 0x1000 with error -32"]


def test_a_stuck_mcu_is_polled_20_times_then_logged_and_the_command_dropped(caplog):
    """WAIT_FOR_MCU is rt2x00usb_regbusy_read; on failure rt2800_mcu_request skips both writes
    (rt2800lib.c:62-64, :533-544; rt2x00usb.c:154-163)."""
    dev = MagicMock()
    dev.ctrl_transfer.return_value = C.H2M_MAILBOX_CSR_OWNER.to_bytes(4, "little")
    firmware.mcu_request(RT3572Transport(dev), C.MCU_WAKEUP, token=0xFF, arg0=0, arg1=2)
    assert dev.ctrl_transfer.call_count == C.REGISTER_USB_BUSY_COUNT
    assert [r.levelno for r in caplog.records] == [logging.ERROR]
    assert caplog.records[0].getMessage() == "Indirect register access failed: offset=0x00007010, value=0xff000000"


def test_a_stuck_efuse_kick_is_polled_20_times_then_logged_and_the_data_read_anyway(caplog):
    """rt2800_efuse_read ignores rt2800_regbusy_read's result (rt2800lib.c:10940-10950)."""
    dev = MagicMock()
    dev.ctrl_transfer.return_value = eeprom.EFUSE_CTRL_KICK.to_bytes(4, "little")
    chunk = eeprom._efuse_read_chunk(RT3572Transport(dev), 0)
    assert dev.ctrl_transfer.call_count == 1 + 1 + C.REGISTER_USB_BUSY_COUNT + 4
    assert chunk == eeprom.EFUSE_CTRL_KICK.to_bytes(4, "little") * 4
    assert [r.levelno for r in caplog.records] == [logging.ERROR]
    assert caplog.records[0].getMessage() == "Indirect register access failed: offset=0x00000580, value=0x40000000"


def _eeprom_device(fw_mode: int, eeprom_read):
    """fw_mode answers the AutoRun probe; EFUSE_CTRL.PRESENT reads clear; eeprom_read answers USB_EEPROM_READ."""
    def ctrl_transfer(requesttype, request, value, index, data_or_length, timeout):
        if requesttype == C.USB_VENDOR_REQUEST_OUT:
            return len(data_or_length)
        if request == C.USB_DEVICE_MODE and value == C.USB_MODE_AUTORUN:
            return fw_mode.to_bytes(4, "little")
        if request == C.USB_EEPROM_READ:
            if isinstance(eeprom_read, Exception):
                raise eeprom_read
            return eeprom_read
        return bytes(4)
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = ctrl_transfer
    return dev


def test_autorun_reads_the_eeprom_from_efuse():
    """rt2800usb_efuse_detect returns 1 in AutoRun mode (rt2800usb.c:586-590, 601-602)."""
    dev = _eeprom_device(fw_mode=2, eeprom_read=bytes(eeprom.EEPROM_SIZE))
    eeprom.rt2800usb_read_eeprom(RT3572Transport(dev))
    calls = [c.args for c in dev.ctrl_transfer.call_args_list]
    assert C.USB_EEPROM_READ not in [a[1] for a in calls]
    efuse_ctrl_writes = [a for a in calls if a[0] == C.USB_VENDOR_REQUEST_OUT and a[3] == eeprom.EFUSE_CTRL]
    assert len(efuse_ctrl_writes) == eeprom.EEPROM_SIZE // eeprom.EFUSE_READ_CHUNK


def test_no_efuse_reads_the_eeprom_with_one_usb_eeprom_read():
    """rt2x00usb_eeprom_read: USB_EEPROM_READ, wValue 0, wIndex 0, EEPROM_SIZE bytes (rt2800usb.c:603-605)."""
    contents = bytes(range(256)) * 2
    dev = _eeprom_device(fw_mode=0, eeprom_read=contents)
    assert eeprom.rt2800usb_read_eeprom(RT3572Transport(dev)) == contents
    reads = [c.args for c in dev.ctrl_transfer.call_args_list if c.args[1] == C.USB_EEPROM_READ]
    assert reads == [(C.USB_VENDOR_REQUEST_IN, C.USB_EEPROM_READ, 0, 0, 0x200, C.EEPROM_TIMEOUT_MS // 2)]


def test_a_failed_usb_eeprom_read_fails_the_probe():
    """rt2800_validate_eeprom returns the read's status (rt2800lib.c:11037-11039)."""
    dev = _eeprom_device(fw_mode=0, eeprom_read=usb.core.USBError("pipe", errno=errno.EPIPE))
    with pytest.raises(IOError, match="USB_EEPROM_READ failed"):
        eeprom.rt2800usb_read_eeprom(RT3572Transport(dev))


def _firmware_device(fail_request: int, fail_value: int):
    """Answers MAC_CSR0 non-zero and PBF_SYS_CTRL ready; fails the one vendor request named."""
    def ctrl_transfer(requesttype, request, value, index, data_or_length, timeout):
        if request == fail_request and value == fail_value:
            raise usb.core.USBError("pipe", errno=errno.EPIPE)
        if requesttype == C.USB_VENDOR_REQUEST_OUT:
            return len(data_or_length)
        if request == C.USB_MULTI_READ and index == C.MAC_CSR0:
            return (C.RT_RT3572 << 16).to_bytes(4, "little")
        if request == C.USB_MULTI_READ and index == C.PBF_SYS_CTRL:
            return C.PBF_SYS_CTRL_READY.to_bytes(4, "little")
        return bytes(4)
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = ctrl_transfer
    return dev


def _writes(dev):
    return [(c.args[1], c.args[2], c.args[3]) for c in dev.ctrl_transfer.call_args_list
            if c.args[0] == C.USB_VENDOR_REQUEST_OUT]


def test_a_failed_autorun_detect_skips_the_upload_and_goes_on_to_the_pbf_poll(monkeypatch):
    """rt2800usb_write_firmware returns retval < 0; rt2800_load_firmware ignores it
    (rt2800usb.c:234-236, rt2800lib.c:757-767)."""
    monkeypatch.setattr(firmware.time, "sleep", lambda s: None)
    dev = _firmware_device(C.USB_DEVICE_MODE, C.USB_MODE_AUTORUN)
    firmware.load_firmware(RT3572Transport(dev), firmware.load_firmware_blob(), silicon_id=C.RT_RT3572)
    writes = _writes(dev)
    assert (C.USB_MULTI_WRITE, 0, C.FIRMWARE_IMAGE_BASE) not in writes
    assert (C.USB_MULTI_WRITE, 0, C.H2M_MAILBOX_CID) not in writes
    assert (C.USB_DEVICE_MODE, C.USB_MODE_FIRMWARE, 0) not in writes
    assert (C.USB_MULTI_WRITE, 0, C.H2M_BBP_AGENT) in writes


def test_a_failed_usb_mode_firmware_is_logged_and_the_pbf_poll_decides(monkeypatch, caplog):
    """rt2800usb_write_firmware returns before msleep(10) and H2M_MAILBOX_CSR
    (rt2800usb.c:250-259, rt2800lib.c:757-767)."""
    monkeypatch.setattr(firmware.time, "sleep", lambda s: None)
    dev = _firmware_device(C.USB_DEVICE_MODE, C.USB_MODE_FIRMWARE)
    firmware.load_firmware(RT3572Transport(dev), firmware.load_firmware_blob(), silicon_id=C.RT_RT3572)
    writes = _writes(dev)
    after_kick = [w for w in writes[writes.index((C.USB_MULTI_WRITE, 0, C.H2M_MAILBOX_STATUS)) + 1:]
                  if w[0] == C.USB_MULTI_WRITE]
    assert after_kick[0][2] == C.WPDMA_GLO_CFG
    assert "Failed to write Firmware to device" in [r.getMessage() for r in caplog.records]


def test_the_usb_half_alone_is_rejected_for_rt3572():
    """FW_BAD_VERSION: USB chips other than RT2860/RT2872/RT3070 need the 8 KB file (rt2800lib.c:686-697)."""
    blob = firmware.load_firmware_blob()
    with pytest.raises(IOError, match="Current firmware does not support detected chipset"):
        firmware.check_firmware(blob[4096:], C.RT_RT3572)


def test_a_bad_crc_in_the_unused_section_is_rejected():
    """rt2800_check_firmware checks every 4 KB section (rt2800lib.c:703-708)."""
    blob = bytearray(firmware.load_firmware_blob())
    blob[0] ^= 0xFF
    with pytest.raises(IOError, match="Firmware checksum error"):
        firmware.check_firmware(bytes(blob), C.RT_RT3572)


def _usb_device(*endpoints: tuple[int, int]) -> MagicMock:
    dev = MagicMock()
    dev.get_active_configuration.return_value = {(0, 0): [
        MagicMock(bEndpointAddress=address, bmAttributes=attributes) for address, attributes in endpoints]}
    return dev


def test_find_endpoints_takes_the_last_bulk_in_and_gives_tx_queues_without_one_the_last_bulk_out():
    """rt2x00usb.c:616-623, 640-644; the interrupt endpoint is neither."""
    dev = _usb_device((0x81, 0x02), (0x01, 0x02), (0x83, 0x03), (0x82, 0x02), (0x02, 0x02))
    assert transport_module.rt2x00usb_find_endpoints(dev) == (0x82, [0x01, 0x02, 0x02, 0x02])


def test_find_endpoints_without_a_bulk_out_fails_with_epipe():
    """rt2x00usb.c:631-634."""
    with pytest.raises(IOError) as excinfo:
        transport_module.rt2x00usb_find_endpoints(_usb_device((0x81, 0x02)))
    assert excinfo.value.errno == errno.EPIPE
