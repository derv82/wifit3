import errno
import itertools
import logging
from unittest.mock import MagicMock

import pytest
import usb.core

import wifit3.chips.rt3070.transport as transport_module
from wifit3.chips.rt3070 import constants as C
from wifit3.chips.rt3070 import eeprom, firmware, mac
from wifit3.chips.rt3070.transport import RT3070Transport
from wifit3.errors import is_device_gone


@pytest.fixture(autouse=True)
def _fake_monotonic_clock(monkeypatch):
    """Each clock read moves it 10 ms, so the 100 ms retry window runs out without a real wait."""
    clock = itertools.count(step=0.01)
    monkeypatch.setattr(transport_module.time, "monotonic", lambda: next(clock))


def test_vendor_request_retries_a_failed_transfer():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = [usb.core.USBError("pipe", errno=errno.EPIPE), bytes([1, 0, 0, 0])]
    assert RT3070Transport(dev).register_read(0x1000) == 1
    assert dev.ctrl_transfer.call_count == 2


def test_a_failed_register_read_reads_0_and_carries_on():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("pipe", errno=errno.EPIPE)
    transport = RT3070Transport(dev)
    assert transport.register_read(0x1000) == 0
    assert transport.device_present is True


def test_a_failed_register_write_carries_on():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("pipe", errno=errno.EPIPE)
    RT3070Transport(dev).register_write(0x1000, 1)


def test_enodev_marks_the_device_gone_and_later_ops_skip_usb():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("no device", errno=errno.ENODEV)
    transport = RT3070Transport(dev)
    with pytest.raises(usb.core.USBError):
        transport.register_write(0x1000, 1)
    dev.ctrl_transfer.reset_mock()
    with pytest.raises(usb.core.USBError) as excinfo:
        transport.register_read(0x1000)
    assert is_device_gone(excinfo.value)
    dev.ctrl_transfer.assert_not_called()


def test_enoent_marks_the_device_gone():
    """rt2x00usb_check_usb_error: -ENODEV or -ENOENT (rt2x00usb.c:25-26)."""
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("not found", errno=errno.ENOENT)
    transport = RT3070Transport(dev)
    with pytest.raises(usb.core.USBError) as excinfo:
        transport.register_write(0x1000, 1)
    assert is_device_gone(excinfo.value)
    assert dev.ctrl_transfer.call_count == 1


def test_a_short_register_read_keeps_the_stale_csr_cache_tail():
    """rt2x00usb_vendor_req_buff_lock copies buffer_length bytes out of csr.cache (rt2x00usb.c:104-108)."""
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = [bytes([0x11, 0x22, 0x33, 0x44]), bytes([0x55])]
    transport = RT3070Transport(dev)
    assert transport.register_read(0x1000) == 0x44332211
    assert transport.register_read(0x1004) == 0x44332255


def test_four_eio_in_a_row_after_bring_up_mark_the_device_gone():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("io", errno=errno.EIO)
    transport = RT3070Transport(dev)
    transport.device_started = True
    with pytest.raises(usb.core.USBError) as excinfo:
        transport.register_write(0x1000, 1)
    assert is_device_gone(excinfo.value)
    assert dev.ctrl_transfer.call_count == 4


def test_eio_during_bring_up_never_marks_the_device_gone():
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("io", errno=errno.EIO)
    transport = RT3070Transport(dev)
    transport.register_write(0x1000, 1)
    assert transport.device_present is True


def test_a_register_stuck_busy_is_polled_20_times_then_logged(monkeypatch, caplog):
    """rt2x00usb_regbusy_read: 20 tries, udelay(REGISTER_BUSY_DELAY) is sub-ms (no sleep), then rt2x00_err
    (rt2x00usb.c:155-163)."""
    sleeps = []
    monkeypatch.setattr(transport_module.time, "sleep", sleeps.append)
    dev = MagicMock()
    dev.ctrl_transfer.return_value = C.BBP_CSR_CFG_BUSY.to_bytes(4, "little")
    transport = RT3070Transport(dev)
    assert transport.regbusy_read(C.BBP_CSR_CFG, C.BBP_CSR_CFG_BUSY) == (False, 0xFFFFFFFF)
    assert dev.ctrl_transfer.call_count == C.REGISTER_USB_BUSY_COUNT
    assert sleeps == []
    assert [r.levelno for r in caplog.records] == [logging.ERROR]
    assert caplog.records[0].getMessage() == "Indirect register access failed: offset=0x0000101c, value=0x00020000"


def test_a_failed_vendor_request_logs_the_negative_errno(caplog):
    """rt2x00usb_vendor_request logs the status with %d (rt2x00usb.c:75-77)."""
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = usb.core.USBError("pipe", errno=errno.EPIPE)
    RT3070Transport(dev).register_write(0x1000, 1)
    assert [r.getMessage() for r in caplog.records] == [
        "Vendor Request 0x06 failed for offset 0x1000 with error -32"]


def _requests(dev):
    return [c.args[1] for c in dev.ctrl_transfer.call_args_list]


def test_an_autorun_nic_reads_the_eeprom_from_efuse():
    """rt2800usb_efuse_detect: AutoRun returns 1 before EFUSE_CTRL_PRESENT is read (rt2800usb.c:582-592)."""
    def ctrl_transfer(requesttype, request, value, index, data_or_length, timeout):
        if request == C.USB_DEVICE_MODE:
            return (2).to_bytes(4, "little")
        if request == C.USB_MULTI_READ:
            return bytes(4)
        return len(data_or_length)
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = ctrl_transfer
    assert eeprom.usb_read_eeprom(RT3070Transport(dev)) == bytes(C.EEPROM_SIZE)
    requests = _requests(dev)
    assert requests[:3] == [C.USB_DEVICE_MODE, C.USB_MULTI_READ, C.USB_MULTI_WRITE]
    assert requests.count(C.USB_MULTI_WRITE) == C.EEPROM_SIZE // 16
    assert C.USB_EEPROM_READ not in requests


def test_no_efuse_reads_the_eeprom_with_usb_eeprom_read_and_zero_fills_a_short_read():
    """rt2x00usb_eeprom_read into the kzalloc'd eeprom (rt2800usb.c:604-605, rt2x00usb.c:779)."""
    def ctrl_transfer(requesttype, request, value, index, data_or_length, timeout):
        if request == C.USB_EEPROM_READ:
            return bytes([0x70, 0x30])
        return bytes(4)
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = ctrl_transfer
    assert eeprom.usb_read_eeprom(RT3070Transport(dev)) == bytes([0x70, 0x30]) + bytes(C.EEPROM_SIZE - 2)
    assert _requests(dev) == [C.USB_DEVICE_MODE, C.USB_MULTI_READ, C.USB_EEPROM_READ]
    assert dev.ctrl_transfer.call_args.args[4] == C.EEPROM_SIZE


def test_a_failed_usb_eeprom_read_fails_the_probe():
    """rt2800usb_read_eeprom returns rt2x00usb_eeprom_read's error (rt2800usb.c:604-607)."""
    def ctrl_transfer(requesttype, request, value, index, data_or_length, timeout):
        if request == C.USB_EEPROM_READ:
            raise usb.core.USBError("pipe", errno=errno.EPIPE)
        return bytes(4)
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = ctrl_transfer
    with pytest.raises(IOError):
        eeprom.usb_read_eeprom(RT3070Transport(dev))


def test_a_failed_autorun_detect_fails_the_probe():
    """rt2800usb_efuse_detect returns autorun_detect's ret < 0 (rt2800usb.c:585-587, 598-600)."""
    def ctrl_transfer(requesttype, request, value, index, data_or_length, timeout):
        if request == C.USB_DEVICE_MODE:
            raise usb.core.USBError("pipe", errno=errno.EPIPE)
        return bytes(4)
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = ctrl_transfer
    with pytest.raises(IOError):
        eeprom.usb_read_eeprom(RT3070Transport(dev))


def _firmware_device(fail_request: int, fail_value: int):
    """Answers MAC_CSR0 non-zero and PBF_SYS_CTRL ready; fails the one vendor request named."""
    def ctrl_transfer(requesttype, request, value, index, data_or_length, timeout):
        if request == fail_request and value == fail_value:
            raise usb.core.USBError("pipe", errno=errno.EPIPE)
        if requesttype == C.USB_VENDOR_REQUEST_OUT:
            return len(data_or_length)
        if request == C.USB_MULTI_READ and index == C.MAC_CSR0:
            return (C.RT3070 << 16).to_bytes(4, "little")
        if request == C.USB_MULTI_READ and index == C.PBF_SYS_CTRL:
            return C.PBF_SYS_CTRL_READY.to_bytes(4, "little")
        return bytes(4)
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = ctrl_transfer
    return dev


def _writes(dev):
    return [(c.args[1], c.args[2], c.args[3]) for c in dev.ctrl_transfer.call_args_list
            if c.args[0] == C.USB_VENDOR_REQUEST_OUT]


def test_a_failed_autorun_detect_skips_the_upload_and_goes_on_to_the_pbf_poll():
    """rt2800usb_write_firmware returns retval < 0; rt2800_load_firmware ignores it
    (rt2800usb.c:234-236, rt2800lib.c:757-767)."""
    dev = _firmware_device(C.USB_DEVICE_MODE, C.USB_MODE_AUTORUN)
    firmware.load_firmware(RT3070Transport(dev), C.RT3070, firmware.request_firmware(C.RT3070))
    writes = _writes(dev)
    assert (C.USB_MULTI_WRITE, 0, C.FIRMWARE_IMAGE_BASE) not in writes
    assert (C.USB_MULTI_WRITE, 0, C.H2M_MAILBOX_CID) not in writes
    assert (C.USB_DEVICE_MODE, C.USB_MODE_FIRMWARE, 0) not in writes
    assert (C.USB_MULTI_WRITE, 0, C.H2M_BBP_AGENT) in writes


def test_a_failed_usb_mode_firmware_is_logged_and_the_pbf_poll_decides(caplog):
    """rt2800usb_write_firmware returns before msleep(10) and H2M_MAILBOX_CSR
    (rt2800usb.c:250-259, rt2800lib.c:757-767)."""
    dev = _firmware_device(C.USB_DEVICE_MODE, C.USB_MODE_FIRMWARE)
    firmware.load_firmware(RT3070Transport(dev), C.RT3071, firmware.request_firmware(C.RT3071))
    writes = _writes(dev)
    after_kick = [w for w in writes[writes.index((C.USB_MULTI_WRITE, 0, C.H2M_MAILBOX_STATUS)) + 1:]
                  if w[0] == C.USB_MULTI_WRITE]
    assert after_kick[0][2] == C.WPDMA_GLO_CFG
    assert "Failed to write Firmware to device" in [r.getMessage() for r in caplog.records]


def test_the_first_section_alone_is_rejected_for_rt3071():
    """FW_BAD_VERSION: USB chips other than RT2860/RT2872/RT3070 need the 8 KB file (rt2800lib.c:686-697)."""
    data = firmware.request_firmware(C.RT3071)
    assert firmware.check_firmware(C.RT3071, data[:4096]) == C.FW_BAD_VERSION
    assert firmware.check_firmware(C.RT3070, data[:4096]) == C.FW_OK


def test_a_bad_crc_in_the_unused_section_is_rejected_for_rt3070():
    """rt2800_check_firmware checks every 4 KB section (rt2800lib.c:703-708)."""
    data = bytearray(firmware.request_firmware(C.RT3070))
    data[4096] ^= 0xFF
    assert firmware.check_firmware(C.RT3070, bytes(data)) == C.FW_BAD_CRC


def test_wpdma_busy_fails_usb_enable_radio_with_eio(caplog):
    """rt2800usb_enable_radio returns -EIO when rt2800_wait_wpdma_ready fails (rt2800usb.c:300-301, rt2800lib.c:585)."""
    busy = C.WPDMA_GLO_CFG_TX_DMA_BUSY | C.WPDMA_GLO_CFG_RX_DMA_BUSY
    dev = MagicMock()
    dev.ctrl_transfer.return_value = busy.to_bytes(4, "little")
    with pytest.raises(OSError) as raised:
        mac.usb_enable_radio_dma(RT3070Transport(dev))
    assert raised.value.errno == errno.EIO
    assert dev.ctrl_transfer.call_count == C.REGISTER_BUSY_COUNT
    assert [r.getMessage() for r in caplog.records] == ["WPDMA TX/RX busy [0x0000000a]"]


def test_bbp_rf_busy_fails_enable_radio_with_eio(caplog):
    """rt2800_enable_radio returns -EIO when rt2800_wait_bbp_rf_ready fails (rt2800lib.c:2239, 10804-10805)."""
    dev = MagicMock()
    dev.ctrl_transfer.return_value = C.MAC_STATUS_CFG_BBP_RF_BUSY.to_bytes(4, "little")
    with pytest.raises(OSError) as raised:
        mac.enable_radio_boot(RT3070Transport(dev))
    assert raised.value.errno == errno.EIO
    assert dev.ctrl_transfer.call_count == C.REGISTER_BUSY_COUNT
    assert [r.getMessage() for r in caplog.records] == ["BBP/RF register access failed, aborting"]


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
    """rt2x00usb.c:629-634."""
    with pytest.raises(IOError) as excinfo:
        transport_module.rt2x00usb_find_endpoints(_usb_device((0x81, 0x02)))
    assert excinfo.value.errno == errno.EPIPE


@pytest.mark.parametrize(("nic1", "tx_sw_cfg2"), [(C.EEPROM_NIC_CONF1_DAC_TEST, 0x2C), (0x0080, 0x0F)])
def test_init_registers_rt3071_pre_e_tx_sw_cfg2_from_dac_test(nic1, tx_sw_cfg2):
    """rt2800lib.c:5934-5941: RT3071 < REV_RT3071E picks TX_SW_CFG2 off NIC_CONF1 DAC_TEST (0x8000)."""
    dev = _firmware_device(fail_request=-1, fail_value=-1)
    buf = bytearray(C.EEPROM_SIZE)
    buf[C.EEPROM_NIC_CONF0 * 2:C.EEPROM_NIC_CONF0 * 2 + 2] = (0x0511).to_bytes(2, "little")
    buf[C.EEPROM_NIC_CONF1 * 2:C.EEPROM_NIC_CONF1 * 2 + 2] = nic1.to_bytes(2, "little")
    ev = eeprom.parse_eeprom(bytes(buf), 0)
    mac.init_registers(RT3070Transport(dev), C.ChipInfo(rt=C.RT3071, rev=C.REV_RT3071E - 1), ev)
    assert [int.from_bytes(c.args[4], "little") for c in dev.ctrl_transfer.call_args_list
            if c.args[0] == C.USB_VENDOR_REQUEST_OUT and c.args[3] == C.TX_SW_CFG2] == [tx_sw_cfg2]
