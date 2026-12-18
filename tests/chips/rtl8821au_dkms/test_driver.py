import errno
import logging
import struct
from unittest.mock import MagicMock, call

import pytest
import usb.core

from wifit3.chips.rtl8821au_dkms import driver as driver_module
from wifit3.chips.rtl8821au_dkms.driver import ECOMM, Rtl8821auDkmsDriver
from wifit3.chips.rtl8821au_dkms.rx import MAX_RECVBUF_SZ, NR_RECVFRAME
from wifit3.chips.rtl8821au_dkms.transport import RTL8821AUDkmsTransport
from wifit3.errors import SetChannelError


async def test_set_channel_rejects_an_unsupported_channel_before_any_write():
    drv = object.__new__(Rtl8821auDkmsDriver)     # skip __init__ (no USB device needed)
    drv.transport = MagicMock()
    with pytest.raises(SetChannelError):
        await drv.set_channel(200)
    assert drv.transport.method_calls == []


async def test_scan_hop_applies_tx_power(monkeypatch):
    for name in ("chan", "txpower"):
        monkeypatch.setattr(driver_module, name, MagicMock())
    drv = Rtl8821auDkmsDriver(MagicMock())
    await drv.set_channel(6, scan=True)
    await drv.set_channel(36, scan=True)
    driver_module.txpower.set_tx_power.assert_called_once_with(drv.transport, 6, drv._tx_power, drv.is_mp_chip,
                                                               drv.rf_calibrate_info)
    driver_module.txpower.set_tx_power_5g.assert_called_once_with(drv.transport, 36, drv._tx_power_5g,
                                                                  drv.is_mp_chip, drv.rf_calibrate_info)


async def test_bringup_continues_after_fwdl_failure(monkeypatch, caplog):
    for name in ("efuse", "mac", "bb", "rf", "chan", "txpower", "dig", "monitor", "threading"):
        monkeypatch.setattr(driver_module, name, MagicMock())
    monkeypatch.setattr(driver_module, "_load_firmware", lambda: b"")
    firmware = MagicMock()
    firmware.bring_up.return_value = False
    monkeypatch.setattr(driver_module, "firmware", firmware)
    driver_module.efuse.read_chip_params.return_value.mac_address = "00:11:22:33:44:55"
    drv = Rtl8821auDkmsDriver(MagicMock())
    drv.enable_dig = False
    with caplog.at_level(logging.ERROR, logger=driver_module.__name__):
        assert await drv._bringup() is True
    assert drv.bFWReady is False
    assert "Download Firmware failed!!" in caplog.text
    driver_module.mac.hal_init_misc_post.assert_called_once()
    driver_module.monitor.enter_monitor.assert_called_once()


async def test_bringup_writes_efuse_mac_after_hal_init(monkeypatch):
    for name in ("efuse", "mac", "bb", "rf", "chan", "txpower", "dig", "monitor", "firmware", "threading"):
        monkeypatch.setattr(driver_module, name, MagicMock())
    monkeypatch.setattr(driver_module, "_load_firmware", lambda: b"")
    driver_module.efuse.read_chip_params.return_value.mac_address = "00:11:22:33:44:55"
    order = MagicMock()
    order.attach_mock(driver_module.mac.hal_init_misc_post, "hal_init_misc_post")
    order.attach_mock(driver_module.monitor._write_mac_addr, "_write_mac_addr")
    order.attach_mock(driver_module.monitor.enter_monitor, "enter_monitor")
    drv = Rtl8821auDkmsDriver(MagicMock())
    drv.enable_dig = False
    await drv._bringup()
    assert [c[0] for c in order.mock_calls] == ["hal_init_misc_post", "_write_mac_addr", "enter_monitor"]
    driver_module.monitor._write_mac_addr.assert_called_once_with(drv.transport, bytes.fromhex("001122334455"))


async def test_bringup_runs_init_hw_mlme_ext_after_the_mac_write(monkeypatch):
    order = MagicMock()
    for name in ("efuse", "mac", "bb", "rf", "chan", "txpower", "dig", "firmware", "threading"):
        monkeypatch.setattr(driver_module, name, getattr(order, name))
    monkeypatch.setattr(driver_module.monitor, "_write_mac_addr", order._write_mac_addr)
    monkeypatch.setattr(driver_module.monitor, "enter_monitor", order.enter_monitor)
    monkeypatch.setattr(driver_module, "_load_firmware", lambda: b"")
    order.efuse.read_chip_params.return_value.mac_address = "00:11:22:33:44:55"
    order.transport.read16.return_value = 0x0400
    drv = Rtl8821auDkmsDriver(order.transport)
    drv.enable_dig = False
    await drv._bringup()
    names = [c[0] for c in order.mock_calls]
    after_mac_write = [c for c in order.mock_calls[names.index("_write_mac_addr") + 1:]
                       if not c[0].startswith("threading")]
    assert after_mac_write == [
        call.transport.read16(0x06A2),
        call.transport.write16(0x06A2, 0x0500),
        call.chan.set_channel_bw(order.transport, 1, True, True, drv._bb_swing_2g, drv._bb_swing_5g,
                                 drv._ext_lna_2g, drv.is_mp_chip, drv.drv_ant_band_switch, drv.dm_ra_table,
                                 drv.rf_table, drv.rf_calibrate_info),
        call.txpower.set_tx_power(order.transport, 1, drv._tx_power, drv.is_mp_chip, drv.rf_calibrate_info),
        call.enter_monitor(order.transport),
    ]


def _closing_driver(transport):
    drv = Rtl8821auDkmsDriver(transport)
    drv.bup = True
    drv.bFWReady = True
    return drv


async def test_close_runs_hal_deinit():
    transport = MagicMock(surprise_removed=False)
    transport.read8.side_effect = lambda a: 0x80 if a == 0x0080 else 0   # MCUFWDL RAM_DL_SEL
    transport.read16.return_value = 0
    drv = _closing_driver(transport)
    await drv.close()
    calls = transport.method_calls
    assert calls[:9] == [
        call.read16(0x0040), call.write16(0x0040, 0),
        call.write32(0x00B4, 0xFFFFFFFF), call.write32(0x00BC, 0xFFFFFFFF),
        call.write32(0x00B0, 0), call.write32(0x00B8, 0),
        call.read16(0x0004), call.write16(0x0004, 0), call.read8(0x04EC),
    ]
    assert call.write8(0x0522, 0xFF) in calls                 # LPS_ENTER flow
    assert call.write8(0x001D, 0x01) in calls                 # _8051Reset8812
    assert calls[-2:] == [call.write8(0x004A, 0x01), call.close()]   # CARD_DISABLE flow, then USB release
    assert transport.surprise_removed is True
    assert drv.bFWReady is False and drv.bup is False


async def test_close_after_unplug_writes_nothing():
    transport = MagicMock(surprise_removed=True)
    await _closing_driver(transport).close()
    assert transport.method_calls == [call.close()]


async def test_close_releases_usb_when_hal_deinit_fails():
    transport = MagicMock(surprise_removed=False)
    transport.read16.side_effect = OSError("No such device")
    await _closing_driver(transport).close()
    assert transport.method_calls[-1] == call.close()


def _rx_buf(nframes: int) -> bytes:
    """nframes NORMAL_RX packets: 24-B desc (pkt_len=28), 24-B MPDU + 4-B FCS, padded to 8."""
    packet = struct.pack("<I", 28) + bytes(20) + b"\x08" + bytes(27) + bytes(4)
    return packet * nframes


def _rx_driver(mocker) -> Rtl8821auDkmsDriver:
    transport = RTL8821AUDkmsTransport(mocker.Mock())
    transport._in_ep = 0x84
    return Rtl8821auDkmsDriver(transport)


@pytest.mark.parametrize("length", [0, 23, MAX_RECVBUF_SZ + 1])
def test_short_transfer_dropped(mocker, length):
    drv = _rx_driver(mocker)
    drv.transport.continual_io_error = 3
    loop = MagicMock()
    assert drv.usb_read_port_complete(loop, 0, bytes(length)) is True
    loop.call_soon_threadsafe.assert_not_called()
    assert drv.transport.continual_io_error == 3


def test_a_good_rx_transfer_resets_the_continual_io_error_count(mocker):
    drv = _rx_driver(mocker)
    drv.transport.continual_io_error = 4
    assert drv.usb_read_port_complete(MagicMock(), 0, bytes(24)) is True
    assert drv.transport.continual_io_error == 0


@pytest.mark.parametrize("err, resubmit, drv_stopped", [
    (errno.EPROTO, True, False), (errno.EILSEQ, True, False), (errno.ETIME, True, False),
    (ECOMM, True, False), (errno.EOVERFLOW, True, False), (errno.EIO, True, False),
    (errno.EINVAL, False, True), (errno.EPIPE, False, True), (errno.ENODEV, False, True),
    (errno.ESHUTDOWN, False, True), (errno.ENOENT, False, True),
    (errno.EINTR, False, False),
])
def test_rx_error_classes(mocker, err, resubmit, drv_stopped):
    drv = _rx_driver(mocker)
    assert drv.usb_read_port_complete(MagicMock(), -err, b"") is resubmit
    assert drv.transport.drv_stopped is drv_stopped
    assert drv.transport.continual_io_error == 1
    assert drv.transport.surprise_removed is False


def test_rx_fifth_error_in_a_row_marks_the_device_removed(mocker):
    drv = _rx_driver(mocker)
    for _ in range(4):
        assert drv.usb_read_port_complete(MagicMock(), -errno.EPROTO, b"") is True
    assert drv.transport.surprise_removed is False
    drv.usb_read_port_complete(MagicMock(), -errno.EPROTO, b"")
    assert drv.transport.surprise_removed is True
    assert drv.usb_read_port_complete(MagicMock(), 0, _rx_buf(1)) is False


def test_rx_backpressure_counts_frames(mocker):
    drv = _rx_driver(mocker)
    loop = MagicMock()
    for _ in range(3):
        drv.usb_read_port_complete(loop, 0, _rx_buf(100))
    queued = [c.args[1] for c in loop.call_soon_threadsafe.call_args_list]
    assert [len(q) for q in queued] == [100, 100, NR_RECVFRAME - 200]
    drv.usb_read_port_complete(loop, 0, _rx_buf(1))
    assert loop.call_soon_threadsafe.call_count == 3
    drv._dispatch(queued[0])
    drv.usb_read_port_complete(loop, 0, _rx_buf(100))
    assert len(loop.call_soon_threadsafe.call_args_list[-1].args[1]) == 100


def test_reader_resubmits_then_reports_the_device_lost(mocker):
    drv = _rx_driver(mocker)
    drv._rx_thread = MagicMock()
    lost = MagicMock()
    drv.register_disconnect_callback(lost)
    io_error = usb.core.USBError("io", errno=errno.EIO)
    drv.transport.dev.read.side_effect = [io_error] * 4 + [_rx_buf(1)] + [io_error] * 5
    loop = MagicMock()
    drv.usb_read_port(loop)
    assert drv.transport.dev.read.call_count == 10
    assert drv.transport.surprise_removed is True
    assert loop.call_soon_threadsafe.call_args_list[-1] == call(lost, io_error)


async def test_close_stops_and_joins_the_reader(mocker):
    drv = _rx_driver(mocker)
    rx_thread = MagicMock()
    drv._rx_thread = rx_thread
    await drv.close()
    assert drv.transport.drv_stopped is True
    rx_thread.join.assert_called_once_with()
    assert drv._rx_thread is None
