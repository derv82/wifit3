"""rt2500usb RX dispatch: driver-specific decode (parse_rx_urb) wiring fed to
the shared RxReaderThread. (Thread/loop hand-off: tests/chips/test_rx_reader.py.)"""
import errno
from unittest.mock import MagicMock

import pytest
import usb.core

import wifit3.chips.rt2500usb.driver as drv


def _rx(has_fcs_error=False, mpdu=b"mpdu", rssi=-40):
    o = MagicMock()
    o.has_fcs_error = has_fcs_error
    o.mpdu = mpdu
    o.rssi_dbm = rssi
    return o


def test_rx_dispatch_parses_and_fires_callback(monkeypatch):
    d = drv.RT2500USBDriver(MagicMock())
    d.transport.device_enabled_radio = True
    monkeypatch.setattr(drv, "parse_rx_urb",
                        lambda buf, rssi_offset, bitrates: _rx() if buf == b"BULK" else None)
    monkeypatch.setattr(
        drv.WlanFrameParser, "parse_80211_frame",
        staticmethod(lambda mpdu, rssi: {"type": "beacon", "rssi": rssi}),
    )
    got = []
    d.register_rx_callback(got.append)
    d._rx_dispatch(b"BULK")
    assert got == [{"type": "beacon", "rssi": -40}]


def test_rx_dispatch_drops_fcs_error(monkeypatch):
    d = drv.RT2500USBDriver(MagicMock())
    d.transport.device_enabled_radio = True
    monkeypatch.setattr(drv, "parse_rx_urb", lambda buf, rssi_offset, bitrates: _rx(has_fcs_error=True))
    got = []
    d.register_rx_callback(got.append)
    d._rx_dispatch(b"BULK")
    assert got == []  # FCS-error frame must not reach the callback


@pytest.mark.parametrize("present, enabled_radio", [(False, True), (True, False)])
def test_rx_dispatch_drops_unless_present_and_enabled_radio(present, enabled_radio, monkeypatch):
    # rt2x00dev.c:746-748
    d = drv.RT2500USBDriver(MagicMock())
    d.transport.device_present = present
    d.transport.device_enabled_radio = enabled_radio
    monkeypatch.setattr(drv, "parse_rx_urb", lambda buf, rssi_offset, bitrates: _rx())
    monkeypatch.setattr(drv.WlanFrameParser, "parse_80211_frame", staticmethod(lambda mpdu, rssi: {}))
    got = []
    d.register_rx_callback(got.append)
    d._rx_dispatch(b"BULK")
    assert got == []


@pytest.mark.parametrize("error_number, device_present", [(errno.ENODEV, False), (errno.EPIPE, True)])
def test_rx_read_error_clears_device_present_as_check_usb_error(error_number, device_present, monkeypatch):
    # rt2x00usb.c:416-418; the error still reaches the shared reader
    d = drv.RT2500USBDriver(MagicMock())
    d.transport.device_started = True

    def failing_read(dev, ep):
        raise usb.core.USBError("read failed", errno=error_number)

    monkeypatch.setattr(drv, "read_rx_burst", failing_read)
    with pytest.raises(usb.core.USBError):
        d._rx_read_once()
    assert d.transport.device_present is device_present


@pytest.mark.parametrize("channel, bitrates", [
    (None, drv.rt2x00_supported_rates), (1, drv.rt2x00_supported_rates), (36, drv.rt2x00_supported_rates[4:]),
])
def test_rx_dispatch_looks_up_signal_in_curr_band_bitrates(channel, bitrates, monkeypatch):
    # rt2x00dev.c:710, 1053-1073
    d = drv.RT2500USBDriver(MagicMock())
    d.transport.device_enabled_radio = True
    d.current_channel = channel
    got = []
    monkeypatch.setattr(drv, "parse_rx_urb", lambda buf, rssi_offset, bitrates: got.append(bitrates))
    d._rx_dispatch(b"BULK")
    assert got == [bitrates]
