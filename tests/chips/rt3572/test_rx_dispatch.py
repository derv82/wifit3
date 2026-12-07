"""rt3572 RX dispatch: driver-specific decode (parse_rx_urb) wiring fed to
the shared RxReaderThread. (Thread/loop hand-off: tests/chips/test_rx_reader.py.)"""
import struct
from unittest.mock import MagicMock

import wifit3.chips.rt3572.driver as drv


def _rx(has_fcs_error=False, mpdu=b"mpdu", rssi=-40):
    o = MagicMock()
    o.has_fcs_error = has_fcs_error
    o.mpdu = mpdu
    o.rssi_dbm = rssi
    return o


def test_rx_dispatch_parses_and_fires_callback(monkeypatch):
    d = drv.RT3572Driver(MagicMock())
    monkeypatch.setattr(drv, "parse_rx_urb",
                        lambda buf, rxwi_size, rssi_cal: _rx() if buf == b"BULK" else None)
    monkeypatch.setattr(
        drv.WlanFrameParser, "parse_80211_frame",
        staticmethod(lambda mpdu, rssi: {"type": "beacon", "rssi": rssi}),
    )
    got = []
    d.register_rx_callback(got.append)
    d._rx_dispatch(b"BULK")
    assert got == [{"type": "beacon", "rssi": -40}]


def test_rx_dispatch_drops_fcs_error(monkeypatch):
    d = drv.RT3572Driver(MagicMock())
    monkeypatch.setattr(drv, "parse_rx_urb", lambda buf, rxwi_size, rssi_cal: _rx(has_fcs_error=True))
    got = []
    d.register_rx_callback(got.append)
    d._rx_dispatch(b"BULK")
    assert got == []


def test_rx_dispatch_drops_short_urb():
    beacon = (bytes([0x80, 0x00, 0, 0]) + b"\xff" * 6 + bytes.fromhex("020000000001") * 2 + bytes(2)
              + bytes(8) + b"\x64\x00\x01\x00" + b"\x00\x04test")
    rxwi = struct.pack("<4I", len(beacon) << 16, 0, 0x28, 0)
    urb = struct.pack("<I", len(rxwi) + len(beacon)) + rxwi + beacon     # ends before the RXD
    d = drv.RT3572Driver(MagicMock())
    got = []
    d.register_rx_callback(got.append)
    d._rx_dispatch(urb)
    assert got == []
