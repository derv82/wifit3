"""rt5372 RX decode against rt2x00usb_interrupt_rxdone / rt2800usb_fill_rxdone / rt2800_process_rxwi /
rt2x00lib_rxdone. The captures never replay bulk-IN, so these URBs are synthetic; expected values follow the C."""
import struct
from types import SimpleNamespace
from unittest.mock import MagicMock

import wifit3.chips.rt5372.driver as drv
from wifit3.chips.rt5372.constants import RX_FLAG_FAILED_FCS_CRC, RXD_W0_CRC_ERROR, RXD_W0_L2PAD
from wifit3.chips.rt5372.rx import read_rx_burst, rt2x00lib_rxdone

EV = SimpleNamespace(rssi_offset_bg=(0, 0, 0))
T = MagicMock(device_present=True, device_enabled_radio=True)
BEACON = (bytes([0x80, 0x00, 0, 0]) + b"\xff" * 6 + bytes.fromhex("020000000001") * 2 + bytes(2)
          + bytes(8) + b"\x64\x00\x01\x00" + b"\x00\x04test")


def _urb(frame: bytes, size: int, *, rxd_w0: int = 0, rxwi_w2: int = 0x28, rx_pkt_len: int | None = None) -> bytes:
    rxwi = struct.pack("<4I", size << 16, 0, rxwi_w2, 0)
    body = rxwi + frame + bytes(-len(frame) & 3)
    if rx_pkt_len is None:
        rx_pkt_len = len(body)
    return struct.pack("<I", rx_pkt_len) + body + struct.pack("<I", rxd_w0) + bytes(4)


def test_qos_data_l2pad_removed():
    header = bytes([0x88, 0x00]) + bytes(range(2, 26))
    payload = bytes(range(100, 140))
    frame, _ = rt2x00lib_rxdone(T, _urb(header + b"\xee\xee" + payload, 26 + 40, rxd_w0=RXD_W0_L2PAD), EV, 0)
    assert frame == header + payload


def test_24_byte_header_has_no_l2pad():
    mpdu = bytes([0x80, 0x00]) + bytes(range(2, 60))
    frame, _ = rt2x00lib_rxdone(T, _urb(mpdu, len(mpdu), rxd_w0=RXD_W0_L2PAD), EV, 0)
    assert frame == mpdu


def test_size_past_rx_pkt_len_passes_short_frame():
    mpdu = bytes([0x80, 0x00]) + bytes(range(2, 40))
    frame, _ = rt2x00lib_rxdone(T, _urb(mpdu, 60), EV, 0)
    assert frame == mpdu


def test_crc_error_frame_kept_with_flag():
    mpdu = bytes([0x80, 0x00]) + bytes(range(2, 40))
    frame, rxdesc = rt2x00lib_rxdone(T, _urb(mpdu, len(mpdu), rxd_w0=RXD_W0_CRC_ERROR), EV, 0)
    assert frame == mpdu
    assert rxdesc.flags & RX_FLAG_FAILED_FCS_CRC


def test_dispatch_drops_crc_error_frame():
    d = drv.RT5372Driver(MagicMock(device_present=True, device_enabled_radio=True, lna_gain=0))
    d._eeprom = EV
    parsed = []
    d.register_rx_callback(parsed.append)
    d._dispatch(_urb(BEACON, len(BEACON), rxd_w0=RXD_W0_CRC_ERROR))
    assert parsed == []


def test_dispatch_drops_short_urb():
    d = drv.RT5372Driver(MagicMock(device_present=True, device_enabled_radio=True, lna_gain=0))
    d._eeprom = EV
    parsed = []
    d.register_rx_callback(parsed.append)
    d._dispatch(_urb(BEACON, len(BEACON))[:-8])        # ends before the RXD
    assert parsed == []


def test_drops():
    assert rt2x00lib_rxdone(T, b"\x00\x00\x00", EV, 0) is None
    assert rt2x00lib_rxdone(T, _urb(bytes(24), 0), EV, 0) is None
    assert rt2x00lib_rxdone(T, _urb(bytes(24), 3841), EV, 0) is None
    assert rt2x00lib_rxdone(T, _urb(bytes(24), 24, rx_pkt_len=3841), EV, 0) is None


def test_drops_without_enabled_radio():
    t = MagicMock(device_present=True, device_enabled_radio=False)
    assert rt2x00lib_rxdone(t, _urb(bytes(24), 24), EV, 0) is None


def test_rssi_wraps_as_s8():
    # base_val -12 - offset0 10 - lna_gain 120 - rssi0 1 = -143, s8 113; rssi1/rssi2 raw 0 -> -128.
    _, rxdesc = rt2x00lib_rxdone(T, _urb(bytes(24), 24, rxwi_w2=0x01), SimpleNamespace(rssi_offset_bg=(10, 0, 0)), 120)
    assert rxdesc.rssi == 113


def test_read_rx_burst_reads_frame_size():
    dev = MagicMock()
    dev.read.return_value = b"\x00" * 8
    read_rx_burst(dev, 0x81)
    dev.read.assert_called_once_with(0x81, 3840 + 4 + 16, 100)
