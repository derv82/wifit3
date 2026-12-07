"""rt5572 RX decode against rt2800usb_fill_rxdone / rt2800_process_rxwi / rt2x00lib_rxdone.
The captures never replay bulk-IN, so these URBs are synthetic; expected values follow the C."""
import struct
from unittest.mock import MagicMock

import wifit3.chips.rt5572.driver as drv
from wifit3.chips.rt5572.constants import RXD_W0_L2PAD, RXWI_DESC_SIZE_6WORDS
from wifit3.chips.rt5572.rx import RssiCal, parse_rx_urb

RXWI_SIZE = RXWI_DESC_SIZE_6WORDS


def _urb(frame: bytes, size: int, *, rxd_w0: int = 0, rxwi_w1: int = 0, rxwi_w2: int = 0x28,
         rx_pkt_len: int | None = None) -> bytes:
    rxwi = struct.pack("<6I", size << 16, rxwi_w1, rxwi_w2, 0, 0, 0)
    body = rxwi + frame + bytes(-len(frame) & 3)
    if rx_pkt_len is None:
        rx_pkt_len = len(body)
    return struct.pack("<I", rx_pkt_len) + body + struct.pack("<I", rxd_w0) + bytes(4)


def _parse(urb: bytes, rssi_cal: RssiCal | None = None):
    return parse_rx_urb(urb, rxwi_size=RXWI_SIZE, rssi_cal=rssi_cal)


def test_qos_data_l2pad_removed():
    header = bytes([0x88, 0x00]) + bytes(range(2, 26))
    payload = bytes(range(100, 140))
    rx = _parse(_urb(header + b"\xee\xee" + payload, 26 + 40, rxd_w0=RXD_W0_L2PAD))
    assert rx.mpdu == header + payload


def test_qos_data_htc_l2pad_after_30_byte_header():
    header = bytes([0x88, 0x80]) + bytes(range(2, 30))       # Order bit: +HT Control
    payload = bytes(range(100, 140))
    rx = _parse(_urb(header + b"\xee\xee" + payload, 30 + 40, rxd_w0=RXD_W0_L2PAD))
    assert rx.mpdu == header + payload


def test_24_byte_header_has_no_l2pad():
    frame = bytes([0x80, 0x00]) + bytes(range(2, 60))
    rx = _parse(_urb(frame, len(frame), rxd_w0=RXD_W0_L2PAD))
    assert rx.mpdu == frame


def test_size_past_rx_pkt_len_passes_short_frame():
    frame = bytes([0x80, 0x00]) + bytes(range(2, 40))
    rx = _parse(_urb(frame, 60))
    assert rx.mpdu == frame


def test_one_byte_mpdu_kept():
    rx = _parse(_urb(b"\x80", 1))
    assert rx.mpdu == b"\x80"


def test_drops():
    assert _parse(b"\x00\x00\x00") is None
    assert _parse(_urb(bytes(24), 0)) is None
    assert _parse(_urb(bytes(24), 3841)) is None
    assert _parse(_urb(bytes(24), 24, rx_pkt_len=3841)) is None


def test_rx_dispatch_drops_short_urb():
    beacon = (bytes([0x80, 0x00, 0, 0]) + b"\xff" * 6 + bytes.fromhex("020000000001") * 2 + bytes(2)
              + bytes(8) + b"\x64\x00\x01\x00" + b"\x00\x04test")
    d = drv.RT5572Driver(MagicMock())
    d._rxwi_size = RXWI_SIZE
    got = []
    d.register_rx_callback(got.append)
    d._rx_dispatch(_urb(beacon, len(beacon))[:-8])     # ends before the RXD
    assert got == []


def test_rssi_wraps_as_s8():
    # base_val -12 - offset0 10 - lna_gain 120 - rssi0 1 = -143, s8 113; rssi1/rssi2 raw 0 -> -128.
    rx = _parse(_urb(bytes(24), 24, rxwi_w2=0x01), RssiCal(offset0=10, lna_gain=120))
    assert rx.rssi_dbm == 113


def test_cck_signal_drops_short_preamble_bit():
    rx = _parse(_urb(bytes(24), 24, rxwi_w1=0x0B << 16))          # PHYMODE 0 = RATE_MODE_CCK
    assert rx.mcs == 0x03
    rx = _parse(_urb(bytes(24), 24, rxwi_w1=(1 << 30) | (0x0B << 16)))   # RATE_MODE_OFDM
    assert rx.mcs == 0x0B
