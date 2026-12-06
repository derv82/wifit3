"""rt3572 parse_rx_urb byte-level decode: the RXINFO/RXWI prefix strip,
L2-pad removal, and the MPDU_TOTAL_BYTE_COUNT trim. Guards the
order-of-operations that keeps EAPOL key_data intact -- remove the L2 pad
BEFORE trimming to mpdu_len (see rx.parse_rx_urb)."""
import struct

import wifit3.chips.rt3572.rx as rx
from wifit3.chips.rt3572.constants import RXD_W0_CRC_ERROR, RXD_W0_L2PAD


def _urb(frame_region: bytes, *, mpdu_len: int, rxd_w0: int = 0, rxwi_w1: int = 0,
         rxwi_w2: int = 0, rx_pkt_len: int | None = None) -> bytes:
    """Assemble a bulk-IN URB: 4B RXINFO + 16B RXWI + frame region + 4B RXD.
    MPDU_TOTAL_BYTE_COUNT sits in RXWI_W0 bits 27:16; RXINFO_W0 low bits carry
    rx_pkt_len (RXWI + frame region); RXD_W0 trails after rx_pkt_len bytes."""
    rxwi = struct.pack("<4I", mpdu_len << 16, rxwi_w1, rxwi_w2, 0)
    if rx_pkt_len is None:
        rx_pkt_len = len(rxwi) + len(frame_region)
    return (
        struct.pack("<I", rx_pkt_len)        # RXINFO_W0
        + rxwi
        + frame_region
        + struct.pack("<I", rxd_w0)          # RXD_W0
    )


# 26-byte QoS-Data header (fc0=0x88 -> DATA/QoS, fc1=0x01 -> to_ds): not
# 4-aligned, so the hw inserts the 2-byte L2 pad after it -- the EAPOL case.
_QOS_HDR = bytes([0x88, 0x01]) + bytes(24)
_BODY = bytes(range(20)) + b"\xde\xad\xbe\xef"   # 24 B; last 4 = the tail at risk
_MPDU_LEN = len(_QOS_HDR) + len(_BODY)           # 50: de-padded MPDU, no FCS


def test_l2pad_frame_keeps_body_tail():
    # [hdr][pad(2)][body][trailing] with L2PAD set. The de-pad must precede the
    # mpdu_len trim, or the last 2 body bytes (here the tail of de:ad:be:ef)
    # fall outside the window and are lost -- exactly the EAPOL clip.
    region = _QOS_HDR + b"\x00\x00" + _BODY + b"\xff\xff"
    frame = rx.parse_rx_urb(_urb(region, mpdu_len=_MPDU_LEN, rxd_w0=RXD_W0_L2PAD))
    assert frame is not None
    assert frame.mpdu == _QOS_HDR + _BODY            # pad removed, body whole
    assert frame.mpdu[-4:] == b"\xde\xad\xbe\xef"    # the tail the bug dropped


def test_no_l2pad_trims_to_mpdu_len():
    # No pad, flag clear: [hdr][body][trailing]. Trim to mpdu_len; body intact.
    region = _QOS_HDR + _BODY + b"\xff\xff"
    frame = rx.parse_rx_urb(_urb(region, mpdu_len=_MPDU_LEN, rxd_w0=0))
    assert frame is not None
    assert frame.mpdu == _QOS_HDR + _BODY


def test_crc_error_flag_surfaced():
    # rt3572 surfaces CRC via has_fcs_error (it does not drop the frame).
    region = _QOS_HDR + _BODY
    frame = rx.parse_rx_urb(_urb(region, mpdu_len=_MPDU_LEN, rxd_w0=RXD_W0_CRC_ERROR))
    assert frame is not None
    assert frame.has_fcs_error is True


def test_agc_to_rssi_subtracts_offset_and_lna():
    # raw byte 40 on path0 only; base -12, offset0 2, lna 8 -> -12-2-8-40.
    assert rx._agc_to_rssi(40, rx.RssiCal(offset0=2, lna_gain=8)) == -62
    # zero cal reproduces the old pre-EEPROM -12 - raw ballpark.
    assert rx._agc_to_rssi(40, rx.RssiCal()) == -52


def test_rssi_cal_for_channel_selects_band_and_lna():
    from wifit3.chips.rt3572.eeprom import EepromValues
    ee = EepromValues(
        mac_address=b"\x00" * 6, nic_conf0=0, nic_conf1=0, freq_offset=0,
        lna_gain_bg=8, lna_gain_a=5, rssi_bg_offset0=1, rssi_bg_offset1=2,
        rssi_bg_offset2=3, rssi_a_offset0=4, rssi_a_offset1=5, rssi_a_offset2=6,
        lna_gain_a1=7, lna_gain_a2=9,
    )
    assert rx.rssi_cal_for_channel(ee, 1) == rx.RssiCal(1, 2, 3, 8)   # 2.4: BG + LNA_BG
    assert rx.rssi_cal_for_channel(ee, 36).lna_gain == 5              # LNA_A0
    assert rx.rssi_cal_for_channel(ee, 100).lna_gain == 7            # LNA_A1
    c149 = rx.rssi_cal_for_channel(ee, 149)                          # LNA_A2 + A offsets
    assert (c149.lna_gain, c149.offset0, c149.offset1, c149.offset2) == (9, 4, 5, 6)


def test_eeprom_rssi_offset_and_lna_sanitized():
    from wifit3.chips.rt3572.eeprom import _sanitize_lna, _sanitize_rssi_offset
    assert _sanitize_rssi_offset(8) == 8
    assert _sanitize_rssi_offset(200) == 0     # abs > 10 -> junk -> 0
    assert _sanitize_lna(0x00, 5) == 5         # unburned -> default (LNA_A0)
    assert _sanitize_lna(0xFF, 5) == 5
    assert _sanitize_lna(3, 5) == 3


# The captures never replay bulk-IN: expected values below follow rt2800usb_fill_rxdone,
# rt2800_process_rxwi and rt2x00lib_rxdone.
def test_qos_data_htc_l2pad_after_30_byte_header():
    header = bytes([0x88, 0x80]) + bytes(range(2, 30))       # Order bit: +HT Control (util.c:444)
    payload = bytes(range(100, 140))
    frame = rx.parse_rx_urb(_urb(header + b"\xee\xee" + payload, mpdu_len=70, rxd_w0=RXD_W0_L2PAD))
    assert frame.mpdu == header + payload


def test_24_byte_header_has_no_l2pad():
    region = bytes([0x80, 0x00]) + bytes(range(2, 60))
    frame = rx.parse_rx_urb(_urb(region, mpdu_len=len(region), rxd_w0=RXD_W0_L2PAD))
    assert frame.mpdu == region


def test_size_past_rx_pkt_len_passes_short_frame():
    region = bytes([0x80, 0x00]) + bytes(range(2, 40))
    frame = rx.parse_rx_urb(_urb(region, mpdu_len=60))
    assert frame.mpdu == region


def test_one_byte_mpdu_kept():
    frame = rx.parse_rx_urb(_urb(b"\x80", mpdu_len=1))
    assert frame.mpdu == b"\x80"


def test_drops():
    assert rx.parse_rx_urb(b"\x00\x00\x00") is None
    assert rx.parse_rx_urb(_urb(bytes(24), mpdu_len=0)) is None
    assert rx.parse_rx_urb(_urb(bytes(24), mpdu_len=3841)) is None
    assert rx.parse_rx_urb(_urb(bytes(24), mpdu_len=24, rx_pkt_len=0)) is None
    assert rx.parse_rx_urb(_urb(bytes(24), mpdu_len=24, rx_pkt_len=3841)) is None


def test_rssi_wraps_as_s8():
    # base_val -12 - offset0 0 - lna_gain 0 - rssi0 127 = -139, s8 117; rssi1/rssi2 raw 0 -> -128.
    frame = rx.parse_rx_urb(_urb(bytes(24), mpdu_len=24, rxwi_w2=0x7F))
    assert frame.rssi_dbm == 117


def test_cck_signal_drops_short_preamble_bit():
    frame = rx.parse_rx_urb(_urb(bytes(24), mpdu_len=24, rxwi_w1=0x0B << 16))   # PHYMODE 0 = CCK
    assert frame.mcs == 0x03
    frame = rx.parse_rx_urb(_urb(bytes(24), mpdu_len=24, rxwi_w1=(1 << 30) | (0x0B << 16)))
    assert frame.mcs == 0x0B


def test_read_rx_burst_reads_frame_size(mocker):
    dev = mocker.Mock()
    dev.read.return_value = b""
    rx.read_rx_burst(dev, 0x81, 16)
    assert dev.read.call_args.args[1] == 3840 + 4 + 16     # AGGREGATION_SIZE + RXINFO + RXWI
