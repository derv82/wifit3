"""Hardware-free regression for the 8822bu_dkms RX buffer decode + jaguar2 RSSI.

RX is environment-dependent, so it is not covered by the byte-for-byte pcap differ.
These synthetic-buffer tests pin the rx_pkt_desc walk (FCS strip, C2H skip, crc/icv end)
and the jgr2 PHY-status recv_signal_power (phydm_phystatus.c:2697-2949,3014-3033,3093-3146).
"""
from unittest.mock import MagicMock

from wifit3.chips.rtl8822bu_dkms import rx
from wifit3.chips.rtl8822bu_dkms.transport import Rtl8822buTransport


def _t(rxpath=0x3, cck_new_agc=True):
    t = Rtl8822buTransport(MagicMock())
    t.rxpath = rxpath
    t.dm_dig_table.cck_new_agc = cck_new_agc
    return t


def _desc(pkt_len, drvinfo_sz=0, shift_sz=0, crc=0, icv=0, physt=0, c2h=0):
    dw0 = ((pkt_len & 0x3FFF) | (crc << 14) | (icv << 15)
           | ((drvinfo_sz // 8) << 16) | (shift_sz << 24) | (physt << 26))
    dw2 = c2h << 28
    return (dw0.to_bytes(4, "little") + b"\x00" * 4        # dw0, dw1
            + dw2.to_bytes(4, "little") + b"\x00" * 12)    # dw2, dw3..dw5 -> 24 bytes


def _pkt(payload_with_fcs, drvinfo_sz=0, shift_sz=0, drvinfo=b"", **kw):
    dv = (drvinfo + b"\x00" * drvinfo_sz)[:drvinfo_sz]
    body = (_desc(len(payload_with_fcs), drvinfo_sz, shift_sz, **kw)
            + dv + b"\x00" * shift_sz + payload_with_fcs)
    return body + b"\x00" * ((-len(body)) % 8)


def _frames(buf):
    return [f for f, _ in rx.iter_frames(_t(), buf)]


# --- rx_pkt_desc walk -------------------------------------------------------

def test_single_frame_fcs_stripped():
    assert _frames(_pkt(b"WXYZ" + b"\xde\xad\xbe\xef")) == [b"WXYZ"]


def test_aggregation_with_drvinfo_and_shift():
    p1 = _pkt(b"AAAA" + b"\x00\x00\x00\x00", drvinfo_sz=16, shift_sz=2)
    p2 = _pkt(b"BBBBBB" + b"\x00\x00\x00\x00", drvinfo_sz=8)
    assert _frames(p1 + p2) == [b"AAAA", b"BBBBBB"]


def test_c2h_skipped_next_packet_at_rnd8_of_desc_plus_pkt_len():
    # rtl8822b_rxdesc2attribute decodes only pkt_len for C2H: its drvinfo/shift fields are ignored.
    c2h = _desc(8, drvinfo_sz=8, shift_sz=2, c2h=1) + b"\x01\x02\x03\x04\x05\x06\x07\x08"
    good = _pkt(b"KEEP" + b"\x00\x00\x00\x00")
    assert _frames(c2h + good) == [b"KEEP"]


def test_crc_or_icv_error_ends_the_walk():
    good = _pkt(b"KEEP" + b"\x00\x00\x00\x00")
    crc = _pkt(b"BAD!" + b"\x00\x00\x00\x00", crc=1)
    icv = _pkt(b"BAD!" + b"\x00\x00\x00\x00", icv=1)
    assert _frames(good + crc + good) == [b"KEEP"]
    assert _frames(good + icv + good) == [b"KEEP"]


def test_fcs_only_packet_delivered_empty():
    assert _frames(_pkt(b"\xde\xad\xbe\xef") + _pkt(b"KEEP" + b"\x00\x00\x00\x00")) == [b"", b"KEEP"]


def _rssi(t, phy_sts, drvinfo_sz=32):
    (_, rssi), = rx.iter_frames(t, _pkt(b"WXYZ" + b"\x00\x00\x00\x00", drvinfo_sz=drvinfo_sz, physt=1,
                                        drvinfo=phy_sts))
    return rssi


def _cck(pwdb):
    return bytes([0, pwdb]) + b"\x00" * 30


def _ofdm(pwdb_a, pwdb_b, page=1):
    return bytes([page, pwdb_a, pwdb_b]) + b"\x00" * 29


def test_no_physt_keeps_memset_zero():
    (frame, rssi), = rx.iter_frames(_t(), _pkt(b"WXYZ" + b"\x00\x00\x00\x00", physt=0))
    assert frame == b"WXYZ" and rssi == 0


def test_cck_new_agc_pwdb_minus_110_as_s8():
    assert _rssi(_t(), _cck(43)) == -67
    assert _rssi(_t(), _cck(254)) == -112
    assert _rssi(_t(), _cck(122)) == 12


def test_cck_old_agc_is_zero_on_8822b():
    assert _rssi(_t(cck_new_agc=False), _cck(43)) == 0


def test_ofdm_max_over_rx_ant_status_paths():
    assert _rssi(_t(), _ofdm(34, 32)) == -76
    assert _rssi(_t(), _ofdm(20, 34, page=2)) == -76
    assert _rssi(_t(), _ofdm(130, 35)) == 20
    assert _rssi(_t(rxpath=0x2), _ofdm(34, 20)) == -90


def test_page_3_keeps_reset_minus_110():
    assert _rssi(_t(), _ofdm(34, 32, page=3)) == -110


def test_physt_without_drvinfo_parses_after_the_descriptor():
    (_, rssi), = rx.iter_frames(_t(), _pkt(bytes([1, 50, 60, 0]) + b"\x00\x00\x00\x00", physt=1))
    assert rssi == -50
