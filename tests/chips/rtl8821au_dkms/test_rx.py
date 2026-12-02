import struct

from wifit3.chips.rtl8821au_dkms import rx


def _desc(pkt_len: int, *, crc: int = 0, icv: int = 0, drvinfo_sz: int = 0,
          shift_sz: int = 0, physt: int = 0, rpt_sel: int = 0, rate: int = 0) -> bytes:
    desc = bytearray(rx.RXDESC_SIZE)
    dw0 = (pkt_len & 0x3FFF) | (crc << 14) | (icv << 15) | ((drvinfo_sz // 8) << 16)
    dw0 |= (shift_sz & 0x3) << 24
    dw0 |= (physt & 0x1) << 26
    dw2 = (rpt_sel & 0x1) << 28
    dw3 = rate & 0x7F
    struct.pack_into("<I", desc, 0, dw0)
    struct.pack_into("<I", desc, 8, dw2)
    struct.pack_into("<I", desc, 12, dw3)
    return bytes(desc)


def _pkt(mpdu_with_fcs: bytes, *, drvinfo_sz: int = 0, shift_sz: int = 0,
         physt: int = 0, rate: int = 0, drvinfo: bytes = b"") -> bytes:
    drvinfo = drvinfo.ljust(drvinfo_sz, b"\0")
    return (_desc(len(mpdu_with_fcs), drvinfo_sz=drvinfo_sz, shift_sz=shift_sz,
                  physt=physt, rate=rate)
            + drvinfo + (b"\0" * shift_sz) + mpdu_with_fcs)


def test_query_rx_desc_fields():
    d = rx.query_rx_desc(_desc(0x1234, crc=1, icv=1, drvinfo_sz=32, shift_sz=2,
                               physt=1, rpt_sel=1, rate=0x0C))
    assert d.pkt_len == 0x1234
    assert d.crc_err and d.icv_err
    assert d.drvinfo_sz == 32 and d.shift_sz == 2
    assert d.physt and d.rpt_sel
    assert d.data_rate == 0x0C


def test_iter_frames_single_strips_fcs():
    mpdu = bytes(range(30))
    out = list(rx.iter_frames(_pkt(mpdu + b"\xde\xad\xbe\xef"), True))
    assert out == [(mpdu, rx._RSSI_UNKNOWN)]


def test_crc_error_ends_aggregate():
    first = bytes(range(20))
    good = bytes(range(40))
    bad = bytes(range(20))
    first_pkt = _pkt(first + b"\0" * rx.FCS_LEN)
    good_pkt = _pkt(good + b"\0" * rx.FCS_LEN)
    for crc, icv in ((1, 0), (0, 1)):
        bad_pkt = _desc(len(bad) + rx.FCS_LEN, crc=crc, icv=icv) + bad + b"\0" * rx.FCS_LEN
        frames = [f for f, _ in rx.iter_frames(first_pkt + bad_pkt + good_pkt, True)]
        assert frames == [first]


def test_iter_frames_skips_firmware_report():
    body = bytes(range(24))
    pkt = _desc(len(body) + rx.FCS_LEN, rpt_sel=1) + body + b"\0" * rx.FCS_LEN
    assert list(rx.iter_frames(pkt, True)) == []


def test_iter_frames_uses_drvinfo_for_rssi():
    mpdu = b"WXYZ"
    drvinfo = bytes([0, 0, 0, 0, 0x80, 0])
    (frame, rssi), = rx.iter_frames(
        _pkt(mpdu + b"\0" * rx.FCS_LEN, drvinfo_sz=32, physt=1, rate=4, drvinfo=drvinfo), True)
    assert frame == mpdu
    assert rssi == 0x40 - 110


def test_pwdb_unshifted_on_test_chip():
    drvinfo = bytes([0, 0, 0, 0, 0x50, 0])
    pkt = _pkt(b"WXYZ" + bytes(rx.FCS_LEN), drvinfo_sz=32, physt=1, rate=4, drvinfo=drvinfo)
    (_, rssi), = rx.iter_frames(pkt, False)
    assert rssi == 0x50 - 110
    (_, rssi), = rx.iter_frames(pkt, True)
    assert rssi == 0x28 - 110
    assert rx.decode_rssi(drvinfo, 4, False) == 0x50 - 110
    assert rx.decode_rssi(drvinfo, 4, True) == 0x28 - 110


def test_c2h_dispatched(mocker, caplog):
    c2h = bytes([rx.C2H_FW_SCAN_COMPLETE, 7, 0xAA])
    mpdu = bytes(range(30))
    c2h_pkt = _desc(len(c2h), rpt_sel=1) + c2h + b"\0" * 5     # pkt_len not FCS-trimmed; _RND8 pad
    pre_hdl = mocker.spy(rx, "rtw_hal_c2h_pkt_pre_hdl")
    caplog.set_level("DEBUG", logger=rx.__name__)
    assert list(rx.iter_frames(c2h_pkt + _pkt(mpdu + bytes(rx.FCS_LEN)), True)) == [(mpdu, rx._RSSI_UNKNOWN)]
    pre_hdl.assert_called_once_with(c2h)
    assert "FW Scan Complete" in caplog.text

    def dispatch(buf: bytes) -> str:
        caplog.clear()
        rx.rtw_hal_c2h_pkt_pre_hdl(buf)
        return caplog.text

    assert "ack_tx not set" in dispatch(bytes([rx.C2H_CCX_TX_RPT, 0, 0]))
    assert "C2H_TXBF" in dispatch(bytes([rx.C2H_TXBF, 0, 0]))
    assert "IQK offload finish" in dispatch(bytes([rx.C2H_IQK_FINISH, 0, 0]))
    assert "c2h_defeature_dbg_hdl: 0x5A" in dispatch(bytes([rx.C2H_DEFEATURE_DBG, 0, 0x5A]))
    assert "phydm C2H id=0x0c" in dispatch(bytes([rx.PHYDM_C2H_RA_RPT, 0, 1, 2, 3]))
    assert "unknown" not in dispatch(bytes([rx.C2H_BT_INFO, 0, 0]))
    assert "unknown" not in dispatch(bytes([rx.C2H_EXTEND, 0, 9]))
    assert "unknown C2H(0x16)" in dispatch(bytes([0x16, 0, 0]))
    assert "unknown C2H(0xff, 0x09)" in dispatch(bytes([rx.C2H_EXTEND, 0, 9] + [0] * 12))   # plen > 12
    assert "parse fail" in dispatch(bytes([rx.C2H_FW_SCAN_COMPLETE, 0]))
    assert "parse fail" in dispatch(bytes(257))
