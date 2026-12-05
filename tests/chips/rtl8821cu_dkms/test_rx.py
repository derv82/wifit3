"""rtl8821cu_dkms RX RSSI decode — the CCK old-AGC LNA-gain table selection (H3).

The old-AGC CCK RSSI uses a per-card LNA-gain table keyed on cck_agc_report_type: 1 (BTG, the
rfe-0x22 reference) -> the 16-entry table_1; 0 (WLG/WLA) -> the 8-entry table_0.
[SRC] phydm_cck_rssi_8821c phydm_hal_api8821c.c:42-60 / phydm_cck_lna_bit_num_chk phydm.c:178-185.
"""
import struct

from wifit3.chips.rtl8821cu_dkms import rx


def _cck_phystatus(lna_idx: int, vga_idx: int) -> bytes:
    """A CCK (page-0) Jaguar-2 phy-status: byte0 nibble 0, byte13 = vga[4:0] | lna_l<<5,
    byte14 bit7 = lna_h. decode_rssi reads bytes 13/14 for the old-AGC LNA/VGA."""
    b = bytearray(16)
    b[13] = (vga_idx & 0x1F) | ((lna_idx & 0x7) << 5)
    b[14] = ((lna_idx >> 3) & 0x1) << 7
    return bytes(b)


def test_cck_rssi_btg_uses_table_1():
    # report_type 1 (BTG): table_1[4] = -6, minus 2*vga(0).
    rssi = rx.decode_rssi(_cck_phystatus(lna_idx=4, vga_idx=0), cck_new_agc=False, cck_report_type=1)
    assert rssi == -6


def test_cck_rssi_wlg_uses_table_0():
    # report_type 0 (WLG/WLA): table_0[4] = -31, minus 2*vga(0).
    rssi = rx.decode_rssi(_cck_phystatus(lna_idx=4, vga_idx=0), cck_new_agc=False, cck_report_type=0)
    assert rssi == -31


def test_cck_rssi_vga_backoff_applies():
    # -6 (table_1[4]) - 2*3 = -12.
    rssi = rx.decode_rssi(_cck_phystatus(lna_idx=4, vga_idx=3), cck_new_agc=False, cck_report_type=1)
    assert rssi == -12


def _rx_pkt(dw0: int, body: bytes, c2h: bool = False) -> bytes:
    """One aggregated RX packet: 24-B desc (dw0, dw2 BIT28 = C2H) + body, padded to 8 B."""
    desc = bytearray(24)
    struct.pack_into("<I", desc, 0, dw0)
    struct.pack_into("<I", desc, 8, (1 << 28) if c2h else 0)
    pkt = bytes(desc) + body
    return pkt + bytes(-len(pkt) % 8)


_MPDU = b"\x80\x00" + bytes(22) + bytes(4)        # 24-B beacon header + 4-B FCS


def test_crc_error_ends_the_walk():
    # recvbuf2recvframe rtl8821cu_recv.c:107-113: the crc-error packet ends the buffer.
    buf = _rx_pkt((1 << 14) | len(_MPDU), _MPDU) + _rx_pkt(len(_MPDU), _MPDU)
    assert list(rx.iter_frames(buf)) == []


def test_c2h_desc_ignores_normal_rx_fields(mocker):
    # rtl8821c_rxdesc2attribute: C2H leaves crc/drvinfo/shift 0, so stride = 24 + pkt_len.
    handler = mocker.patch.object(rx, "c2h_pre_handler_rtl8821c")
    c2h = _rx_pkt((1 << 14) | (3 << 16) | (1 << 24) | 8, bytes(8), c2h=True)
    buf = c2h + _rx_pkt(len(_MPDU), _MPDU)
    assert list(rx.iter_frames(buf)) == [(_MPDU[:-4], 0)]
    handler.assert_called_once_with(buf, len(buf))


def test_c2h_fw_debug_message_is_printed(caplog):
    # 0xFF / C2H_SUB_CMD_ID_C2H_DBG -> get_c2h_dbg_88xx: "[RTKFW, SEQ=%d]: %s".
    content = b"\x01hello\n\x00"
    c2h = bytes([0xFF, 0x05, 0x00, len(content)]) + content
    with caplog.at_level("INFO", logger=rx.__name__):
        assert list(rx.iter_frames(_rx_pkt(len(c2h), c2h, c2h=True))) == []
    assert "[HALMAC][RTKFW, SEQ=1]: hello" in caplog.messages


def test_phy_status_page_3_keeps_reset_power():
    # phydm_rx_physts_2nd_type: no case for page 3, recv_signal_power stays -110.
    assert rx.decode_rssi(bytes([0x03, 0x50]) + bytes(14), cck_new_agc=False) == -110
