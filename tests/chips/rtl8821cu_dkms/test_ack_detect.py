"""rtl8821cu_dkms TX-ACK detection: the RX tap that counts the AP's link-layer ACKs to a
MAC we inject as, plus the inject descriptor's HW ACK-retry wiring. No hardware (synthetic frames).

set_opmode_monitor leaves RXFLTMAP1's ACK bit off; ``_enable_rx_acks`` sets it. The tap lives in
``_dispatch`` (raw frames), before the parser drops the ACK control frame. The tally and arming
live on the ``Driver`` base (``record_ack`` / ``enable_rx_acks`` / ``acks_seen``)."""
import struct
from unittest.mock import MagicMock

from wifit3.chips.rtl8821cu_dkms import led, mac, tx
from wifit3.chips.rtl8821cu_dkms.driver import Rtl8821cuDkmsDriver


def _ack_buf(ra: bytes) -> bytes:
    """A bulk-IN buffer with one NORMAL_RX packet: a 14-B on-wire ACK to ``ra`` (10-B MPDU
    + 4-B HW FCS, which iter_frames strips). 24-B RX desc: rxdw0 pkt_len=14, no drvinfo/shift."""
    desc = bytearray(24)
    struct.pack_into("<I", desc, 0, 14)         # rxdw0: pkt_len=14, all flags clear
    mpdu = bytearray(10)
    mpdu[0] = 0xD4                              # FC: ACK control subtype
    mpdu[4:10] = ra                            # addr1 / RA
    return bytes(desc) + bytes(mpdu) + b"\x00\x00\x00\x00"


def _mgmt_frame(ta: bytes = bytes.fromhex("020000000001")) -> bytes:
    """A 24-B deauth: FC=0xC0, addr1 (RA), addr2 (TA=our injected source), addr3, seqctl."""
    return (b"\xc0\x00\x00\x00" + bytes.fromhex("aabbccddeeff") + ta
            + bytes.fromhex("aabbccddeeff") + b"\x00\x00")


def _driver() -> Rtl8821cuDkmsDriver:
    d = Rtl8821cuDkmsDriver(MagicMock())
    d.transport.cck_new_agc = False             # RSSI decode is skipped for the ACK (physt=0) anyway
    d.transport.UsbBulkOutSize = 512
    d._parsed = []
    d.register_rx_callback(d._parsed.append)
    d._regs = {mac.REG_RXFLTMAP1: 0xFFFF & ~mac.BIT_CTRLFLT13EN}   # as set_opmode_monitor leaves it
    d.transport.read16 = d._regs.__getitem__
    d.transport.write16 = d._regs.__setitem__
    return d


async def test_tap_counts_ack_to_our_mac():
    d = _driver()
    ra = bytes.fromhex("020000000001")
    await d.enable_rx_acks()                    # arms the base tally (clears _our_tx_macs)
    d._our_tx_macs.add(ra)
    d._dispatch(_ack_buf(ra))
    assert d.acks_seen(ra) == 1
    assert d._parsed == []                      # an ACK is never handed to the frame parser


async def test_tap_ignores_ack_to_foreign_mac():
    d = _driver()
    ra = bytes.fromhex("aabbccddeeff")
    await d.enable_rx_acks()
    d._dispatch(_ack_buf(ra))                   # armed, but ra is not one of ours
    assert d.acks_seen(ra) == 0


def test_tap_off_by_default():
    d = _driver()
    ra = bytes.fromhex("020000000001")
    d._our_tx_macs.add(ra)
    d._dispatch(_ack_buf(ra))                   # never enabled -> _ack_detect_on stays False
    assert d.acks_seen(ra) == 0


async def test_disable_rx_acks_stops_the_tally():
    d = _driver()
    ra = bytes.fromhex("020000000001")
    await d.enable_rx_acks()
    d._our_tx_macs.add(ra)
    await d.disable_rx_acks()
    d._dispatch(_ack_buf(ra))
    assert d.acks_seen(ra) == 0


async def test_enable_rx_acks_sets_and_disable_clears_the_ack_filter_bit():
    d = _driver()
    await d.enable_rx_acks()
    assert d._regs[mac.REG_RXFLTMAP1] == 0xFFFF
    await d.disable_rx_acks()
    assert d._regs[mac.REG_RXFLTMAP1] == 0xFFFF & ~mac.BIT_CTRLFLT13EN


async def test_inject_lights_the_led_then_turns_it_off():
    d = _driver()
    d.transport.usb_write_port = lambda bulkout_id, pkt: None
    regs = {led.REG_LED_CFG + 2: 1 << 3}                      # cfg_wl_led leaves the LED off
    writes: list[int] = []
    d.transport.read8 = regs.__getitem__
    d.transport.write8 = lambda a, v: (writes.append(v), regs.__setitem__(a, v))
    await d.inject_frame(_mgmt_frame())
    await d._tx_led_task
    assert writes == [0, 1 << 3]                              # 0x4e[3] active-low: on, then off


def test_stamp_tx_seq_is_identity():
    d = _driver()
    frame = _mgmt_frame()
    assert d._stamp_tx_seq(frame) is frame      # Realtek HW-stamps; frame goes out unchanged


async def test_inject_builds_descriptor_with_hw_retry_limit():
    d = _driver()
    sent: list[bytes] = []
    d.transport.usb_write_port = lambda bulkout_id, pkt: sent.append(pkt)
    frame = _mgmt_frame()
    await d.inject_frame(frame)   # base entry -> _stamp_tx_seq -> _inject_frame
    assert len(sent) == 1
    pkt = sent[0]
    rty = (int.from_bytes(pkt[0x10:0x14], "little") >> 18) & 0x3F   # RTS_DATA_RTY_LMT
    assert rty == 6
    raid = (int.from_bytes(pkt[0x04:0x08], "little") >> 16) & 0x1F
    assert raid == tx.RATEID_IDX_B               # rtw_mlme_ext.c:7761 rtw_get_mgntframe_raid(WIRELESS_11B)
    assert pkt[tx.TXDESC_SIZE:] == frame         # HW-stamp: payload byte-for-byte unchanged


async def test_inject_data_frame_takes_the_monitor_frame_raid():
    d = _driver()
    sent: list[bytes] = []
    d.transport.usb_write_port = lambda bulkout_id, pkt: sent.append(pkt)
    await d.inject_frame(b"H" + _mgmt_frame()[1:])   # FC 0x48: null data
    raid = (int.from_bytes(sent[0][0x04:0x08], "little") >> 16) & 0x1F
    assert raid == tx.RATEID_IDX_VHT_1SS         # rtw_xmit.c:4973-4976, rtw_mlme_ext.c:7651-7652
