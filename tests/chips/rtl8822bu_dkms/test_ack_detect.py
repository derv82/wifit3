"""rtl8822bu_dkms TX-ACK detection: the RX tap that counts the AP's link-layer ACKs to a MAC
we inject as, plus the inject descriptor's HW ACK-retry wiring. No hardware (synthetic frames).

enable_monitor leaves RXFLTMAP1's ACK bit off; ``_enable_rx_acks`` sets it. The tap lives in
``_dispatch`` (the parser drops the ACK before the callback).
The tally and arming live on the ``Driver`` base (``record_ack`` / ``enable_rx_acks`` / ``acks_seen``)."""
import struct
from unittest.mock import MagicMock

from wifit3.chips.rtl8822bu_dkms.constants import BIT_CTRLFLT13EN, REG_RXFLTMAP1
from wifit3.chips.rtl8822bu_dkms.driver import Rtl8822buDkmsDriver


def _ack_buf(ra: bytes) -> bytes:
    """A bulk-IN buffer with one frame: a 14-B on-wire ACK to ``ra`` (10-B MPDU + 4-B HW FCS,
    which iter_frames strips). 24-B rx_desc: rxdw0 pkt_len=14, no drvinfo/shift."""
    desc = bytearray(24)
    struct.pack_into("<I", desc, 0, 14)         # rxdw0: pkt_len=14, all flags clear
    mpdu = bytearray(10)
    mpdu[0] = 0xD4                              # FC: ACK control subtype
    mpdu[4:10] = ra                            # addr1 / RA
    return bytes(desc) + bytes(mpdu) + b"\x00\x00\x00\x00"


def _deauth(ta: bytes = bytes.fromhex("020000000001")) -> bytes:
    """A 26-B deauth: FC=0xC0, addr1 (RA), addr2 (TA=our injected source), addr3, seqctl, reason."""
    return (b"\xc0\x00\x00\x00" + bytes.fromhex("aabbccddeeff") + ta
            + bytes.fromhex("aabbccddeeff") + b"\x00\x00" + b"\x07\x00")


def _driver() -> Rtl8822buDkmsDriver:
    d = Rtl8822buDkmsDriver(MagicMock())
    d._parsed = []
    d.register_rx_callback(d._parsed.append)
    d._regs = {REG_RXFLTMAP1: 0xFFFF & ~BIT_CTRLFLT13EN}   # as enable_monitor leaves it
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
    assert d._parsed == []          # an ACK is never handed to the frame parser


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
    d._dispatch(_ack_buf(ra))       # never enabled -> _ack_detect_on stays False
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
    assert d._regs[REG_RXFLTMAP1] == 0xFFFF
    await d.disable_rx_acks()
    assert d._regs[REG_RXFLTMAP1] == 0xFFFF & ~BIT_CTRLFLT13EN


def test_stamp_tx_seq_is_identity():
    d = _driver()
    frame = _deauth()
    assert d._stamp_tx_seq(frame) is frame      # Realtek HW-stamps; frame goes out unchanged


async def test_inject_builds_descriptor_with_hw_retry_limit():
    d = _driver()
    frame = _deauth()
    await d.inject_frame(frame)   # base entry -> _stamp_tx_seq -> _inject_frame
    sent = d.transport.usb_write_port.call_args.args[1]
    rty = (int.from_bytes(sent[0x10:0x14], "little") >> 18) & 0x3F   # RTS_DATA_RTY_LMT
    assert rty == 12
    assert sent[48:] == frame        # HW-stamp: 48-B descriptor then the frame unchanged
