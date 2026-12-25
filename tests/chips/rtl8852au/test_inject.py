"""rtl8852au injected frames. The captures only hold probe requests to one AP on channel 1."""
import asyncio
import errno
import struct

import pytest
import usb.core

from wifit3.chips.rtl8852au.state import rtw89_vif_link

from .test_fw_download import ENODEV, EPIPE, TIMEOUT, FwCard

AP, STATION, DESTINATION = (bytes([2, 0, 0, 0, 0, i]) for i in (1, 2, 3))
BROADCAST = b"\xFF" * 6
EAPOL = bytes.fromhex("aaaa03000000888e")
WD_LEN = 48
BAND_2G, BAND_5G = 0, 1


def _frame(fc, addr1, addr2, addr3, body=b"", seq_ctrl=0x1230):
    return bytes.fromhex(fc) + b"\x3A\x01" + addr1 + addr2 + addr3 + struct.pack("<H", seq_ctrl) + body


AUTH = _frame("b000", AP, STATION, AP, bytes(6))
WEP_DATA = _frame("0841", AP, STATION, BROADCAST, bytes(40))
# Printed by the C's TX path (core.c:1273, usb.c:402) and mac80211's (tx.c:2305), compiled with gcc:
# band, frame, endpoint, the descriptor's dwords 0, 2 and 3 of the body and 0, 1 and 4 of the info.
C_URBS = {
    "auth": (BAND_2G, AUTH, 0x05, (0x480485, 0x24001E, 0x123, 0x40000400, 0x90000000, 0x88000001)),
    "broadcast deauth": (BAND_5G, _frame("c000", BROADCAST, AP, AP, b"\x07\x00"), 0x05,
                         (0x480485, 0x24001A, 0x123, 0x40040400, 0x90000000, 0x80000001)),
    "null": (BAND_5G, _frame("4801", AP, STATION, AP), 0x05,
             (0x480485, 0x240018, 0x123, 0x40040400, 0x90000000, 0x88000001)),
    "EAPOL": (BAND_5G, _frame("0801", AP, STATION, AP, EAPOL + bytes(99)), 0x09,
              (0x406480, 0x83, 0x2123, 0x40040400, 0x90040000, 0x88000001)),
    "WEP to the AP": (BAND_2G, WEP_DATA, 0x09, (0x406480, 0x40, 0x123, 0x40000400, 0x90000000, 0x88000001)),
    "WEP broadcast": (BAND_2G, _frame("0842", BROADCAST, AP, STATION, bytes(40)), 0x09,
                      (0x406480, 0x40, 0x123, 0x40000400, 0x90000000, 0x80000001)),
    "QoS data, TID 5": (BAND_5G, _frame("8801", AP, STATION, DESTINATION, b"\x05\x00" + bytes(60)), 0x0B,
                        (0x426C80, 0x840056, 0x123, 0x40040400, 0x90040000, 0x88000001)),
    "4-address QoS data, TID 2": (BAND_2G, _frame("8803", AP, STATION, DESTINATION, AP + b"\x02\x00" + bytes(60)), 0x0B,
                                  (0x428480, 0x82005C, 0x123, 0x40000400, 0x90000000, 0x88000001)),
    "RTS": (BAND_2G, bytes.fromhex("b4003a01") + AP + STATION, 0x09,
            (0x404480, 0x860010, 0, 0x40000400, 0x90000000, 0x88000001)),
}


@pytest.fixture
def card():
    card = FwCard()
    card.driver.rtwdev.pure_monitor_mode_vif = rtw89_vif_link(0, 0)
    return card


@pytest.mark.parametrize("name", C_URBS)
async def test_the_urb_of_each_frame_type(name, card):
    band, frame, endpoint, (body0, body2, body3, info0, info1, info4) = C_URBS[name]
    card.driver.rtwdev.hal.chanctx[0].chan.band_type = band
    await card.driver._inject_frame(frame)
    descriptor = struct.pack("<12I", body0, 0, body2, body3, 0, 0, info0, info1, 0, 0x400, info4, 0)
    assert card.bulk == [(endpoint, descriptor + frame)]


@pytest.mark.parametrize("length, transfers", [(463, [511]), (464, [512, 0]), (465, [513]), (976, [1024, 0])])
async def test_a_frame_that_fills_its_last_usb_packet_ends_with_an_empty_one(length, transfers, card):
    await card.driver.inject_frame(WEP_DATA[:24] + bytes(length - 24))
    assert [len(data) for _, data in card.bulk] == transfers


@pytest.mark.parametrize("error", [EPIPE, TIMEOUT, 20])
async def test_a_failed_write_drops_that_frame_only(error, card, caplog):
    card.bulk_errors = {1: error}
    await card.driver.inject_frame(AUTH)
    assert "write port txch 8 failed" in caplog.text
    await card.driver.inject_frame(WEP_DATA)
    assert [endpoint for endpoint, _ in card.bulk] == [0x05, 0x09]


async def test_an_unplugged_card_raises_enodev(card):
    card.bulk_errors = {1: ENODEV}
    for _ in range(2):
        with pytest.raises(usb.core.USBError) as e:
            await card.driver.inject_frame(AUTH)
        assert e.value.errno == errno.ENODEV
    assert len(card.bulk) == 1


async def test_a_frame_before_connect_and_one_shorter_than_its_header_are_dropped(card, caplog):
    await card.driver.inject_frame(AUTH[:23])
    card.driver.rtwdev.pure_monitor_mode_vif = None
    await card.driver.inject_frame(AUTH)
    assert card.bulk == []
    assert "dropped a frame of 23 bytes" in caplog.text
    assert "tx: find no vif designated link" in caplog.text


async def test_the_sequence_number_goes_up_in_the_frame_and_the_descriptor(card):
    card.driver._tx_seq = 0xFFE
    block_ack_request = bytes.fromhex("84000000") + AP + STATION + bytes.fromhex("04001000") + b"tail"
    second_fragment = _frame("0845", AP, STATION, BROADCAST, bytes(40), seq_ctrl=0x1231)
    for frame in WEP_DATA, block_ack_request, second_fragment:
        await card.driver.inject_frame(frame)
    urbs = [data for _, data in card.bulk]
    assert [urb[WD_LEN + 22:WD_LEN + 24].hex() for urb in (urbs[0], urbs[2])] == ["f0ff", "0100"]
    assert [struct.unpack_from("<I", urb, 12)[0] & 0xFFF for urb in (urbs[0], urbs[2])] == [0xFFF, 0]
    assert urbs[1][WD_LEN:] == block_ack_request


async def test_a_frame_does_not_wait_for_a_tune(card):
    async with card.driver.rtwdev.wiphy_lock:
        await asyncio.wait_for(card.driver.inject_frame(AUTH), 10)
    assert len(card.bulk) == 1
