"""rtl8852au C2H packets (fw.c:9630-9746, mac.c:5505-5573, 6175-6270, phy.c:4186-4245). The
captures have no firmware log and no unknown C2H."""
import asyncio
import logging
import struct

import pytest

from wifit3.chips.rtl8852au.constants import RTW89_FLAG_RUNNING
from wifit3.chips.rtl8852au.driver import RTL8852AUDriver

from .test_power_on import Card

MAC, OUTSRC = 1, 2
INFO, OFLD = 0, 1
C2H_LOG = 2


def _c2h(category, class_, func, content=b"", length=None):
    """A bulk-IN buffer with one C2H packet. length: the header's own idea of it."""
    length = 8 + len(content) if length is None else length
    skb = struct.pack("<2I", category | class_ << 2 | func << 8, length) + content
    return struct.pack("<4I", len(skb) | 10 << 24, 0, 0, 0) + skb


@pytest.fixture
async def card(monkeypatch):
    async def _chip_info_setup(driver, progress_cb):
        pass
    monkeypatch.setattr(RTL8852AUDriver, "_chip_info_setup", _chip_info_setup)
    card = Card()
    await card.driver._bringup()
    card.driver.rtwdev.flags.add(RTW89_FLAG_RUNNING)
    return card


def _dispatch(card, *buffers):
    card.driver._rx_reader._dispatch_batch(list(buffers))


async def test_c2hs_are_dropped_until_the_core_runs(card, caplog):
    caplog.set_level(logging.INFO)
    flags, log = card.driver.rtwdev.flags, _c2h(MAC, INFO, C2H_LOG, b"hello")
    flags.discard(RTW89_FLAG_RUNNING)
    _dispatch(card, log)
    await asyncio.sleep(0)
    assert not caplog.records
    flags.add(RTW89_FLAG_RUNNING)
    _dispatch(card, log)
    await asyncio.sleep(0)
    assert [record.getMessage() for record in caplog.records] == ["C2H log: hello"]


@pytest.mark.parametrize("c2h, message", [
    (_c2h(MAC, OFLD, 0), "MAC c2h class 1 func 0 not support"),             # NULL in the C's table
    (_c2h(MAC, INFO, 7), "MAC c2h class 0 func 7 not support"),             # past its end
    (_c2h(MAC, 2, 0), "MAC c2h class 2 func 0 not support"),
    (_c2h(OUTSRC, 2, 0), "PHY c2h class 2 func 0 not support"),
    (_c2h(OUTSRC, 0x18, 1), "PHY c2h class 24 func 1 not support"),
])
async def test_an_unknown_c2h_is_logged_once(c2h, message, card, caplog):
    caplog.set_level(logging.INFO)
    _dispatch(card, c2h, c2h)
    await asyncio.sleep(0)
    assert [record.getMessage() for record in caplog.records if "not support" in record.message] == [message]


@pytest.mark.parametrize("c2h", [
    _c2h(0, 0, 0), _c2h(3, 0, 0),                       # CAT_TEST and a category the C has no case for
    _c2h(MAC, 5, 0), _c2h(MAC, 0x1B, 0),                # FWDBG, ROLE
    _c2h(OUTSRC, 0x10, 0), _c2h(OUTSRC, 0x17, 9),       # BTC
    _c2h(MAC, INFO, 0), _c2h(MAC, INFO, 1), _c2h(MAC, OFLD, 4), _c2h(MAC, 9, 1), _c2h(OUTSRC, 8, 0), _c2h(OUTSRC, 9, 0),   # dummies
])
async def test_a_known_c2h_without_a_use_here_is_silent(c2h, card, caplog):
    caplog.set_level(logging.INFO)
    _dispatch(card, c2h)
    await asyncio.sleep(0)
    assert not caplog.records


FORMATTED = b"\xA5\xA5" + bytes(9)


@pytest.mark.parametrize("content, length, message", [
    (b"hello\0junk", None, "C2H log: hello"),
    (b"hello", 10, "C2H log: he"),                      # the header's length
    (b"hello", 0x3FFF, "C2H log: hello"),               # one longer than the packet
    (b"hello", 7, "c2h log length is wrong!"),
    (FORMATTED[:-1], None, "C2H log: \\xa5\\xa5"),      # too short for a formatted one
    (FORMATTED, None, None),
])
async def test_a_firmware_log_is_printed_after_the_buffer(content, length, message, card, caplog):
    caplog.set_level(logging.INFO)
    _dispatch(card, _c2h(MAC, INFO, C2H_LOG, content, length))
    assert not caplog.records       # not atomic: rtw89_fw_c2h_work does it
    await asyncio.sleep(0)
    assert [record.getMessage() for record in caplog.records] == ([message] if message else [])
