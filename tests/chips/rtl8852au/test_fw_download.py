"""rtl8852au H2C and firmware download paths the captures don't reach (usb.c:264-396, fw.c:191-620, 1837-2261,
mac.c:4133-4210, 7423-7461)."""
import errno
import struct
import time
from types import SimpleNamespace

import pytest
import usb.core
import usb.util

from wifit3.chips.rtl8852au import firmware
from wifit3.chips.rtl8852au.constants import CHIP_CAV, RTW89_FLAG_POWERON, RTW89_FW_NORMAL
from wifit3.chips.rtl8852au.tx import rtw89_h2c_tx
from wifit3.errors import BringUpError

from .test_firmware_recognize import _mfw
from .test_power_on import Card
from .test_probe import Interface

READ = 0xC0
PLATFORM_ENABLE = 0x0088
WCPU_FW_CTRL, DBG_PORT_SEL, WDE_INI_STATUS, PLE_INI_STATUS = 0x01E0, 0x00C0, 0x8D00, 0x9100
PATH_RDY = 0x06                             # H2C_PATH_RDY | FWDL_PATH_RDY
INIT_RDY = 7
SYS_WL_EFUSE_CTRL, AUTOLOAD_SUS = 0x000A, 0x20
C2HREG_DATA0, H2CREG_CTRL, C2HREG_CTRL = 0x8150, 0x8160, 0x8164
PHY_CAP_2T2R = (2 << 16 | 3, 3 << 8 | 2, 0, 0)    # C2H id 3; RX NSS 2; 802.11ax, TX NSS 2; no antenna counts
H2C_EP = 0x07                               # out_pipe[bulkout_id[12]] = out_pipe[2]
CODE, SECURITY = 2, 9
SECURE_KEY0, SECURE_KEY1 = (0xFF, 0x7F), (0xFF, 0x6E)   # test_power_on.py: secure boot, mss_idx 0 / 1
EPIPE = usb.core.USBError("Pipe error", errno=errno.EPIPE)
ENODEV = usb.core.USBError("No such device", errno=errno.ENODEV)
TIMEOUT = usb.core.USBTimeoutError("Operation timed out", errno=errno.ETIMEDOUT)
ELEMENTS = 0x15CB30     # where the elements start in the shipped file: 16-byte aligned, after its last suit
SHORT = 512     # what pyusb returns when a transfer times out partway


class FwCard(Card):
    """A card whose WCPU answers R_AX_WCPU_FW_CTRL byte reads with path_rdy and the download status, and a
    register H2C with the words in phycap. A suit comes in a file with elements, by default the shipped ones."""

    def __init__(self, suit=None, elements=None, status=INIT_RDY, path_rdy=PATH_RDY, maxpacket=512, **kwargs):
        super().__init__(**kwargs)
        self.regs |= {WDE_INI_STATUS: 3, PLE_INI_STATUS: 3, SYS_WL_EFUSE_CTRL: AUTOLOAD_SUS}
        self.phycap = PHY_CAP_2T2R
        self.fw_ctrl = status << 5 | path_rdy
        self.fw_ctrl_reads = 0
        self.pc_reads = 0
        self.bulk = []
        self.bulk_errors = {}       # nth write -> the exception it raises or the short count it returns
        self.dev.write.side_effect = self._write
        self.driver.rtwdev.parse(Interface(
            SimpleNamespace(bEndpointAddress=ep, bmAttributes=usb.util.ENDPOINT_TYPE_BULK, wMaxPacketSize=maxpacket)
            for ep in (0x84, 0x05, 0x06, 0x07, 0x09, 0x0A, 0x0B, 0x0C)))
        if suit is not None:
            req = self.driver.rtwdev.fw.req
            file = _mfw((CHIP_CAV, RTW89_FW_NORMAL, 0, suit))
            req.firmware = file + bytes(-len(file) % 16) + (elements or req.firmware[ELEMENTS:])

    def _ctrl_transfer(self, reqtype, request, value, index, data, timeout):
        if (reqtype, value, index, data) == (READ, WCPU_FW_CTRL, 0, 1):
            self.fw_ctrl_reads += 1
            return bytes([self.fw_ctrl])
        self.pc_reads += (reqtype, value, index) == (READ, DBG_PORT_SEL, 0)
        done = super()._ctrl_transfer(reqtype, request, value, index, data, timeout)
        if reqtype != READ and value | index << 16 == H2CREG_CTRL and self.phycap:
            reply = struct.pack("<4I", *self.phycap)
            self.regs |= dict(zip(range(C2HREG_DATA0, C2HREG_DATA0 + 16), reply))
            self.regs |= {H2CREG_CTRL: 0, C2HREG_CTRL: 1}
        return done

    def _write(self, endpoint, data, timeout):
        self.bulk.append((endpoint, bytes(data)))
        error = self.bulk_errors.get(len(self.bulk), len(data))
        if isinstance(error, Exception):
            raise error
        return error

    def payloads(self):
        """Every H2C without its descriptor, which must be the C's: CHANNEL_DMA 12, FW_DL past the header H2C."""
        out = []
        for i, (endpoint, data) in enumerate(self.bulk):
            desc = struct.unpack("<6I", data[:24])
            assert endpoint == H2C_EP
            assert desc == (12 << 16 | bool(i) << 20, 0, len(data) - 24, 0, 0, 0)
            out.append(data[24:])
        return out


@pytest.fixture(autouse=True)
def _clock(monkeypatch):
    now = iter(range(10**9))
    monkeypatch.setattr(time, "perf_counter", lambda: next(now) / 100)
    monkeypatch.setattr(time, "sleep", lambda seconds: None)


def _section(kind, body, mssc=0, checksum=False):
    """(section header, content); the 8 checksum bytes aren't in SEC_SIZE."""
    size = len(body) - 8 * checksum
    return struct.pack("<4I", 0x20000000, kind << 24 | checksum << 28 | size, mssc, 0), body


def _suit_v0(*sections, w7=0, dynhdr=b"", tail=b""):
    """sections: (header, content + MSSC area)."""
    hdr_len = 32 + 16 * len(sections) + len(dynhdr)
    header = struct.pack("<8I", 0, 0, 0, hdr_len << 16, 0, 0, len(sections) << 8, w7)
    return header + b"".join(h for h, _ in sections) + dynhdr + b"".join(b for _, b in sections) + tail


def _suit_v1(*sections, w6=0):
    header = struct.pack("<12I", 0, 0, 0, 1 << 24, 0, 0, len(sections) << 8 | w6, 0, 8, 9, 10, 11)
    return header + b"".join(h for h, _ in sections) + b"".join(b for _, b in sections)


def _key_pool(keys, rmp_tbl, defen=1, signature=b"MSSKPOOL"):
    """struct rtw89_fw_mss_pool_hdr (fw.h:696) for 1 device type, 1 customer and 8 key numbers."""
    return struct.pack("<8sIIB3xBBHHHI", signature, 32, 32 + len(rmp_tbl), defen, 0, 1, len(keys), 1, 8, 0) \
        + rmp_tbl + b"".join(keys)


@pytest.mark.parametrize("status, error, message", [
    (2, "EINVAL", "fw checksum fail"), (3, "EINVAL", "fw security fail"), (4, "EINVAL", "fw cv not match"),
    (0, "EBUSY", "fw unexpected status 0"),
])
async def test_a_firmware_that_does_not_start_is_downloaded_five_times_then_fails(status, error, message, caplog):
    card = FwCard(_suit_v0(_section(CODE, b"code")), status=status)
    with pytest.raises(BringUpError, match=error):
        await card.driver._bringup()
    assert len(card.bulk) == 5 * 2
    assert caplog.text.count(message) == 5
    assert card.pc_reads == 5 * 15
    assert card.fw_ctrl_reads / 5 == pytest.approx(100, abs=5)      # 1 s of the 10 ms clock
    assert card.driver.rtwdev.flags == set()
    assert card.writes[-1] == (0x00AF, b"\x80")     # powered off again: MAC_AX_NOTIFY_PWR_MAJOR


async def test_the_path_ready_poll_counts_3200_tries_of_1_us():
    card = FwCard(_suit_v0(_section(CODE, b"code")), path_rdy=0)
    with pytest.raises(BringUpError, match="ETIMEDOUT"):
        await card.driver._bringup()
    assert card.bulk == []
    assert card.fw_ctrl_reads / 5 == pytest.approx(3200, abs=2)


async def test_a_cpu_that_stays_enabled_fails_before_any_download():
    card = FwCard()
    ctrl_transfer = card.dev.ctrl_transfer.side_effect

    def stuck_cpu(reqtype, request, value, index, data, timeout):
        if (reqtype, value, index, data) == (READ, PLATFORM_ENABLE, 0, 4):
            return bytes([0x02, 0, 0, 0])       # WCPU_EN
        return ctrl_transfer(reqtype, request, value, index, data, timeout)

    card.dev.ctrl_transfer.side_effect = stuck_cpu
    with pytest.raises(BringUpError, match="EFAULT"):
        await card.driver._bringup()
    assert card.bulk == []
    assert card.pc_reads == 0


async def test_an_h2c_that_would_end_on_a_multiple_of_512_gets_4_zero_bytes():
    body = bytes(range(1, 245)) * 2         # 488 + the 24-byte descriptor = 512
    card = FwCard(_suit_v0(_section(CODE, body)))
    await card.driver._bringup()
    assert card.payloads()[1] == body + bytes(4)


async def test_the_header_goes_without_its_dynamic_part_and_with_the_part_size():
    section = _section(CODE, bytes(100) + b"checksum", checksum=True)
    card = FwCard(_suit_v0(section, w7=1 << 16 | 0x7F8, dynhdr=struct.pack("<2I", 8, 0)))
    await card.driver._bringup()
    header, body = card.payloads()
    assert struct.unpack("<2I", header[:8]) == (3 << 2 | 1, len(header))
    assert struct.unpack("<8I", header[8:40])[7] == 1 << 16 | 2020
    assert header[40:] == section[0]
    assert body == section[1]


SECURITY_HDR, SECURITY_BODY = _section(SECURITY, bytes(64), 0xFF)


@pytest.mark.parametrize("suit", [
    pytest.param(_suit_v0(_section(CODE, b"code"), tail=b"x"), id="v0 size"),
    pytest.param(_suit_v0(_section(CODE, b"code"), w7=1 << 16, dynhdr=struct.pack("<2I", 12, 0)), id="dynamic header"),
    pytest.param(_suit_v0(), id="no section"),
    pytest.param(_suit_v0(*[_section(CODE, b"code")] * 11), id="11 sections"),
    pytest.param(_suit_v1(_section(CODE, b"code"))[:-1], id="v1 size"),
    pytest.param(_suit_v1((SECURITY_HDR, SECURITY_BODY + _key_pool([], bytes(9), signature=b"MSSKPOOK"))),
                 id="MSS signature"),
])
async def test_a_malformed_firmware_fails_after_five_tries(suit):
    card = FwCard(suit)
    with pytest.raises(BringUpError, match="EINVAL"):
        await card.driver._bringup()
    assert card.bulk == []
    assert card.pc_reads == 5 * 15


async def test_secure_boot_copies_the_cards_key_over_the_end_of_the_security_section():
    keys = [bytes([0xA0 + i]) * 512 for i in range(2)]
    header, body = _section(SECURITY, b"s" * 960, mssc=2)
    card = FwCard(_suit_v0((header, body + keys[0] + keys[1]), w7=5 << 18), efuse=SECURE_KEY1)
    await card.driver._bringup()
    assert card.payloads()[1] == b"s" * 448 + keys[1]
    idmem = [int.from_bytes(data, "little") & 0x0F800000 for addr, data in card.writes if addr == WCPU_FW_CTRL]
    assert idmem[-2:] == [5 << 24, 5 << 24 | 1 << 23]       # IDMEM_SHARE_MODE_RECORD, then its valid bit


async def test_without_secure_boot_the_security_section_goes_unchanged():
    header, body = _section(SECURITY, b"s" * 960, mssc=2)
    card = FwCard(_suit_v0((header, body + bytes(1024))))
    await card.driver._bringup()
    assert card.payloads()[1] == body


async def test_secure_boot_fails_when_the_file_has_no_key_for_the_card():
    card = FwCard(_suit_v0(_section(SECURITY, b"s" * 960)), efuse=SECURE_KEY0)
    with pytest.raises(BringUpError, match="EFAULT"):
        await card.driver._bringup()


async def test_header_v1_sends_one_formatted_security_section_with_the_key_the_remap_table_picks():
    """Key number 1 is bit 1 of the remap table: 0b11 puts one key before it. The second section is a duplicate."""
    keys = [bytes([0xB0 + i]) * 512 for i in range(2)]
    pool = _key_pool(keys, bytes([0b11]) + bytes(8))
    first, second = _section(SECURITY, bytes(700), 0xFF), _section(SECURITY, bytes(600), 0xFF)
    code = _section(CODE, b"c" * 2021)
    card = FwCard(_suit_v1((first[0], first[1] + pool), (second[0], second[1] + pool), code), efuse=SECURE_KEY1)
    await card.driver._bringup()
    header, *bodies = card.payloads()
    words = struct.unpack("<12I", header[8:56])
    assert words[6:] == (2 << 8, 2020, 8, 9, 10, 11)
    assert header[56:] == first[0] + code[0]
    assert bodies == [bytes(700 - 512) + keys[1], b"c" * 2020, b"c"]


async def test_header_v1_skips_a_security_section_without_a_key_for_the_card():
    section = _section(SECURITY, bytes(700), 0xFF)
    code = _section(CODE, b"code")
    pool = _key_pool([bytes(512)], bytes([0b01]) + bytes(8))
    card = FwCard(_suit_v1((section[0], section[1] + pool), code), efuse=SECURE_KEY1)
    await card.driver._bringup()
    header, *bodies = card.payloads()
    assert header[56:] == code[0]
    assert bodies == [b"code"]


async def test_a_failed_bulk_out_is_logged_and_the_download_goes_on(caplog):
    card = FwCard(_suit_v0(_section(CODE, bytes(5000))))
    card.bulk_errors = {2: EPIPE}
    await card.driver._bringup()
    assert len(card.bulk) == 4
    assert f"write port txch 12 failed: {-errno.EPIPE}" in caplog.text


@pytest.mark.parametrize("error", [TIMEOUT, SHORT])
async def test_a_chunk_that_times_out_restarts_the_download(error, caplog):
    card = FwCard(_suit_v0(_section(CODE, bytes(5000))))
    card.bulk_errors = {3: error}
    await card.driver._bringup()
    assert [len(data) for _, data in card.bulk] == [80, 2044, 2044] + [80, 2044, 2044, 984]
    assert caplog.text.count(f"write port txch 12 failed: {-errno.ETIMEDOUT}") == 1
    assert card.pc_reads == 15


async def test_a_card_that_stops_taking_chunks_fails_after_one_chunk_per_try():
    card = FwCard(_suit_v0(_section(CODE, bytes(5000))))
    card.bulk_errors = dict.fromkeys(range(2, 100, 2), TIMEOUT)
    with pytest.raises(BringUpError, match="ETIMEDOUT"):
        await card.driver._bringup()
    assert len(card.bulk) == 5 * 2


@pytest.mark.parametrize("error", [TIMEOUT, SHORT])
def test_a_command_that_times_out_is_logged_and_not_an_error(error, caplog):
    card = FwCard()
    card.driver.rtwdev.flags.add(RTW89_FLAG_POWERON)
    card.bulk_errors = {1: error}
    assert firmware.rtw89_fw_h2c_raw_with_hdr(card.driver.rtwdev, 0x10, 0x02, bytes(600), False, False) == 0
    assert f"write port txch 12 failed: {-errno.ETIMEDOUT}" in caplog.text


async def test_an_unplug_during_the_download_raises_enodev():
    card = FwCard(_suit_v0(_section(CODE, bytes(5000))))
    card.bulk_errors = {2: ENODEV}
    with pytest.raises(usb.core.USBError) as e:
        await card.driver._bringup()
    assert e.value.errno == errno.ENODEV
    assert len(card.bulk) == 2


def test_an_h2c_header_counts_up_and_asks_for_an_ack_every_fourth_time():
    card = FwCard()
    rtwdev = card.driver.rtwdev
    rtwdev.flags.add(RTW89_FLAG_POWERON)
    rtwdev.fw.h2c_seq = 252
    for _ in range(5):
        assert firmware.rtw89_fw_h2c_raw_with_hdr(rtwdev, 0x10, 0x02, b"\x55" * 4, False, True) == 0
    headers = [struct.unpack("<2I", data[24:32]) for _, data in card.bulk]
    assert [hdr0 for hdr0, _ in headers] == [seq << 24 | 0x02 << 8 | 0x10 << 2 | 2 for seq in (252, 253, 254, 255, 0)]
    assert [hdr1 for _, hdr1 in headers] == [12 | 1 << 15 | (not i % 4) << 14 for i in range(5)]


def test_a_transfer_that_fills_its_last_packet_ends_with_an_empty_one():
    card = FwCard(maxpacket=64)
    card.driver.rtwdev.flags.add(RTW89_FLAG_POWERON)
    rtw89_h2c_tx(card.driver.rtwdev, bytes(40), False)
    rtw89_h2c_tx(card.driver.rtwdev, bytes(41), False)
    assert [(endpoint, len(data)) for endpoint, data in card.bulk] == [(H2C_EP, 64), (H2C_EP, 0), (H2C_EP, 65)]


def test_an_h2c_is_dropped_while_the_mac_is_off():
    card = FwCard()
    assert rtw89_h2c_tx(card.driver.rtwdev, bytes(4), False) == 0
    assert card.bulk == []
