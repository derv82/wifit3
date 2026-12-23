"""rtl8852au RX status and frame delivery (core.c:4043-4072, 4401-4597) for descriptors the captures don't have: failed
FCS, 5 GHz legacy rates, short descriptors and runts, plus the hold for the PPDU status."""
import struct

import pytest

from wifit3.chips.rtl8852au.constants import (
    NL80211_RATE_INFO_HE_GI_0_8, NL80211_RATE_INFO_HE_GI_1_6, NL80211_RATE_INFO_HE_GI_3_2, RATE_INFO_BW_20,
    RATE_INFO_BW_40, RATE_INFO_BW_80, RATE_INFO_BW_160, RX_ENC_FLAG_SHORT_GI, RX_ENC_HE, RX_ENC_HT, RX_ENC_LEGACY,
    RX_ENC_VHT, RX_FLAG_AMPDU_DETAILS, RX_FLAG_DECRYPTED, RX_FLAG_FAILED_FCS_CRC, RX_FLAG_MACTIME_START,
    RX_FLAG_NO_SIGNAL_VAL,
)
from wifit3.chips.rtl8852au.driver import RTL8852AUDriver
from wifit3.chips.rtl8852au.tables import rtw89_channels_5ghz

from .test_power_on import Card

AP, STATION = bytes([2, 0, 0, 0, 0, 1]), bytes([2, 0, 0, 0, 0, 2])
FCS = b"\xAA\xBB\xCC\xDD"
MGNT, CTRL, DATA = 0, 1, 2
A1_MATCH, SW_DEC, HW_DEC, AMPDU, CRC32_ERR, ICV_ERR = (1 << bit for bit in (0, 1, 2, 3, 9, 10))
ACK = b"\xD4\x00\x00\x00" + STATION


def _beacon(ssid):
    return (b"\x80\x00\x00\x00" + b"\xFF" * 6 + AP + AP + bytes(14) + bytes([0, len(ssid)]) + ssid
            + b"\x01\x01\x82")


def _data(addr1=STATION):
    return b"\x08\x02\x00\x00" + addr1 + AP + AP + bytes(2) + b"payload!"


def _packet(frame, frame_type=MGNT, ppdu_cnt=0, rate=0, gi_ltf=0, bw=0, dword3=0, tsf=0, long=True):
    """A WIFI packet with its FCS, padded to the 8-byte stride."""
    skb = frame + FCS if frame else b""
    dword1 = ppdu_cnt << 4 | rate << 16 | gi_ltf << 25 | bw << 30
    packet = struct.pack("<4I", len(skb) | long << 31, dword1, tsf, dword3)
    packet += struct.pack("<4I", frame_type, 0, 0, 0) if long else b""
    packet += skb
    return packet + bytes(-len(packet) % 8)


@pytest.fixture
async def driver(monkeypatch):
    async def _chip_info_setup(driver, progress_cb):
        pass
    monkeypatch.setattr(RTL8852AUDriver, "_chip_info_setup", _chip_info_setup)
    driver = Card().driver
    await driver._bringup()
    return driver


@pytest.fixture
def packets(driver):
    received = []
    driver.register_rx_callback(received.append)
    return received


@pytest.fixture
def statuses(driver):
    received = []
    driver.rtwdev.ieee80211_rx_napi = lambda skb, rx_status: received.append(rx_status)
    return received


def _receive(driver, *buffers):
    driver._rx_reader._dispatch_batch(list(buffers))


async def test_frames_without_a_ppdu_status_arrive_with_the_next_ppdu(driver, packets):
    _receive(driver, _packet(_beacon(b"one"), ppdu_cnt=3) + _packet(_data(), DATA, ppdu_cnt=3))
    assert packets == []
    _receive(driver, _packet(_beacon(b"two"), ppdu_cnt=4))
    assert [packet.raw for packet in packets] == [_beacon(b"one"), _data()]
    assert [packet.rssi for packet in packets] == [-100, -100]
    _receive(driver, _packet(ACK, CTRL, ppdu_cnt=5))
    assert packets[2].ssid == "two"


async def test_a_short_descriptor_frame_is_not_held(driver, packets):
    _receive(driver, _packet(_beacon(b"now"), long=False))
    assert [packet.ssid for packet in packets] == ["now"]


@pytest.mark.parametrize("error", [CRC32_ERR, ICV_ERR])
async def test_a_failed_fcs_drops_only_its_own_frame(error, driver, packets):
    _receive(driver, _packet(_beacon(b"bad"), dword3=error) + _packet(_beacon(b"good")) + _packet(ACK, CTRL, 1))
    assert [packet.ssid for packet in packets] == ["good"]


@pytest.mark.parametrize("length", range(5))
async def test_a_runt_is_dropped(length, driver, packets, caplog):
    skb = bytes(length)
    runt = struct.pack("<4I", len(skb), 0, 0, 0) + skb
    _receive(driver, runt + bytes(-len(runt) % 8) + _packet(_beacon(b"next"), long=False))
    assert [packet.ssid for packet in packets] == ["next"]
    assert "raised" not in caplog.text


async def test_a_callback_that_raises_loses_no_other_frame(driver):
    received = []

    def callback(packet):
        received.append(packet.ssid)
        raise RuntimeError

    driver.register_rx_callback(callback)
    _receive(driver, _packet(_beacon(b"one"), long=False) + _packet(_beacon(b"two"), long=False))
    assert received == ["one", "two"]


async def test_acks_are_counted_only_while_enabled_and_never_delivered(driver, packets):
    _receive(driver, _packet(ACK, CTRL))
    assert driver.acks_seen(STATION) == 0
    await driver.enable_rx_acks()
    await driver.inject_frame(b"\x08\x01\x00\x00" + AP + STATION + AP + bytes(2))
    _receive(driver, _packet(ACK, CTRL) + _packet(ACK, CTRL, dword3=CRC32_ERR))
    assert driver.acks_seen(STATION) == 1
    assert packets == []


@pytest.mark.parametrize("rate, encoding, rate_idx, nss", [
    (0x003, RX_ENC_LEGACY, 3, 0), (0x00B, RX_ENC_LEGACY, 11, 0),    # CCK 11M, OFDM 54M: the hardware's values
    (0x08F, RX_ENC_HT, 15, 0), (0x119, RX_ENC_VHT, 9, 2), (0x18B, RX_ENC_HE, 11, 1),
])
async def test_the_rate_on_2_ghz(rate, encoding, rate_idx, nss, driver, statuses):
    _receive(driver, _packet(ACK, CTRL, rate=rate))
    [status] = statuses
    assert (status.encoding, status.rate_idx, status.nss) == (encoding, rate_idx, nss)
    assert (status.freq, status.band) == (2412, 0)


@pytest.mark.parametrize("rate, rate_idx", [(0x003, 0), (0x004, 0), (0x00B, 7), (0x085, 5)])
async def test_the_rate_on_5_ghz_counts_from_ofdm_6m(rate, rate_idx, driver, statuses):
    driver.rtwdev.hal.chanctx[0].chandef.chan = rtw89_channels_5ghz[0]
    _receive(driver, _packet(ACK, CTRL, rate=rate))
    [status] = statuses
    assert (status.rate_idx, status.freq, status.band) == (rate_idx, 5180, 1)


@pytest.mark.parametrize("gi_ltf, he_gi", [
    (0, NL80211_RATE_INFO_HE_GI_3_2), (1, NL80211_RATE_INFO_HE_GI_0_8), (2, NL80211_RATE_INFO_HE_GI_1_6),
    (3, NL80211_RATE_INFO_HE_GI_0_8), (4, NL80211_RATE_INFO_HE_GI_1_6), (5, NL80211_RATE_INFO_HE_GI_0_8),
    (6, NL80211_RATE_INFO_HE_GI_3_2),
])
@pytest.mark.parametrize("rate, short_gi", [(0x000, 0), (0x080, 1), (0x100, 1), (0x180, 0)])
async def test_the_guard_interval(rate, short_gi, gi_ltf, he_gi, driver, statuses):
    _receive(driver, _packet(ACK, CTRL, rate=rate, gi_ltf=gi_ltf))
    [status] = statuses
    assert status.he_gi == he_gi
    assert status.enc_flags == (RX_ENC_FLAG_SHORT_GI if short_gi and gi_ltf else 0)


@pytest.mark.parametrize("bw, rate_info_bw", enumerate((RATE_INFO_BW_20, RATE_INFO_BW_40, RATE_INFO_BW_80,
                                                       RATE_INFO_BW_160)))
async def test_the_bandwidth(bw, rate_info_bw, driver, statuses):
    _receive(driver, _packet(ACK, CTRL, bw=bw))
    assert statuses[0].bw == rate_info_bw


@pytest.mark.parametrize("dword3, flag", [
    (0, 0), (CRC32_ERR, RX_FLAG_FAILED_FCS_CRC), (ICV_ERR | HW_DEC, RX_FLAG_FAILED_FCS_CRC),
    (HW_DEC | A1_MATCH, RX_FLAG_DECRYPTED), (HW_DEC | SW_DEC, 0), (AMPDU, RX_FLAG_AMPDU_DETAILS),
])
async def test_the_flags(dword3, flag, driver, statuses):
    _receive(driver, _packet(ACK, CTRL, ppdu_cnt=6, dword3=dword3, tsf=0xDEADBEEF))
    [status] = statuses
    assert status.flag == flag | RX_FLAG_MACTIME_START | RX_FLAG_NO_SIGNAL_VAL
    assert status.mactime == 0xDEADBEEF
    assert status.ampdu_reference == (6 if dword3 & AMPDU else 0)


async def test_the_traffic_counters_take_unicast_data_frames(driver, statuses):
    frames = _packet(_data(), DATA) + _packet(_data(b"\xFF" * 6), DATA) + _packet(_beacon(b"x")) + _packet(ACK, CTRL, 1)
    _receive(driver, frames)
    assert len(statuses) == 4
    assert driver.rtwdev.stats.rx_cnt == 1
    assert driver.rtwdev.stats.rx_unicast == len(_data()) + len(FCS)
