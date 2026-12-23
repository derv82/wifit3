"""rtl8852au RX status, PPDU status and frame delivery (core.c:1947-2479, 4043-4143, 4401-4597; rtw8852a.c:2176-2215)
for packets the captures don't have: failed FCS, 5 GHz legacy rates, short descriptors, runts and damaged statuses."""
import asyncio
import random
import struct

import pytest

from wifit3.chips.rtl8852au.constants import (
    NL80211_RATE_INFO_HE_GI_0_8, NL80211_RATE_INFO_HE_GI_1_6, NL80211_RATE_INFO_HE_GI_3_2, RATE_INFO_BW_20,
    RATE_INFO_BW_40, RATE_INFO_BW_80, RATE_INFO_BW_160, RTW89_FLAG_RUNNING, RX_ENC_FLAG_BF, RX_ENC_FLAG_LDPC,
    RX_ENC_FLAG_SHORT_GI, RX_ENC_FLAG_STBC_MASK, RX_ENC_HE, RX_ENC_HT, RX_ENC_LEGACY,
    RX_ENC_VHT, RX_FLAG_AMPDU_DETAILS, RX_FLAG_DECRYPTED, RX_FLAG_FAILED_FCS_CRC, RX_FLAG_MACTIME_START,
    RX_FLAG_NO_SIGNAL_VAL,
)
from wifit3.chips.rtl8852au.driver import RTL8852AUDriver
from wifit3.chips.rtl8852au.firmware import rtw89_coex_recognize_ver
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
    rtw89_coex_recognize_ver(driver.rtwdev)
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


IE01 = struct.pack("<8I", 1, *[0] * 7)
CCK_1M, OFDM_6M = 0x000, 0x004


def _phy_sts(rssi=(100, 60), ies=IE01, valid=True, length=None, header2=b""):
    """struct rtw89_phy_sts_hdr and the IEs. length: the header's own idea of its length."""
    length = 8 + len(header2) + len(ies) if length is None else length
    w0 = bool(header2) << 5 | valid << 7 | length >> 3 << 8
    return struct.pack("<I4B", w0, *rssi, *[0] * (4 - len(rssi))) + header2 + ies


def _ppdu_sts(phy_sts, users=(), rx_cnt=False, plcp=0, mac_info=True, usr_num=None, mac_id=None, **desc):
    """struct rtw89_rxinfo, then the PHY status."""
    skb = phy_sts
    if mac_info:
        usr_num = len(users) if usr_num is None else usr_num
        skb = struct.pack("<2I", usr_num | rx_cnt << 29, plcp << 16) + struct.pack(f"<{len(users)}I", *users)
        skb += bytes(4 * (len(users) % 2) + 96 * rx_cnt + (plcp << 3 & 0xFF)) + phy_sts
    return _report(skb, 1, mac_info, mac_id, **desc)


def _report(skb, pkt_type, mac_info=False, mac_id=None, ppdu_cnt=0, rate=0, gi_ltf=0, bw=0, dword3=0):
    long = mac_id is not None
    dword1 = ppdu_cnt << 4 | rate << 16 | gi_ltf << 25 | bw << 30
    packet = struct.pack("<4I", len(skb) | mac_info << 23 | pkt_type << 24 | long << 31, dword1, 0, dword3)
    packet += struct.pack("<4I", 0, mac_id << 16, 0, 0) if long else b""
    packet += skb
    return packet + bytes(-len(packet) % 8)


@pytest.mark.parametrize("rssi, dbm", [((100, 60), -60), ((60, 101), -60), ((1, 0), -110), ((255, 0), 17)])
async def test_the_stronger_path_of_the_ppdu_status_gives_the_rssi_and_releases_the_frames(rssi, dbm, driver, packets):
    _receive(driver, _packet(_beacon(b"one")) + _packet(_data(), DATA) + _ppdu_sts(_phy_sts(rssi)))
    assert [packet.rssi for packet in packets] == [dbm, dbm]


async def test_every_path_is_reported(driver, statuses):
    _receive(driver, _packet(_beacon(b"x")) + _ppdu_sts(_phy_sts((100, 60, 90, 80))))
    assert (statuses[0].chains, statuses[0].chain_signal) == (0b11, [-60, -80, 0, 0])


@pytest.mark.parametrize("mac_info", [
    dict(mac_info=False), dict(users=[1]), dict(users=[0, 3]), dict(users=[0, 0, 1]), dict(users=[1] * 4),
    dict(rx_cnt=True), dict(plcp=3), dict(users=[1], rx_cnt=True, plcp=31),
    dict(plcp=33),      # the C keeps the size in a u8: 264 becomes 8
])
async def test_the_phy_status_is_found_behind_the_mac_info(mac_info, driver, packets):
    _receive(driver, _packet(_beacon(b"x")) + _ppdu_sts(_phy_sts(), **mac_info))
    assert [packet.rssi for packet in packets] == [-60]


@pytest.mark.parametrize("other", [dict(ppdu_cnt=1), dict(rate=1), dict(gi_ltf=2), dict(bw=1)])
async def test_the_status_of_another_ppdu_gives_no_rssi_but_releases_the_frames(other, driver, packets):
    same = dict(ppdu_cnt=0, rate=0, gi_ltf=1, bw=0)
    _receive(driver, _packet(_beacon(b"x"), **same) + _ppdu_sts(_phy_sts(), **same | other))
    assert [packet.rssi for packet in packets] == [-100]


@pytest.mark.parametrize("rate", [0x00B, 0x08F, 0x119, 0x18B])
async def test_a_status_matches_on_the_hardware_rate_index_on_5_ghz(rate, driver, packets):
    driver.rtwdev.hal.chanctx[0].chandef.chan = rtw89_channels_5ghz[0]
    _receive(driver, _packet(_beacon(b"x"), rate=rate, gi_ltf=1) + _ppdu_sts(_phy_sts(), rate=rate, gi_ltf=1))
    assert [packet.rssi for packet in packets] == [-60]


async def test_a_status_before_the_first_frame_is_ignored(driver, packets):
    _receive(driver, _ppdu_sts(_phy_sts()) + _packet(_beacon(b"x")) + _ppdu_sts(_phy_sts()))
    assert [packet.rssi for packet in packets] == [-60]


@pytest.mark.parametrize("status", [
    _ppdu_sts(b"", usr_num=5), _ppdu_sts(b"", usr_num=4), _ppdu_sts(b""), _report(b"", 1, True), _report(b"", 1),
    _ppdu_sts(_phy_sts(valid=False)), _ppdu_sts(_phy_sts(length=48)), _ppdu_sts(_phy_sts()[:7]),
])
async def test_a_rejected_status_reads_as_raw_rssi_0_as_in_the_c(status, driver, packets, caplog):
    _receive(driver, _packet(_beacon(b"x")) + status)
    assert [packet.rssi for packet in packets] == [-110]
    assert "raised" not in caplog.text


@pytest.mark.parametrize("chan, freq, band", [
    (0, 2412, 0), (1, 2412, 0), (14, 2484, 0), (36, 5180, 1), (165, 5825, 1),
])
async def test_the_channel_in_ie01_gives_the_frequency(chan, freq, band, driver, statuses):
    ie01 = struct.pack("<8I", 1 | chan << 16, *[0] * 7)
    _receive(driver, _packet(_beacon(b"x"), rate=OFDM_6M) + _ppdu_sts(_phy_sts(ies=ie01), rate=OFDM_6M))
    assert (statuses[0].freq, statuses[0].band) == (freq, band)


@pytest.mark.parametrize("w2, w3, enc_flags", [
    (1 << 28, 0, RX_ENC_FLAG_LDPC), (1 << 30, 0, RX_ENC_FLAG_STBC_MASK & -RX_ENC_FLAG_STBC_MASK),
    (0, 1 << 8, RX_ENC_FLAG_BF),
])
async def test_the_coding_flags_in_ie01(w2, w3, enc_flags, driver, statuses):
    ie01 = struct.pack("<8I", 1, 0, w2, w3, *[0] * 4)
    _receive(driver, _packet(_beacon(b"x")) + _ppdu_sts(_phy_sts(ies=ie01)))
    assert statuses[0].enc_flags == enc_flags


IE01_CH6 = struct.pack("<8I", 1 | 6 << 16, *[0] * 7)
IE09 = struct.pack("<2I", 9, 0)


@pytest.mark.parametrize("ies, header2, freq", [
    (IE01_CH6, b"", 2437),
    (IE01_CH6, bytes(8), 2437),                                         # a second header
    (struct.pack("<4I", 0, 0, 0, 0) + IE01_CH6, b"", 2437),             # IE00 has a fixed length
    (struct.pack("<2I", 10 | 2 << 5, 0) + bytes(8) + IE01_CH6, b"", 2437),  # IE10 brings its own
    (IE01_CH6 + IE09 + bytes(8), b"", 2437),                            # 8 zero bytes after an IE09
    (IE01_CH6 + bytes(8), b"", 2412),                                   # and without one: an IE00 cut short
    (IE01_CH6 + struct.pack("<2I", 23, 0), b"", 2412),                  # IE23 has length 0
    (IE01_CH6 + struct.pack("<2I", 8, 0), b"", 2412),                   # so does this IE08
    (IE01_CH6 + struct.pack("<2I", 8 | 0x7F << 5, 0), b"", 2412),       # past the end
    (b"", bytes(8), 2412), (b"", b"", 2412),
])
async def test_an_ie_that_does_not_fit_voids_the_channel_but_not_the_rssi(ies, header2, freq, driver, statuses):
    _receive(driver, _packet(_beacon(b"x")) + _ppdu_sts(_phy_sts(ies=ies, header2=header2)))
    assert (statuses[0].signal, statuses[0].freq) == (-60, freq)


async def test_a_cck_frame_on_5_ghz_belongs_to_the_previous_channel(driver, statuses):
    chanctx = driver.rtwdev.hal.chanctx[0]
    chanctx.chandef.chan = rtw89_channels_5ghz[0]
    chanctx.rcd.prev_primary_channel = 11
    for rate in CCK_1M, OFDM_6M:
        _receive(driver, _packet(_beacon(b"x"), rate=rate) + _ppdu_sts(_phy_sts(), rate=rate))
    assert [(status.freq, status.band, status.rate_idx) for status in statuses] == [(2462, 0, 0), (5180, 1, 0)]


@pytest.mark.parametrize("dword3, rate, mac_id, cfo_tail, cfo_cnt", [
    (A1_MATCH, OFDM_6M, 2, -3, 1), (0, OFDM_6M, 2, 0, 0), (A1_MATCH, CCK_1M, 2, 0, 0),
])
async def test_the_cfo_counts_for_ofdm_frames_to_the_own_address(dword3, rate, mac_id, cfo_tail, cfo_cnt, driver):
    ie01 = struct.pack("<8I", 1, 0xFFD << 20, *[0] * 6)
    _receive(driver, _ppdu_sts(_phy_sts(ies=ie01), dword3=dword3, rate=rate, mac_id=mac_id))
    cfo = driver.rtwdev.cfo_tracking
    assert (cfo.cfo_tail[mac_id], cfo.cfo_cnt[mac_id], cfo.packet_count) == (cfo_tail, cfo_cnt, cfo_cnt)


async def test_a_mac_id_out_of_range_is_not_counted(driver, caplog):
    _receive(driver, _ppdu_sts(_phy_sts(), dword3=A1_MATCH, rate=OFDM_6M, mac_id=64))
    assert driver.rtwdev.cfo_tracking.packet_count == 0
    assert "mac_id 64 is out of range" in caplog.text
    assert "raised" not in caplog.text


async def test_damaged_ppdu_statuses_and_c2hs_never_raise(driver, packets, caplog):
    driver.rtwdev.flags.add(RTW89_FLAG_RUNNING)
    good = _phy_sts(ies=IE01_CH6 + IE09, header2=bytes(8))
    whole = struct.pack("<2I", 1 | 1 << 29, 1 << 16) + struct.pack("<2I", 1, 0) + bytes(96 + 8) + good
    rng = random.Random(8852)
    skbs = [whole[:length] for length in range(len(whole))]
    for _ in range(1000):
        skb = bytearray(rng.choice((whole, good)))
        for _ in range(rng.randrange(1, 5)):
            skb[rng.choice((rng.randrange(8), rng.randrange(len(skb))))] = rng.randrange(256)
        skbs.append(bytes(skb))
    skbs += [rng.randbytes(rng.randrange(40)) for _ in range(1000)]
    for skb in skbs:
        for report in _report(skb, 1, True, dword3=A1_MATCH, rate=OFDM_6M), _report(skb, 1), _report(skb, 10):
            _receive(driver, _packet(_beacon(b"x"), long=True) + report)
    assert len(packets) >= 3 * len(skbs) - 1
    await asyncio.sleep(0)      # rtw89_fw_c2h_work
    assert not driver.rtwdev.c2h_queue
    assert "raised" not in caplog.text and "Exception" not in caplog.text
