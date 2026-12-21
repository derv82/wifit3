"""mt76x0_phy_set_txpower against the Linux driver's writes for one card's EEPROM (AWUS036ACHM)."""
from wifit3.chips.mt76x0u.constants import NL80211_CHAN_WIDTH_20, NL80211_CHAN_WIDTH_40, NL80211_CHAN_WIDTH_80
from wifit3.chips.mt76x0u.eeprom import EEPROMCache, mt76x0_get_delta
from wifit3.chips.mt76x0u.phy import mt76x0_chan_max_power, mt76x0_phy_set_txpower

# The card's TX power EEPROM words only; everything else unburned.
_AWUS_POWER_BYTES = {
    0x036: "0810",
    0x050: "ff800505050606060707070707070707ffffffffffffffffffffffffffffffffffffffffff240000"
           "1919191919191919191919191212111111111010101010111111111212121213131314ffffffffff",
    0x0d0: "02fb1a00407495ffffffff00649b00003d3d003c3d3d003c3d3d003c3d3d003c",
    0x120: "0707040007070400070704003f3effff",
}
_ORDER = [0x1314, 0x1318, 0x131c, 0x1320, 0x1324, 0x13d4, 0x13d8, 0x13dc]


class _RecordingTransport:
    def __init__(self, alc_cfg_0: int):
        self.regs = {0x13b0: alc_cfg_0}

    def read32(self, addr: int) -> int:
        return self.regs.get(addr, 0)

    def write32(self, addr: int, val: int) -> None:
        self.regs[addr] = val

    def rmw32(self, addr: int, mask: int, val: int) -> int:
        val |= self.read32(addr) & ~mask
        self.write32(addr, val)
        return val


def _awus_cache() -> EEPROMCache:
    data = bytearray(b"\xff" * 512)
    for offset, hex_bytes in _AWUS_POWER_BYTES.items():
        raw = bytes.fromhex(hex_bytes)
        data[offset:offset + len(raw)] = raw
    return EEPROMCache(bytes(data))


def _set_txpower(channel: int) -> _RecordingTransport:
    cache = _awus_cache()
    transport = _RecordingTransport(alc_cfg_0=0x2F2F000C)
    mt76x0_phy_set_txpower(transport, cache, channel, mt76x0_chan_max_power(cache, channel) * 2)
    return transport


def test_ch3_matches_linux_capture():
    transport = _set_txpower(3)
    assert transport.regs[0x13b0] == 0x2F2F0505
    assert [transport.regs[a] for a in _ORDER] == [
        0x3D3D3F3F, 0x3D3D3C3F, 0x3F3F3C3F, 0x3D3D3F3F, 0x00003C3F, 0x3E3C3F3C, 0x3E3F003F, 0x3E3F003C]


def test_ch40_matches_linux_capture():
    transport = _set_txpower(40)
    assert transport.regs[0x13b0] == 0x2F2F1919
    assert [transport.regs[a] for a in _ORDER] == [
        0x07070000, 0x07070004, 0x00000004, 0x07070000, 0x00000004, 0x3E003F00, 0x3E3F0000, 0x3E3F0000]


def test_ch3_cap_matches_linux_iw_txpower():
    # `iw dev` under the Linux driver on this card, ch 3: "txpower 2.00 dBm".
    assert mt76x0_chan_max_power(_awus_cache(), 3) == 2


def _cache(words: dict[int, int]) -> EEPROMCache:
    data = bytearray(b"\xff" * 512)
    for offset, word in words.items():
        data[offset:offset + 2] = word.to_bytes(2, "little")
    return EEPROMCache(bytes(data))


def test_cap_is_eeprom_orig_mpwr_above_20_dbm():
    # cck 30 + ch 1 power info 16 = 46 half-dB: orig_mpwr 23 dBm, txpower_conf 46 (init.c:229-232, main.c:72).
    cache = _cache({0x036: 0x0000, 0x0de: 0x1E1E, 0x052: 0x0010})
    assert mt76x0_chan_max_power(cache, 1) == 23
    transport = _RecordingTransport(alc_cfg_0=0)
    mt76x0_phy_set_txpower(transport, cache, 1, mt76x0_chan_max_power(cache, 1) * 2)
    assert transport.regs[0x1314] == 0x3F3F1E1E


def test_get_delta_by_width_and_band():
    cache = _cache({0x050: 0x83C2, 0x0d2: 0x81FF})
    assert mt76x0_get_delta(cache, 1, NL80211_CHAN_WIDTH_20) == 0
    assert mt76x0_get_delta(cache, 1, NL80211_CHAN_WIDTH_40) == 2
    assert mt76x0_get_delta(cache, 36, NL80211_CHAN_WIDTH_40) == -3
    assert mt76x0_get_delta(cache, 36, NL80211_CHAN_WIDTH_80) == -1
