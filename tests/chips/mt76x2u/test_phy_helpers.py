"""mt76x2u phy.py kernel helpers.

Coverage targets:
  - rate-power math (`_tx_power_mask`, `_get_max_rate_power`, `_get_min_rate_power`,
    `_add_rate_power_offset`, `_limit_rate_power`)
  - `phy_set_txpower_low` register writes (TX_ALC_CFG_0 RMW + 8 TX_PWR_CFG writes)
  - `init_agc_gain` register read decoding
  - `adjust_vga_gain` false-CCA driven step logic
  - `update_channel_gain` state machine — gain_change branch + adjust-only branch
"""
import pytest

from wifit3.chips.mt76x2u import constants as C
from wifit3.chips.mt76x2u import eeprom, phy


def _empty_rate_power() -> dict:
    return {
        "cck": [0, 0, 0, 0],
        "ofdm": [0, 0, 0, 0, 0, 0, 0, 0],
        "ht": [0] * 16,
        "vht": [0, 0],
    }


class FakeTransport:
    """Records writes; serves reads from a backing dict (default 0)."""

    def __init__(self, reads: dict[int, int] | None = None):
        self.reads = dict(reads or {})
        self.writes: list[tuple[int, int]] = []
        self.rmws: list[tuple[int, int, int]] = []

    def read32(self, addr: int) -> int:
        return self.reads.get(addr, 0)

    def write32(self, addr: int, value: int) -> None:
        self.writes.append((addr, value & 0xFFFFFFFF))

    def rmw32(self, addr: int, mask: int, value: int) -> None:
        cur = self.reads.get(addr, 0)
        new = ((cur & ~mask) | (value & mask)) & 0xFFFFFFFF
        self.reads[addr] = new
        self.rmws.append((addr, mask, value))


# ---------------------------------------------------------------------------
# Rate-power math
# ---------------------------------------------------------------------------

def test_tx_power_mask_packs_four_6bit_values():
    # Each 6-bit value goes into bits N*8 + [0..5]. The high 2 bits of each
    # byte stay zero (kernel masks with (BIT(6)-1) = 0x3F).
    val = phy._tx_power_mask(0x3F, 0x21, 0x12, 0x05)
    assert (val >> 0) & 0xFF == 0x3F
    assert (val >> 8) & 0xFF == 0x21
    assert (val >> 16) & 0xFF == 0x12
    assert (val >> 24) & 0xFF == 0x05


def test_tx_power_mask_clamps_high_bits():
    """Values >6 bits get silently truncated (low 6 bits kept)."""
    val = phy._tx_power_mask(0xFF, 0xFF, 0xFF, 0xFF)
    for i in range(4):
        assert (val >> (i * 8)) & 0xFF == 0x3F


def test_add_rate_power_offset_mutates_all_slots():
    rp = _empty_rate_power()
    rp["cck"][0] = 1
    rp["ht"][5] = 10
    phy._add_rate_power_offset(rp, 3)
    assert rp["cck"][0] == 4
    assert rp["cck"][1] == 3
    assert rp["ht"][5] == 13
    assert rp["vht"][1] == 3


def test_limit_rate_power_clamps_per_slot():
    rp = _empty_rate_power()
    rp["cck"] = [10, 20, 30, 5]
    phy._limit_rate_power(rp, 15)
    assert rp["cck"] == [10, 15, 15, 5]


def test_get_max_rate_power_picks_global_max():
    rp = _empty_rate_power()
    rp["cck"] = [1, 2, 3, 4]
    rp["ofdm"] = [5, 6, 7, 8, 0, 0, 0, 0]
    rp["ht"][7] = 50
    assert phy._get_max_rate_power(rp) == 50


def test_get_min_rate_power_skips_zero_slots():
    """Kernel min: ignore 0 entries (= "rate not in table")."""
    rp = _empty_rate_power()
    rp["cck"] = [0, 0, 0, 0]   # all zero
    rp["ofdm"] = [0, 7, 0, 3, 0, 0, 0, 0]
    rp["ht"][3] = 5
    # The non-zero values are 7, 3, 5 → min = 3.
    assert phy._get_min_rate_power(rp) == 3


def test_get_min_rate_power_all_zero_returns_zero():
    rp = _empty_rate_power()
    assert phy._get_min_rate_power(rp) == 0


# ---------------------------------------------------------------------------
# phy_set_txpower_low — register layout
# ---------------------------------------------------------------------------

def test_phy_set_txpower_low_writes_alc_cfg_0_and_nine_pwr_cfgs():
    t = FakeTransport()
    rp = _empty_rate_power()
    rp["cck"] = [0x11, 0, 0x12, 0]
    rp["ofdm"] = [0x13, 0, 0x14, 0, 0x15, 0, 0x16, 0]
    rp["ht"] = [0x20, 0, 0x21, 0, 0x22, 0, 0x23, 0,
                0x24, 0, 0x25, 0, 0x26, 0, 0x27, 0]
    rp["vht"] = [0x30, 0x31]
    phy.phy_set_txpower_low(t, rp, txp_0=0x1A, txp_1=0x05)

    addrs = [addr for addr, _ in t.writes]
    assert C.MT_TX_ALC_CFG_0 in [addr for addr, _, _ in t.rmws]
    for pwr_reg in (
        C.MT_TX_PWR_CFG_0, C.MT_TX_PWR_CFG_1, C.MT_TX_PWR_CFG_2,
        C.MT_TX_PWR_CFG_3, C.MT_TX_PWR_CFG_4, C.MT_TX_PWR_CFG_7,
        C.MT_TX_PWR_CFG_8, C.MT_TX_PWR_CFG_9,
    ):
        assert pwr_reg in addrs, f"missing write to 0x{pwr_reg:04x}"


def test_phy_set_txpower_low_alc_cfg_0_carries_txp_fields():
    """ALC_CFG_0 is RMW: CH_INIT_0 in bits 0..5, CH_INIT_1 in bits 8..13."""
    t = FakeTransport()
    rp = _empty_rate_power()
    phy.phy_set_txpower_low(t, rp, txp_0=0x05, txp_1=0x1A)
    val = t.reads[C.MT_TX_ALC_CFG_0]
    assert val & C.MT_TX_ALC_CFG_0_CH_INIT_0_MASK == 0x05
    assert (val & C.MT_TX_ALC_CFG_0_CH_INIT_1_MASK) >> 8 == 0x1A


def test_phy_set_txpower_low_alc_cfg_0_is_two_rmw():
    """mt76x02_phy.c:97-98: one mt76_rmw_field per CH_INIT field."""
    t = FakeTransport()
    phy.phy_set_txpower_low(t, _empty_rate_power(), txp_0=0x05, txp_1=0x1A)
    assert t.rmws == [
        (C.MT_TX_ALC_CFG_0, C.MT_TX_ALC_CFG_0_CH_INIT_0_MASK, 0x05),
        (C.MT_TX_ALC_CFG_0, C.MT_TX_ALC_CFG_0_CH_INIT_1_MASK, 0x1A << 8),
    ]


@pytest.mark.parametrize("tssi_enabled", [False, True])
def test_phy_set_txpower_chain_target_power_is_s8(tssi_enabled):
    """mt76x2/eeprom.h:30 chain target_power s8: 0xF0 is -16 in phy.c:160, u8 240 via eeprom.c:451."""
    ee = bytearray(512)
    ee[0x058] = 0xF0   # MT_EE_TX_POWER_0_START_2G + 2
    ee[0x05E] = 0x14   # MT_EE_TX_POWER_1_START_2G + 2
    ee[0x0F7] = 0x20   # MT_EE_RF_2G_TSSI_OFF_TXPOWER >> 8
    rate_power = eeprom.read_rate_power(bytes(ee), band_2g=True)
    power_info = eeprom.read_power_info(bytes(ee), 1, band_2g=True, tssi_enabled=tssi_enabled)
    t = FakeTransport()
    phy.phy_set_txpower(t, rate_power, power_info, txpower_conf=60)

    writes = dict(t.writes)
    assert t.reads[C.MT_TX_ALC_CFG_0] & C.MT_TX_ALC_CFG_0_CH_INIT_0_MASK == 0x00
    assert (t.reads[C.MT_TX_ALC_CFG_0] & C.MT_TX_ALC_CFG_0_CH_INIT_1_MASK) >> 8 == 0x24
    assert writes[C.MT_TX_PWR_CFG_0] == 0x30303030


# ---------------------------------------------------------------------------
# init_agc_gain — decoded BBP AGC 8/9 field
# ---------------------------------------------------------------------------

def test_init_agc_gain_extracts_gain_field():
    """AGC_GAIN field is bits 14:8 of MT_BBP_AGC_R8/R9. Field value 0x40 →
    bit pattern 0x40 << 8 = 0x4000 in the register."""
    t = FakeTransport({
        C.MT_BBP_AGC_R8: 0x0000_40FF,   # bits 14:8 = 0x40
        C.MT_BBP_AGC_R9: 0x0000_05FF,   # bits 14:8 = 0x05
    })
    g0, g1 = phy.init_agc_gain(t)
    assert g0 == 0x40
    assert g1 == 0x05


# ---------------------------------------------------------------------------
# adjust_vga_gain — false-CCA-driven step
# ---------------------------------------------------------------------------

def test_adjust_vga_gain_increments_on_high_cca():
    """false_cca > 800 + adjust < limit → +2."""
    t = FakeTransport({C.MT_RX_STAT_1: 1000})    # > 800
    new, changed, lowest = phy.adjust_vga_gain(t, low_gain=0, agc_gain_adjust=0)
    assert changed is True
    assert new == 2


def test_adjust_vga_gain_decrements_on_low_cca():
    """false_cca < 10 + adjust > 0 → -2."""
    t = FakeTransport({C.MT_RX_STAT_1: 5})
    new, changed, lowest = phy.adjust_vga_gain(t, low_gain=0, agc_gain_adjust=4)
    assert changed is True
    assert new == 2


def test_adjust_vga_gain_no_change_in_middle():
    """false_cca in [10, 800] + adjust > 0 → unchanged."""
    t = FakeTransport({C.MT_RX_STAT_1: 100})
    new, changed, lowest = phy.adjust_vga_gain(t, low_gain=0, agc_gain_adjust=2)
    assert changed is False
    assert new == 2


def test_adjust_vga_gain_lowest_when_at_limit():
    """low_gain > 0 raises the limit to 16. At limit → agc_lowest_gain True."""
    t = FakeTransport({C.MT_RX_STAT_1: 600})    # avoids decrement
    new, _, lowest = phy.adjust_vga_gain(t, low_gain=1, agc_gain_adjust=16)
    assert lowest is True
    assert new == 16


# ---------------------------------------------------------------------------
# update_channel_gain — state machine
# ---------------------------------------------------------------------------

def test_rssi_gain_thresh_is_width_only():
    """mt76x02_phy.h:12-35: -68 / -82 at 20 MHz, -65 / -79 at 40, -62 / -76 at 80."""
    assert phy.mt76x02_get_rssi_gain_thresh(C.NL80211_CHAN_WIDTH_20) == -68
    assert phy.mt76x02_get_low_rssi_gain_thresh(C.NL80211_CHAN_WIDTH_20) == -82
    assert phy.mt76x02_get_rssi_gain_thresh(C.NL80211_CHAN_WIDTH_40) == -65
    assert phy.mt76x02_get_low_rssi_gain_thresh(C.NL80211_CHAN_WIDTH_40) == -79
    assert phy.mt76x02_get_rssi_gain_thresh(C.NL80211_CHAN_WIDTH_80) == -62
    assert phy.mt76x02_get_low_rssi_gain_thresh(C.NL80211_CHAN_WIDTH_80) == -76


def test_update_channel_gain_first_call_20mhz_2g():
    """avg_rssi -75 (no station WCID), 20 MHz: low_gain = (-75 > -68) + (-75 > -82) = 1. phy.c:283-348"""
    cal = phy.Mt76x2CalState(agc_gain_init=(0x20, 0x21))
    t = FakeTransport()
    phy.update_channel_gain(
        t, cal,
        band_2g=True,
        width=C.NL80211_CHAN_WIDTH_20,
        has_ext_lna=False,
        chan_radar=False,
    )
    assert cal.avg_rssi_all == -75
    assert cal.low_gain == 1
    assert cal.agc_gain_adjust == 14
    assert cal.agc_gain_cur == (0x20, 0x21)
    base = (0x1836 << 16) | 0xF8
    assert t.writes == [
        (C.MT_BBP_RXO_R14, 0x00560423),
        (C.MT_BBP_RXO_R18, 0xF000A991),
        (C.MT_BBP_AGC_R35, 0x11111516),
        (C.MT_BBP_AGC_R37, 0x2121262C),
        (C.MT_BBP_AGC_R8, base | ((0x20 - 14) << 8)),
        (C.MT_BBP_AGC_R9, base | ((0x21 - 14) << 8)),
    ]


def test_update_channel_gain_width_40_5g_takes_non_80_branches():
    """phy.c:300, :322 key on WIDTH_80 only: HT40 writes RXO14 0x00560423 and agc_35 0x11111116."""
    cal = phy.Mt76x2CalState(agc_gain_init=(0x20, 0x21))
    t = FakeTransport()
    phy.update_channel_gain(
        t, cal,
        band_2g=False,
        width=C.NL80211_CHAN_WIDTH_40,
        has_ext_lna=False,
        chan_radar=False,
    )
    writes = dict(t.writes)
    assert C.MT_BBP_AGC_R26 not in writes
    assert writes[C.MT_BBP_RXO_R14] == 0x00560423
    assert writes[C.MT_BBP_AGC_R35] == 0x11111116
    assert writes[C.MT_BBP_AGC_R8] == (0x1E42 << 16) | 0xF8 | ((0x20 - 14) << 8)


def test_update_channel_gain_width_80_5g():
    """phy.c:300-307, :325-326: RXO14 0x00560211, AGC26 low nibble 0x5, agc_35 0x10101014."""
    cal = phy.Mt76x2CalState(agc_gain_init=(0x20, 0x21))
    t = FakeTransport({C.MT_BBP_AGC_R26: 0x1234567F})
    phy.update_channel_gain(
        t, cal,
        band_2g=False,
        width=C.NL80211_CHAN_WIDTH_80,
        has_ext_lna=False,
        chan_radar=False,
    )
    writes = dict(t.writes)
    assert writes[C.MT_BBP_RXO_R14] == 0x00560211
    assert writes[C.MT_BBP_AGC_R26] == 0x12345675
    assert writes[C.MT_BBP_AGC_R35] == 0x10101014


def test_update_channel_gain_second_call_with_stable_gain_takes_adjust_branch():
    """Same low_gain as the last pass -> adjust_vga_gain only; mid-range false CCA writes nothing."""
    cal = phy.Mt76x2CalState(agc_gain_init=(0x20, 0x21), low_gain=1, agc_gain_adjust=14)
    t = FakeTransport({C.MT_RX_STAT_1: 100})
    phy.update_channel_gain(
        t, cal,
        band_2g=True,
        width=C.NL80211_CHAN_WIDTH_20,
        has_ext_lna=False,
        chan_radar=False,
    )
    assert t.writes == []
    assert cal.agc_gain_adjust == 14


def test_set_gain_val_on_radar_channel_runs_dfs_adjust_agc():
    """mt76x02_phy_dfs_adjust_agc: AGC4 bits 24-28 += (AGC8[14:9] + 1) / 2, then DFS 31 / 32."""
    t = FakeTransport({C.MT_BBP_AGC_R8: 0x2A << 9 | 0x5 << 3, C.MT_BBP_AGC_R4: 0x1F2A0000})
    phy.phy_set_gain_val(t, (0x20, 0x21), 0, False, False, False, True)
    writes = dict(t.writes)
    assert writes[C.MT_BBP_AGC_R4] == 0x152A0000      # 0x2A0000 + ((0x2A + 1) >> 1) << 24
    assert writes[C.MT_BBP_DFS_R31] == 0x004F0307     # (0x2A + 0x2A - 5) << 16 | 0x307
    assert writes[C.MT_BBP_DFS_R32] == 0x00040071


def test_set_gain_val_on_non_radar_channel_skips_dfs_adjust_agc():
    t = FakeTransport()
    phy.phy_set_gain_val(t, (0x20, 0x21), 0, False, False, False, False)
    assert [a for a, _ in t.writes] == [C.MT_BBP_AGC_R8, C.MT_BBP_AGC_R9]


# ---------------------------------------------------------------------------
# MCU commands — payload bytes must match the kernel / wire exactly.
# ---------------------------------------------------------------------------

class FakeMcu:
    """Records send() calls; transport serves EEPROM reads."""

    def __init__(self, reads: dict[int, int] | None = None, results: list[bool] | None = None):
        self.transport = FakeTransport(reads)
        self.sends: list[tuple[int, bytes]] = []
        self.results = results or []

    async def send(self, cmd, payload, wait_resp=False):
        self.sends.append((cmd, bytes(payload)))
        return self.results.pop(0) if self.results else True


async def test_mcu_load_cr_sends_8_bytes_with_cfg_dword():
    """`mcu_load_cr` matches the wire (capture-1 frame 2457): cr_mode=2,
    8-byte payload ending in cfg = BIT(31) | NIC_CONF nibbles."""
    # NIC_CONF_0=0xFF00, NIC_CONF_1=0x0000 → cfg low byte 0xFF, high 0x00.
    ee = bytearray(512)
    ee[0x034:0x038] = (0x0000FF00).to_bytes(4, "little")   # NIC_CONF_0, NIC_CONF_1
    mcu = FakeMcu()
    ok = await phy.mcu_load_cr(mcu, bytes(ee))
    assert ok
    assert len(mcu.sends) == 1
    cmd, payload = mcu.sends[0]
    assert cmd == phy.CMD_LOAD_CR
    assert len(payload) == 8, payload.hex()
    assert payload[0] == 2          # MT_RF_BBP_CR
    assert payload[1:4] == b"\x00\x00\x00"
    cfg = int.from_bytes(payload[4:8], "little")
    assert cfg == 0x800000FF, hex(cfg)


async def test_mcu_set_channel_double_sends_with_ext_chan_0_then_e0():
    """`mcu_set_channel` sends SWITCH_CHANNEL_OP twice: ext_chan 0x00 then
    0xe0 + bw_index (capture-1 frames 3005/3009)."""
    mcu = FakeMcu()
    ok = await phy.mcu_set_channel(mcu, channel=1, bw=0, bw_index=0,
                                   scan=False, chainmask=0x0202)
    assert ok
    assert len(mcu.sends) == 2
    for cmd, _ in mcu.sends:
        assert cmd == phy.CMD_SWITCH_CHANNEL_OP
    # ext_chan is byte index 6 in the 8-byte struct.
    assert mcu.sends[0][1][6] == 0x00
    assert mcu.sends[1][1][6] == 0xE0
    # idx/chainmask identical across both sends.
    assert mcu.sends[0][1][0] == 1 and mcu.sends[1][1][0] == 1


async def test_mcu_set_channel_ext_chan_includes_bw_index():
    """Second send's ext_chan = 0xe0 + bw_index."""
    mcu = FakeMcu()
    await phy.mcu_set_channel(mcu, channel=36, bw=1, bw_index=2,
                              scan=False, chainmask=0x0202)
    assert mcu.sends[1][1][6] == 0xE0 + 2


async def test_mcu_set_channel_sends_the_second_switch_when_the_first_fails():
    """mcu.c:36-37 ignores the first send's return."""
    mcu = FakeMcu(results=[False, True])
    ok = await phy.mcu_set_channel(mcu, channel=6, bw=0, bw_index=0,
                                   scan=False, chainmask=0x0202)
    assert ok
    assert [payload[6] for _, payload in mcu.sends] == [0x00, 0xE0]


@pytest.mark.parametrize("band_5g, set_bit, clear_bit", [
    (False, C.MT_TX_BAND_CFG_2G, C.MT_TX_BAND_CFG_5G),
    (True, C.MT_TX_BAND_CFG_5G, C.MT_TX_BAND_CFG_2G),
])
def test_phy_set_band_is_three_rmw(band_5g, set_bit, clear_bit):
    """mt76x02_phy.c:155-165: mt76_set / mt76_clear in band order, then rmw_field UPPER_40M."""
    t = FakeTransport()
    phy.phy_set_band(t, band_5g=band_5g, primary_upper=False)
    if band_5g:
        band_rmws = [(C.MT_TX_BAND_CFG, clear_bit, 0), (C.MT_TX_BAND_CFG, set_bit, set_bit)]
    else:
        band_rmws = [(C.MT_TX_BAND_CFG, set_bit, set_bit), (C.MT_TX_BAND_CFG, clear_bit, 0)]
    assert t.rmws == band_rmws + [(C.MT_TX_BAND_CFG, C.MT_TX_BAND_CFG_UPPER_40M, 0)]
    assert t.writes == []


def test_apply_gain_adj_reads_then_rmw_fields_each_register():
    """mt76x2/phy.c:13-41: mt76_rr then mt76_rmw_field on AGC 4, 5, 8, 9."""
    t = FakeTransport({
        C.MT_BBP_AGC_R4: 0x20 << C.MT_BBP_AGC_LNA_HIGH_GAIN_SHIFT,
        C.MT_BBP_AGC_R5: 0x10 << C.MT_BBP_AGC_LNA_HIGH_GAIN_SHIFT,
        C.MT_BBP_AGC_R8: 0x40 << C.MT_BBP_AGC_GAIN_SHIFT,
        C.MT_BBP_AGC_R9: 0x05 << C.MT_BBP_AGC_GAIN_SHIFT,
    })
    phy.apply_gain_adj(t, (-3, 4))
    assert t.rmws == [
        (C.MT_BBP_AGC_R4, C.MT_BBP_AGC_LNA_HIGH_GAIN_MASK, 0x21 << C.MT_BBP_AGC_LNA_HIGH_GAIN_SHIFT),
        (C.MT_BBP_AGC_R5, C.MT_BBP_AGC_LNA_HIGH_GAIN_MASK, 0x0E << C.MT_BBP_AGC_LNA_HIGH_GAIN_SHIFT),
        (C.MT_BBP_AGC_R8, C.MT_BBP_AGC_GAIN_MASK, 0x3D << C.MT_BBP_AGC_GAIN_SHIFT),
        (C.MT_BBP_AGC_R9, C.MT_BBP_AGC_GAIN_MASK, 0x09 << C.MT_BBP_AGC_GAIN_SHIFT),
    ]
    assert t.writes == []
