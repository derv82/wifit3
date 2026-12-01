"""MT76x0U EFUSE (on-die "EEPROM") reads (M2).

Ports `mt76x02_efuse_read` + `mt76x02_get_efuse_data` + helpers from
`driver_sources/mt76-source-v6.18/mt76x02_eeprom.c` and `mt76x0/eeprom.c`.

EFUSE is the chip's on-die one-time-programmable memory holding per-card
calibration data: MAC address, RF frequency offset, TX path / RX path
config, regulatory region, etc. Reads happen via the dedicated EFUSE_CTRL
register protocol — NOT MT_VEND_READ_EEPROM (that bRequest is for an
external EEPROM, which our chips don't have).

EFUSE read protocol (per `mt76x02_efuse_read`):
  1. Read MT_EFUSE_CTRL (current value, so we preserve unrelated bits).
  2. Clear AIN + MODE fields; set AIN = addr & ~0xf (16-byte aligned),
     MODE = (MT_EE_READ | MT_EE_PHYSICAL_READ), KICK = 1.
  3. Write MT_EFUSE_CTRL.
  4. Poll MT_EFUSE_CTRL until KICK clears: 101 reads, 10 ms apart.
  5. udelay(2), not slept.
  6. Read MT_EFUSE_DATA(0..3) — 16 bytes of EFUSE content at that block.
  7. If AOUT field of MT_EFUSE_CTRL is all 1s after the read, the block
     is unburned — return 16 bytes of 0xff.

Per [[feedback_chipset_methodology]] the kernel "logical" EFUSE field
offsets (MT_EE_MAC_ADDR=0x004, etc.) map directly into the read buffer
because each block returns 16 contiguous bytes — no separate cache layer
needed for the small set of fields M2 touches.
"""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Optional

from .constants import (
    BOARD_TYPE_2GHZ,
    BOARD_TYPE_5GHZ,
    MT76X0_EEPROM_SIZE,
    MT76X0U_EE_MAX_VER,
    MT_EE_2G_TARGET_POWER,
    MT_EE_5G_TARGET_POWER,
    MT_EE_FREQ_OFFSET,
    MT_EE_LNA_GAIN,
    MT_EE_RSSI_OFFSET_2G_0,
    MT_EE_RSSI_OFFSET_2G_1,
    MT_EE_RSSI_OFFSET_5G_0,
    MT_EE_RSSI_OFFSET_5G_1,
    MT_EE_MAC_ADDR,
    MT_EE_NIC_CONF_0,
    MT_EE_NIC_CONF_0_BOARD_TYPE_MASK,
    MT_EE_NIC_CONF_0_BOARD_TYPE_SHIFT,
    MT_EE_NIC_CONF_0_RX_PATH_MASK,
    MT_EE_NIC_CONF_0_TX_PATH_MASK,
    MT_EE_NIC_CONF_0_TX_PATH_SHIFT,
    MT_EE_NIC_CONF_1,
    MT_EE_NIC_CONF_1_TX_ALC_EN,
    MT_EE_PHYSICAL_READ,
    MT_EE_READ,
    MT_EE_TSSI_BOUND4,
    MT_EE_TX_POWER_0_GRP4_TSSI_SLOPE,
    MT_EE_TX_POWER_BYRATE_BASE,
    MT_EE_TX_POWER_DELTA_BW40,
    MT_EE_TX_POWER_DELTA_BW80,
    MT_EE_USAGE_MAP_START,
    MT_EE_VERSION,
    MT_EFUSE_CTRL,
    MT_EFUSE_CTRL_AIN_MASK,
    MT_EFUSE_CTRL_AIN_SHIFT,
    MT_EFUSE_CTRL_AOUT_MASK,
    MT_EFUSE_CTRL_KICK,
    MT_EFUSE_CTRL_MODE_MASK,
    MT_EFUSE_CTRL_MODE_SHIFT,
    MT_EFUSE_DATA_BASE,
    MT_EFUSE_USAGE_MAP_SIZE,
    NL80211_CHAN_WIDTH_20,
    NL80211_CHAN_WIDTH_40,
    NL80211_CHAN_WIDTH_80,
)
from .transport import MT76x0UTransport

logger = logging.getLogger(__name__)

EFUSE_BLOCK_SIZE = 16
EFUSE_KICK_POLL_TIMEOUT_MS = 1000
MT_MAP_READS = -(-MT_EFUSE_USAGE_MAP_SIZE // EFUSE_BLOCK_SIZE)   # DIV_ROUND_UP [SRC] mt76x0/eeprom.c:18


class EEPROMError(RuntimeError):
    """EFUSE read failed (KICK didn't clear, length issues, etc.)."""


def efuse_read_block(
    transport: MT76x0UTransport, addr: int, mode: int = MT_EE_PHYSICAL_READ,
) -> bytes:
    """Read a single 16-byte EFUSE block starting at `addr & ~0xf`.

    Mirrors `mt76x02_efuse_read`. Returns exactly 16 bytes. If the block
    is unburned (AOUT all-set after read), returns b"\\xff" * 16.
    """
    block_addr = addr & ~0xF
    val = transport.read32(MT_EFUSE_CTRL)
    val &= ~(MT_EFUSE_CTRL_AIN_MASK | MT_EFUSE_CTRL_MODE_MASK)
    val |= (block_addr << MT_EFUSE_CTRL_AIN_SHIFT) & MT_EFUSE_CTRL_AIN_MASK
    val |= (mode << MT_EFUSE_CTRL_MODE_SHIFT) & MT_EFUSE_CTRL_MODE_MASK
    val |= MT_EFUSE_CTRL_KICK
    transport.write32(MT_EFUSE_CTRL, val)

    # mt76_poll_msec: tick 10 ms, timeout / tick + 1 reads [SRC] mt76.h:1222, util.c:27-42
    for _ in range(EFUSE_KICK_POLL_TIMEOUT_MS // 10 + 1):
        if not (transport.read32(MT_EFUSE_CTRL) & MT_EFUSE_CTRL_KICK):
            break
        time.sleep(0.010)
    else:
        raise EEPROMError(
            f"EFUSE KICK didn't clear within {EFUSE_KICK_POLL_TIMEOUT_MS}ms "
            f"(addr=0x{block_addr:04x})"
        )

    final_ctrl = transport.read32(MT_EFUSE_CTRL)
    if (final_ctrl & MT_EFUSE_CTRL_AOUT_MASK) == MT_EFUSE_CTRL_AOUT_MASK:
        logger.debug("EFUSE block 0x%03x: unburned (returning 0xff×16)", block_addr)
        return b"\xff" * EFUSE_BLOCK_SIZE

    block = bytearray(EFUSE_BLOCK_SIZE)
    for i in range(4):
        word = transport.read32(MT_EFUSE_DATA_BASE + 4 * i)
        block[4 * i: 4 * i + 4] = word.to_bytes(4, "little")
    logger.debug("EFUSE block 0x%03x: %s", block_addr, block.hex(" "))
    return bytes(block)


def efuse_get_data(
    transport: MT76x0UTransport, base: int, length: int,
    mode: int = MT_EE_PHYSICAL_READ,
) -> bytes:
    """Read a range of EFUSE bytes starting at `base`. Length must be a
    multiple of 16 (kernel rejects non-aligned reads with `i + 16 <= len`).

    Mirrors `mt76x02_get_efuse_data`.
    """
    if length <= 0 or length % EFUSE_BLOCK_SIZE != 0:
        raise EEPROMError(
            f"efuse_get_data: length {length} must be positive multiple of "
            f"{EFUSE_BLOCK_SIZE}"
        )
    buf = bytearray(length)
    for i in range(0, length, EFUSE_BLOCK_SIZE):
        block = efuse_read_block(transport, base + i, mode=mode)
        buf[i: i + EFUSE_BLOCK_SIZE] = block
    return bytes(buf)


class EEPROMCache:
    """Full 512-byte EFUSE buffer + accessor mirroring `mt76x02_eeprom_get`.

    [SRC] mt76x0/eeprom.h:16 — MT76X0_EEPROM_SIZE = 512.
    [SRC] mt76x02_eeprom.h `mt76x02_eeprom_get` returns u16 at offset.
    """

    def __init__(self, data: bytes):
        if len(data) != MT76X0_EEPROM_SIZE:
            raise EEPROMError(
                f"EEPROMCache: expected {MT76X0_EEPROM_SIZE} bytes, got {len(data)}"
            )
        self.data = bytes(data)

    def get_u8(self, offset: int) -> int:
        return self.data[offset]

    def get_u16(self, offset: int) -> int:
        """Equivalent of `mt76x02_eeprom_get(dev, field)`. Returns LE u16."""
        return int.from_bytes(self.data[offset: offset + 2], "little")

    def get_bytes(self, offset: int, length: int) -> bytes:
        return bytes(self.data[offset: offset + length])


def mt76x0_efuse_physical_size_check(transport: MT76x0UTransport) -> None:
    """[SRC] mt76x0/eeprom.c:19-46; raises EEPROMError where the C returns -EINVAL."""
    data = efuse_get_data(transport, MT_EE_USAGE_MAP_START, MT_MAP_READS * EFUSE_BLOCK_SIZE,
                          mode=MT_EE_PHYSICAL_READ)
    start = end = 0
    for i in range(MT_EFUSE_USAGE_MAP_SIZE):
        if not data[i]:
            if not start:
                start = MT_EE_USAGE_MAP_START + i
            end = MT_EE_USAGE_MAP_START + i
    cnt_free = end - start + 1
    if MT_EFUSE_USAGE_MAP_SIZE - cnt_free < 5:
        raise EEPROMError("driver does not support default EEPROM")


def load_full_eeprom(transport: MT76x0UTransport) -> EEPROMCache:
    """mt76x0_load_eeprom [SRC] mt76x0/eeprom.c:293-310; no OF EEPROM on USB, so no check_eeprom (:301)."""
    mt76x0_efuse_physical_size_check(transport)
    raw = efuse_get_data(transport, 0, MT76X0_EEPROM_SIZE, mode=MT_EE_READ)
    return EEPROMCache(raw)


def _field_valid_u8(val: int) -> bool:
    """`mt76x02_field_valid` [SRC] mt76x02_eeprom.h:131-134."""
    return val != 0 and val != 0xFF


def _sign_extend(val: int, size: int) -> int:
    """`mt76x02_sign_extend`: sign-magnitude, bit size-1 set is positive. [SRC] mt76x02_eeprom.h:136-144."""
    sign = val & (1 << (size - 1))
    val &= (1 << (size - 1)) - 1
    return val if sign else -val


def _sign_extend_optional(val: int, size: int) -> int:
    """`mt76x02_sign_extend_optional` [SRC] mt76x02_eeprom.h:146-152."""
    return _sign_extend(val, size) if val & (1 << size) else 0


def _rate_power_val(val: int) -> int:
    """`mt76x02_rate_power_val` [SRC] mt76x02_eeprom.h:154-160."""
    if not _field_valid_u8(val):
        return 0
    return _sign_extend_optional(val, 7)


def decode_chip_cap(
    cache: EEPROMCache, is_mt7630: bool = False, no_2ghz: bool = False,
) -> dict:
    """Port of `mt76x0_set_chip_cap` + `mt76x02_eeprom_parse_hw_cap`.

    [SRC] mt76x0/eeprom.c:48-80 + mt76x02_eeprom.c:72-89.

    Returns a dict with has_2ghz, has_5ghz, tx_path, rx_path,
    nic_conf_0/1, plus a list of warnings the kernel would log.

    ``is_mt7630`` / ``no_2ghz`` are the two runtime discriminators that mask a
    band off the board-type default; both default to the captured reference
    (0x7650, no quirk) so its decode is unchanged:
      - ``no_2ghz`` (Archer T1U USB `driver_info=1`) masks 2 GHz. [SRC] eeprom.c:57-60
      - ``is_mt7630`` (ASIC ver >> 16 == 0x7630, the WiFi-2.4G+BT combo strap)
        masks 5 GHz. [SRC] eeprom.c:62-65
    """
    nic0 = cache.get_u16(MT_EE_NIC_CONF_0)
    nic1 = cache.get_u16(MT_EE_NIC_CONF_1)

    board = (nic0 & 0x3000) >> 12       # MT_EE_NIC_CONF_0_BOARD_TYPE
    if board == BOARD_TYPE_5GHZ:
        has_2g, has_5g = False, True
    elif board == BOARD_TYPE_2GHZ:
        has_2g, has_5g = True, False
    else:
        has_2g, has_5g = True, True     # default (kernel fall-through)

    if no_2ghz:
        has_2g = False
    if is_mt7630:
        has_5g = False

    rx_path = nic0 & 0x000F
    tx_path = (nic0 & 0x00F0) >> 4

    warnings = []
    # Kernel: `if (!mt76x02_field_valid(nic_conf1 & 0xff)) nic_conf1 &= 0xff00;`
    if not _field_valid_u8(nic1 & 0xFF):
        nic1 = nic1 & 0xFF00
    # Kernel: `if (nic_conf1 & MT_EE_NIC_CONF_1_HW_RF_CTRL) warn`
    if nic1 & (1 << 0):
        warnings.append("HW_RF_CTRL set in NIC_CONF_1 — kernel doesn't support that")
    # eeprom.c:74-79
    if _field_valid_u8(nic0 >> 8) and (rx_path > 1 or tx_path > 1):
        warnings.append(f"invalid tx-rx stream (tx={tx_path}, rx={rx_path})")

    return {
        "has_2ghz": has_2g, "has_5ghz": has_5g,
        "tx_path": tx_path, "rx_path": rx_path,
        "nic_conf_0": nic0, "nic_conf_1": nic1,
        "board_type": board, "warnings": warnings,
    }


def decode_temp_offset(cache: EEPROMCache) -> int:
    """`mt76x0_set_temp_offset` [SRC] mt76x0/eeprom.c:82-91."""
    val = cache.get_u16(MT_EE_2G_TARGET_POWER) >> 8
    if _field_valid_u8(val):
        return _sign_extend(val, 8)
    return -10


def decode_freq_offset(cache: EEPROMCache) -> int:
    """`mt76x0_set_freq_offset` [SRC] mt76x0/eeprom.c:93-108."""
    val = cache.get_u8(MT_EE_FREQ_OFFSET)
    if not _field_valid_u8(val):
        val = 0
    freq_offset = val

    comp = cache.get_u16(MT_EE_TSSI_BOUND4) >> 8
    if not _field_valid_u8(comp):
        comp = 0
    freq_offset -= _sign_extend(comp, 8)
    return freq_offset


def lna_gain_for_channel(cache: EEPROMCache, channel: int) -> int:
    """`mt76x02_get_rx_gain` LNA half + `mt76x02_get_lna_gain` (mt76x02_eeprom.c:102-147), as s8."""
    lna_word = cache.get_u16(MT_EE_LNA_GAIN)
    lna_2g = lna_word & 0xFF
    lna_5g = [
        lna_word >> 8,
        cache.get_u16(MT_EE_RSSI_OFFSET_2G_1) >> 8,
        cache.get_u16(MT_EE_RSSI_OFFSET_5G_1) >> 8,
    ]
    for i in (1, 2):
        if not _field_valid_u8(lna_5g[i]):
            lna_5g[i] = lna_5g[0]

    if channel <= 14:
        lna = lna_2g
    elif channel <= 64:
        lna = lna_5g[0]
    elif channel <= 128:
        lna = lna_5g[1]
    else:
        lna = lna_5g[2]

    # s8 cal.rx.lna_gain, mt76x0/eeprom.c:119
    return 0 if lna == 0xFF else s8(lna)


@dataclass
class MT76x02RxFreqCal:
    """`struct mt76x02_rx_freq_cal` (mt76x02.h:28-35), the fields RX reads."""
    rssi_offset: list[int] = field(default_factory=lambda: [0, 0])
    lna_gain: int = 0


def mt76x0_read_rx_gain(cache: EEPROMCache, channel: int, caldata: MT76x02RxFreqCal) -> None:
    """[SRC] mt76x0/eeprom.c:110-128."""
    caldata.lna_gain = lna_gain_for_channel(cache, channel)

    # mt76x02_eeprom.c:123-126
    if channel <= 14:
        rssi_offset = cache.get_u16(MT_EE_RSSI_OFFSET_2G_0)
    else:
        rssi_offset = cache.get_u16(MT_EE_RSSI_OFFSET_5G_0)

    for i in range(len(caldata.rssi_offset)):
        val = s8(rssi_offset >> (8 * i))
        if val < -10 or val > 10:
            val = 0

        caldata.rssi_offset[i] = val


def s8(val: int) -> int:
    """C ``(s8)`` cast: keep the low 8 bits, two's complement."""
    val &= 0xFF
    return val - 0x100 if val & 0x80 else val


def s6_to_s8(val: int) -> int:
    """[SRC] mt76x0/eeprom.h:26-33."""
    ret = val & 0x3F
    if ret & 0x20:
        ret -= 0x40
    return ret


@dataclass
class MT76x02RatePower:
    """`struct mt76x02_rate_power` (mt76x02.h:75-85): s8 power offsets per rate, 0.5 dB units."""
    cck: list[int]
    ofdm: list[int]
    ht: list[int]
    vht: list[int]

    def all(self) -> list[list[int]]:
        return [self.cck, self.ofdm, self.ht, self.vht]


def mt76x02_add_rate_power_offset(r: MT76x02RatePower, offset: int) -> None:
    """[SRC] mt76x02_phy.c:84-91, here for mt76x0_get_tx_power_per_rate (eeprom.c:197). The entries are s8."""
    for rates in r.all():
        for i in range(len(rates)):
            rates[i] = s8(rates[i] + offset)


def mt76x0_get_delta(cache: EEPROMCache, channel: int, width: int) -> int:
    """[SRC] mt76x0/eeprom.c:130-150. ``channel`` and ``width`` are dev->mphy.chandef's."""
    if width == NL80211_CHAN_WIDTH_80:
        val = cache.get_u16(MT_EE_5G_TARGET_POWER) >> 8
    elif width == NL80211_CHAN_WIDTH_40:
        data = cache.get_u16(MT_EE_TX_POWER_DELTA_BW40)
        if channel > 14:
            val = data >> 8
        else:
            val = data & 0xFF
    else:
        return 0

    return _rate_power_val(val)


def mt76x0_get_tx_power_per_rate(cache: EEPROMCache, channel: int) -> MT76x02RatePower:
    """[SRC] mt76x0/eeprom.c:152-198."""
    is_2ghz = channel <= 14
    t = MT76x02RatePower(cck=[0] * 4, ofdm=[0] * 8, ht=[0] * 16, vht=[0] * 2)

    # cck 1M, 2M, 5.5M, 11M
    val = cache.get_u16(MT_EE_TX_POWER_BYRATE_BASE)
    t.cck[0] = t.cck[1] = s6_to_s8(val)
    t.cck[2] = t.cck[3] = s6_to_s8(val >> 8)

    # ofdm 6M, 9M, 12M, 18M
    val = cache.get_u16(MT_EE_TX_POWER_BYRATE_BASE + 2 if is_2ghz else 0x120)
    t.ofdm[0] = t.ofdm[1] = s6_to_s8(val)
    t.ofdm[2] = t.ofdm[3] = s6_to_s8(val >> 8)

    # ofdm 24M, 36M, 48M, 54M
    val = cache.get_u16(MT_EE_TX_POWER_BYRATE_BASE + 4 if is_2ghz else 0x122)
    t.ofdm[4] = t.ofdm[5] = s6_to_s8(val)
    t.ofdm[6] = t.ofdm[7] = s6_to_s8(val >> 8)

    # ht-vht mcs 1ss 0, 1, 2, 3
    val = cache.get_u16(MT_EE_TX_POWER_BYRATE_BASE + 6 if is_2ghz else 0x124)
    t.ht[0] = t.ht[1] = s6_to_s8(val)
    t.ht[2] = t.ht[3] = s6_to_s8(val >> 8)

    # ht-vht mcs 1ss 4, 5, 6
    val = cache.get_u16(MT_EE_TX_POWER_BYRATE_BASE + 8 if is_2ghz else 0x126)
    t.ht[4] = t.ht[5] = s6_to_s8(val)
    t.ht[6] = t.ht[7] = s6_to_s8(val >> 8)

    # vht mcs 8, 9 5GHz
    val = cache.get_u16(0x12C)
    t.vht[0] = s6_to_s8(val)
    t.vht[1] = s6_to_s8(val >> 8)

    # chandef is 20 MHz: phy.set_channel_20mhz, and mt76_register_device's HT20 (mac80211.c:414).
    if cache.get_u16(MT_EE_NIC_CONF_1) & MT_EE_NIC_CONF_1_TX_ALC_EN:   # mt76x0_tssi_enabled
        delta = 0
    else:
        delta = mt76x0_get_delta(cache, channel, NL80211_CHAN_WIDTH_20)
    mt76x02_add_rate_power_offset(t, delta)
    return t


# [SRC] mt76x0/eeprom.c:206-214
_POWER_INFO_CHAN_MAP = [
    (2, 0), (4, 2), (6, 4), (8, 6),
    (10, 8), (12, 10), (14, 12), (38, 0),
    (44, 2), (48, 4), (54, 6), (60, 8),
    (64, 10), (102, 12), (108, 14), (112, 16),
    (118, 18), (124, 20), (128, 22), (134, 24),
    (140, 26), (151, 28), (157, 30), (161, 32),
    (167, 34), (171, 36), (175, 38),
]


def mt76x0_get_power_info(cache: EEPROMCache, channel: int, rate_power: MT76x02RatePower) -> int:
    """[SRC] mt76x0/eeprom.c:200-271. ``rate_power`` is ``dev->rate_power``, read by the TSSI branch (:226)."""
    if cache.get_u16(MT_EE_NIC_CONF_1) & MT_EE_NIC_CONF_1_TX_ALC_EN:   # mt76x0_tssi_enabled
        # TODO: verify, untested here, needs a TSSI (NIC_CONF_1 TX_ALC_EN) card
        if channel > 14:
            data = cache.get_u16(MT_EE_5G_TARGET_POWER)
        else:
            data = cache.get_u16(MT_EE_2G_TARGET_POWER)
        return s8((data & 0xFF) - rate_power.ofdm[7])

    idx = 0
    offset = _POWER_INFO_CHAN_MAP[0][1]
    for map_chan, map_offset in _POWER_INFO_CHAN_MAP:
        if channel <= map_chan:
            idx = 1 if channel == map_chan else 0
            offset = map_offset
            break

    if channel <= 14:
        addr = MT_EE_TX_POWER_DELTA_BW80 + offset
    else:
        # The switch at eeprom.c:245-263 (42, 58, 106, 122, 155) picks the offset the loop already did.
        addr = MT_EE_TX_POWER_0_GRP4_TSSI_SLOPE + 2 + offset

    data = cache.get_u16(addr)
    tp = s8(data >> (8 * idx))
    if tp < 0 or tp > 0x3F:
        tp = 5
    return tp


@dataclass
class EFUSEFullInfo:
    """Decoded full EFUSE — what wifit3 actually consumes."""

    version: int                # MT_EE_VERSION high byte
    fae: int                    # MT_EE_VERSION low byte
    mac_address: str            # "xx:xx:xx:xx:xx:xx"
    mac_bytes: bytes
    has_2ghz: bool
    has_5ghz: bool
    tx_path: int
    rx_path: int
    nic_conf_0: int
    nic_conf_1: int
    temp_offset: int
    freq_offset: int
    cap_warnings: list
    cache: EEPROMCache          # raw cache for future per-channel TX power lookups


def read_efuse_full(
    transport: MT76x0UTransport, is_mt7630: bool = False, no_2ghz: bool = False,
) -> EFUSEFullInfo:
    """Port of `mt76x0_eeprom_init` (mt76x0/eeprom.c:312-353).

    Loads the full 512-byte EFUSE into a cache, reads version/fae, extracts MAC, decodes chip_cap + temp_offset + freq_offset.
    Returns an EFUSEFullInfo populated with all decoded fields.

    ``is_mt7630`` / ``no_2ghz`` gate the band-capability masks in
    ``decode_chip_cap`` and default to the captured reference (no mask), so its
    decode — and therefore every downstream wire write keyed on has_2ghz/
    has_5ghz (phy_ant_select) — is byte-identical.

    Does NOT write MAC to chip registers — caller is responsible for calling
    `mt76x02_mac_setaddr` separately (the kernel does this in eeprom_init but
    we keep MAC-write side-effects in mac.py).
    """
    cache = load_full_eeprom(transport)

    ver_word = cache.get_u16(MT_EE_VERSION)
    version = (ver_word >> 8) & 0xFF
    fae = ver_word & 0xFF
    if version > MT76X0U_EE_MAX_VER:
        logger.warning("EEPROM version 0x%02x > MT76X0U_EE_MAX_VER=0x%02x — "
                       "may be unsupported", version, MT76X0U_EE_MAX_VER)
    logger.info("EEPROM ver=0x%02x fae=0x%02x", version, fae)

    mac_bytes = cache.get_bytes(MT_EE_MAC_ADDR, 6)
    mac_str = ":".join(f"{b:02x}" for b in mac_bytes)

    cap = decode_chip_cap(cache, is_mt7630=is_mt7630, no_2ghz=no_2ghz)
    for w in cap["warnings"]:
        logger.warning("EEPROM cap: %s", w)

    return EFUSEFullInfo(
        version=version,
        fae=fae,
        mac_address=mac_str,
        mac_bytes=mac_bytes,
        has_2ghz=cap["has_2ghz"],
        has_5ghz=cap["has_5ghz"],
        tx_path=cap["tx_path"],
        rx_path=cap["rx_path"],
        nic_conf_0=cap["nic_conf_0"],
        nic_conf_1=cap["nic_conf_1"],
        temp_offset=decode_temp_offset(cache),
        freq_offset=decode_freq_offset(cache),
        cap_warnings=cap["warnings"],
        cache=cache,
    )


@dataclass
class EFUSEInfo:
    """Decoded EFUSE summary — what wifit3 actually consumes from EFUSE."""

    mac_address: str            # "xx:xx:xx:xx:xx:xx"
    mac_bytes: bytes            # 6 raw bytes
    nic_conf_0: int             # raw u16
    nic_conf_1: int             # raw u16
    freq_offset: Optional[int]  # signed offset, or None if unburned
    rx_path: int                # 1 (single-stream is the only MT7610U value)
    tx_path: int                # 1
    has_2ghz: bool
    has_5ghz: bool
    raw_first_64: bytes         # for diagnostic dump


def read_efuse_summary(transport: MT76x0UTransport) -> EFUSEInfo:
    """Read the small block of EFUSE wifit3 actually needs and decode it.

    Reads 0x000..0x040 (64 bytes = 4 blocks) which covers everything from
    CHIP_ID through NIC_CONF_2.
    """
    raw = efuse_get_data(transport, 0x000, 64, mode=MT_EE_READ)
    mac = bytes(raw[MT_EE_MAC_ADDR: MT_EE_MAC_ADDR + 6])
    mac_str = ":".join(f"{b:02x}" for b in mac)

    nic_conf_0 = int.from_bytes(raw[MT_EE_NIC_CONF_0: MT_EE_NIC_CONF_0 + 2], "little")
    nic_conf_1 = int.from_bytes(raw[MT_EE_NIC_CONF_1: MT_EE_NIC_CONF_1 + 2], "little")
    freq_offset_byte = raw[MT_EE_FREQ_OFFSET]
    # Kernel: `if (!mt76x02_field_valid(val)) val = 0;` where field_valid = (val != 0xff).
    if freq_offset_byte == 0xFF:
        freq_offset: Optional[int] = None
    else:
        # Kernel sign-extends 8-bit to int.
        freq_offset = freq_offset_byte if freq_offset_byte < 0x80 else freq_offset_byte - 0x100

    rx_path = nic_conf_0 & MT_EE_NIC_CONF_0_RX_PATH_MASK
    tx_path = (nic_conf_0 & MT_EE_NIC_CONF_0_TX_PATH_MASK) >> MT_EE_NIC_CONF_0_TX_PATH_SHIFT
    board_type = (nic_conf_0 & MT_EE_NIC_CONF_0_BOARD_TYPE_MASK) >> MT_EE_NIC_CONF_0_BOARD_TYPE_SHIFT

    # Per `mt76x02_eeprom_parse_hw_cap` — 5G-only vs 2G-only vs dual.
    if board_type == BOARD_TYPE_5GHZ:
        has_2ghz, has_5ghz = False, True
    elif board_type == BOARD_TYPE_2GHZ:
        has_2ghz, has_5ghz = True, False
    else:
        # 0 (BBP) / 3 (unburned) → default dual-band per kernel fall-through.
        has_2ghz, has_5ghz = True, True

    return EFUSEInfo(
        mac_address=mac_str,
        mac_bytes=mac,
        nic_conf_0=nic_conf_0,
        nic_conf_1=nic_conf_1,
        freq_offset=freq_offset,
        rx_path=rx_path,
        tx_path=tx_path,
        has_2ghz=has_2ghz,
        has_5ghz=has_5ghz,
        raw_first_64=raw,
    )
