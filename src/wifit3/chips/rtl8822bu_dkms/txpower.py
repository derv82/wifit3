"""RTL8822BU per-channel TX power (TXAGC) — the `0x1d00`/`0x1d80` writes after a channel tune.

`rtl8822b_set_tx_power_level` `[SRC] rtl8822b_phy.c:671` loops RF paths x rate-sections, computes a
per-rate power index, and writes it into the TXAGC table at `0x1d00`(path A)/`0x1d80`(path B) +
`(hw_rate & 0xfc)`, 4 rates packed per dword `[SRC] phydm_hal_api8822b.c:1047`.

The full index is `base + min((by_rate + btc + extra), rlimit, limit, ulimit) + tpc + tpt + dpd`
`[SRC] hal_com_phycfg.c:6054`. The captured morrownr build compiles with **both** power-by-rate and
the regulatory limit DISABLED at runtime — `CONFIG_TXPWR_BY_RATE_EN=n` + `CONFIG_TXPWR_LIMIT_EN=n`
`[SRC] driver-source/Makefile:130,132`. So `RegEnableTxPowerByRate=0` makes `by_rate` fold to 0
(`phy_get_txpwr_target`: `if (by_rate == txgi_max) by_rate = 0` `[SRC] hal_com_phycfg.c:5940`) and
`RegEnableTxPowerLimit=0` makes `phy_get_txpwr_lmt` early-return "no limit". Every other term is 0 at
init, so the index reduces to **`base = phy_get_pg_txpwr_idx`** (the EFUSE PG base) `[SRC]
hal_com_phycfg.c:2322`, clamped to [0, txgi_max] `[SRC] hal_com_phycfg.c:6130-6133` — domain-independent,
verified `base == wire` on every captured channel.

Consequence (documented, not silent): wifit3 applies **no regulatory TX-power cap** here, matching the
captured driver's default build. The user owns regional compliance for any manual TX.

The PG base block lives at logical EFUSE `pg_txpwr_saddr = 0x10` `[SRC] rtl8822b_halinit.c:64`; the
per-path byte layout is `hal_load_pg_txpwr_info_path_2g/5g` `[SRC] hal_com_phycfg.c:714,843`. A base over
txgi_max is invalid and the entry falls back to the IC default, then the driver default `[SRC] :1003-1060`.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field

from .constants import (
    MAX_CHNL_GROUP_24G, MAX_CHNL_GROUP_5G, MAX_TX_COUNT, MGN_1M, MGN_2M, MGN_5_5M, MGN_11M, RF_1TX, RF_2TX, RF_PATH_MAX,
)
from .rx import _s8

logger = logging.getLogger(__name__)

_TXAGC_BASE = (0x1D00, 0x1D80)         # offset_txagc[path]

# [SRC] hal_com_phycfg.c:26-33
PG_TXPWR_INVALID_BASE = 255
PG_TXPWR_INVALID_DIFF = 8


def PG_TXPWR_MSB_DIFF_TO_S8BIT(_pg_v: int) -> int:
    v = (_pg_v & 0xF0) >> 4
    return v - 16 if v & 0x8 else v


def PG_TXPWR_LSB_DIFF_TO_S8BIT(_pg_v: int) -> int:
    v = _pg_v & 0x0F
    return v - 16 if v & 0x8 else v


def IS_PG_TXPWR_BASE_INVALID(hal_spec, _base: int) -> bool:
    return _base > hal_spec.txgi_max


def IS_PG_TXPWR_DIFF_INVALID(_diff: int) -> bool:
    return _diff > 7 or _diff < -8


def IS_CCK_RATE(_rate: int) -> bool:
    """ieee80211.h:939."""
    return _rate == MGN_1M or _rate == MGN_2M or _rate == MGN_5_5M or _rate == MGN_11M


# MAP_ENT(0xB8, 1, 0xFF, MAPSEG_ARRAY_ENT(0x10, 168, ...)) [SRC] hal_com_phycfg.c:267-280
pg_txpwr_def_info = bytes([0xFF] * 0x10 + [
    0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x24, 0xEE, 0xEE, 0xEE, 0xEE,
    0xEE, 0xEE, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A,
    0x04, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D,
    0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x24, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0x2A, 0x2A, 0x2A, 0x2A,
    0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x04, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE,
    0xEE, 0xEE, 0xEE, 0xEE, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x24,
    0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A,
    0x2A, 0x2A, 0x2A, 0x2A, 0x04, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0x2D, 0x2D,
    0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x24, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE,
    0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x04, 0xEE,
    0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE,
]).ljust(0xB8, b"\xff")

# MAP_ENT(0xB8, 1, 0xFF, MAPSEG_ARRAY_ENT(0x10, 82, ...)) [SRC] hal_com_phycfg.c:388-398, hal_pg_txpwr_def_info
rtl8822b_pg_txpwr_def_info = bytes([0xFF] * 0x10 + [
    0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x02, 0xEE, 0xEE, 0xFF, 0xFF,
    0xFF, 0xFF, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A,
    0x02, 0xEE, 0xFF, 0xFF, 0xEE, 0xFF, 0xEC, 0xEC, 0xFF, 0xFF, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D,
    0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x02, 0xEE, 0xEE, 0xFF, 0xFF, 0xFF, 0xFF, 0x2A, 0x2A, 0x2A, 0x2A,
    0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x02, 0xEE, 0xFF, 0xFF, 0xEE, 0xFF,
    0xEC, 0xEC,
]).ljust(0xB8, b"\xff")


def _per_path(n: int, v: int) -> list[list[int]]:
    return [[v] * n for _ in range(RF_PATH_MAX)]


@dataclass
class TxPowerInfo24G:
    """[SRC] hal_com_phycfg.c:73-81"""
    IndexCCK_Base: list[list[int]]
    IndexBW40_Base: list[list[int]]
    CCK_Diff: list[list[int]]
    OFDM_Diff: list[list[int]]
    BW20_Diff: list[list[int]]
    BW40_Diff: list[list[int]]


@dataclass
class TxPowerInfo5G:
    """[SRC] hal_com_phycfg.c:83-91"""
    IndexBW40_Base: list[list[int]]
    OFDM_Diff: list[list[int]]
    BW20_Diff: list[list[int]]
    BW40_Diff: list[list[int]]
    BW80_Diff: list[list[int]]
    BW160_Diff: list[list[int]]


@dataclass
class TxpwrPG:
    """The hal_data TX-power fields hal_load_txpwr_info fills [SRC] hal_com_phycfg.c:1176-1239, BW20 only.

    Bases are kept per channel group; phy_get_pg_txpwr_idx maps the channel with rtw_get_ch_group."""
    Index24G_CCK_Base: list[list[int]] = field(default_factory=lambda: _per_path(MAX_CHNL_GROUP_24G, 0))
    Index24G_BW40_Base: list[list[int]] = field(default_factory=lambda: _per_path(MAX_CHNL_GROUP_24G, 0))
    CCK_24G_Diff: list[list[int]] = field(default_factory=lambda: _per_path(MAX_TX_COUNT, 0))
    OFDM_24G_Diff: list[list[int]] = field(default_factory=lambda: _per_path(MAX_TX_COUNT, 0))
    BW20_24G_Diff: list[list[int]] = field(default_factory=lambda: _per_path(MAX_TX_COUNT, 0))
    Index5G_BW40_Base: list[list[int]] = field(default_factory=lambda: _per_path(MAX_CHNL_GROUP_5G, 0))
    OFDM_5G_Diff: list[list[int]] = field(default_factory=lambda: _per_path(MAX_TX_COUNT, 0))
    BW20_5G_Diff: list[list[int]] = field(default_factory=lambda: _per_path(MAX_TX_COUNT, 0))


def hal_init_pg_txpwr_info_2g(t) -> TxPowerInfo24G:
    pwr_info = TxPowerInfo24G(
        IndexCCK_Base=_per_path(MAX_CHNL_GROUP_24G, PG_TXPWR_INVALID_BASE),
        IndexBW40_Base=_per_path(MAX_CHNL_GROUP_24G, PG_TXPWR_INVALID_BASE),
        CCK_Diff=_per_path(MAX_TX_COUNT, PG_TXPWR_INVALID_DIFF),
        OFDM_Diff=_per_path(MAX_TX_COUNT, PG_TXPWR_INVALID_DIFF),
        BW20_Diff=_per_path(MAX_TX_COUNT, PG_TXPWR_INVALID_DIFF),
        BW40_Diff=_per_path(MAX_TX_COUNT, PG_TXPWR_INVALID_DIFF),
    )
    for path in range(RF_PATH_MAX):
        if not t.hal_spec.rfpath_num_2g > path:
            break
        pwr_info.IndexBW40_Base[path][MAX_CHNL_GROUP_24G - 1] = 0
        pwr_info.CCK_Diff[path][0] = 0
        pwr_info.BW40_Diff[path][0] = 0
    return pwr_info


def hal_init_pg_txpwr_info_5g(t) -> TxPowerInfo5G:
    pwr_info = TxPowerInfo5G(
        IndexBW40_Base=_per_path(MAX_CHNL_GROUP_5G, PG_TXPWR_INVALID_BASE),
        OFDM_Diff=_per_path(MAX_TX_COUNT, PG_TXPWR_INVALID_DIFF),
        BW20_Diff=_per_path(MAX_TX_COUNT, PG_TXPWR_INVALID_DIFF),
        BW40_Diff=_per_path(MAX_TX_COUNT, PG_TXPWR_INVALID_DIFF),
        BW80_Diff=_per_path(MAX_TX_COUNT, PG_TXPWR_INVALID_DIFF),
        BW160_Diff=_per_path(MAX_TX_COUNT, PG_TXPWR_INVALID_DIFF),
    )
    for path in range(RF_PATH_MAX):
        if not t.hal_spec.rfpath_num_5g > path:
            break
        pwr_info.BW40_Diff[path][0] = 0
    return pwr_info


def hal_chk_pg_txpwr_info_2g(t, pwr_info: TxPowerInfo24G) -> bool:
    for path in range(RF_PATH_MAX):
        if not t.hal_spec.rfpath_num_2g > path:
            continue
        for group in range(MAX_CHNL_GROUP_24G):
            if (IS_PG_TXPWR_BASE_INVALID(t.hal_spec, pwr_info.IndexCCK_Base[path][group])
                    or IS_PG_TXPWR_BASE_INVALID(t.hal_spec, pwr_info.IndexBW40_Base[path][group])):
                return False
        for tx_idx in range(MAX_TX_COUNT):
            if tx_idx + 1 > t.max_tx_cnt:
                continue
            if (IS_PG_TXPWR_DIFF_INVALID(pwr_info.CCK_Diff[path][tx_idx])
                    or IS_PG_TXPWR_DIFF_INVALID(pwr_info.OFDM_Diff[path][tx_idx])
                    or IS_PG_TXPWR_DIFF_INVALID(pwr_info.BW20_Diff[path][tx_idx])
                    or IS_PG_TXPWR_DIFF_INVALID(pwr_info.BW40_Diff[path][tx_idx])):
                return False
    return True


def hal_chk_pg_txpwr_info_5g(t, pwr_info: TxPowerInfo5G) -> bool:
    for path in range(RF_PATH_MAX):
        if not t.hal_spec.rfpath_num_5g > path:
            continue
        for group in range(MAX_CHNL_GROUP_5G):
            if IS_PG_TXPWR_BASE_INVALID(t.hal_spec, pwr_info.IndexBW40_Base[path][group]):
                return False
        for tx_idx in range(MAX_TX_COUNT):
            if tx_idx + 1 > t.max_tx_cnt:
                continue
            if (IS_PG_TXPWR_DIFF_INVALID(pwr_info.OFDM_Diff[path][tx_idx])
                    or IS_PG_TXPWR_DIFF_INVALID(pwr_info.BW20_Diff[path][tx_idx])
                    or IS_PG_TXPWR_DIFF_INVALID(pwr_info.BW40_Diff[path][tx_idx])
                    or IS_PG_TXPWR_DIFF_INVALID(pwr_info.BW80_Diff[path][tx_idx])
                    or IS_PG_TXPWR_DIFF_INVALID(pwr_info.BW160_Diff[path][tx_idx])):
                return False
    return True


def hal_load_pg_txpwr_info_path_2g(t, pwr_info: TxPowerInfo24G, path: int, txpwr_map: bytes,
                                   pg_offset: int) -> int:
    """A field takes the map's value only when the value is valid and the field still invalid."""
    hal_spec = t.hal_spec
    chk_path = hal_spec.rfpath_num_2g > path
    offset = pg_offset

    for group in range(MAX_CHNL_GROUP_24G):
        if chk_path:
            tmp_base = txpwr_map[offset]
            if (not IS_PG_TXPWR_BASE_INVALID(hal_spec, tmp_base)
                    and IS_PG_TXPWR_BASE_INVALID(hal_spec, pwr_info.IndexCCK_Base[path][group])):
                pwr_info.IndexCCK_Base[path][group] = tmp_base
        offset += 1

    for group in range(MAX_CHNL_GROUP_24G - 1):
        if chk_path:
            tmp_base = txpwr_map[offset]
            if (not IS_PG_TXPWR_BASE_INVALID(hal_spec, tmp_base)
                    and IS_PG_TXPWR_BASE_INVALID(hal_spec, pwr_info.IndexBW40_Base[path][group])):
                pwr_info.IndexBW40_Base[path][group] = tmp_base
        offset += 1

    for tx_idx in range(MAX_TX_COUNT):
        if tx_idx == 0:
            if chk_path:
                val = txpwr_map[offset]
                tmp_diff = PG_TXPWR_MSB_DIFF_TO_S8BIT(val)
                if (not IS_PG_TXPWR_DIFF_INVALID(tmp_diff)
                        and IS_PG_TXPWR_DIFF_INVALID(pwr_info.BW20_Diff[path][tx_idx])):
                    pwr_info.BW20_Diff[path][tx_idx] = tmp_diff
                tmp_diff = PG_TXPWR_LSB_DIFF_TO_S8BIT(val)
                if (not IS_PG_TXPWR_DIFF_INVALID(tmp_diff)
                        and IS_PG_TXPWR_DIFF_INVALID(pwr_info.OFDM_Diff[path][tx_idx])):
                    pwr_info.OFDM_Diff[path][tx_idx] = tmp_diff
            offset += 1
        else:
            if chk_path and tx_idx + 1 <= t.max_tx_cnt:
                val = txpwr_map[offset]
                tmp_diff = PG_TXPWR_MSB_DIFF_TO_S8BIT(val)
                if (not IS_PG_TXPWR_DIFF_INVALID(tmp_diff)
                        and IS_PG_TXPWR_DIFF_INVALID(pwr_info.BW40_Diff[path][tx_idx])):
                    pwr_info.BW40_Diff[path][tx_idx] = tmp_diff
                tmp_diff = PG_TXPWR_LSB_DIFF_TO_S8BIT(val)
                if (not IS_PG_TXPWR_DIFF_INVALID(tmp_diff)
                        and IS_PG_TXPWR_DIFF_INVALID(pwr_info.BW20_Diff[path][tx_idx])):
                    pwr_info.BW20_Diff[path][tx_idx] = tmp_diff
            offset += 1

            if chk_path and tx_idx + 1 <= t.max_tx_cnt:
                val = txpwr_map[offset]
                tmp_diff = PG_TXPWR_MSB_DIFF_TO_S8BIT(val)
                if (not IS_PG_TXPWR_DIFF_INVALID(tmp_diff)
                        and IS_PG_TXPWR_DIFF_INVALID(pwr_info.OFDM_Diff[path][tx_idx])):
                    pwr_info.OFDM_Diff[path][tx_idx] = tmp_diff
                tmp_diff = PG_TXPWR_LSB_DIFF_TO_S8BIT(val)
                if (not IS_PG_TXPWR_DIFF_INVALID(tmp_diff)
                        and IS_PG_TXPWR_DIFF_INVALID(pwr_info.CCK_Diff[path][tx_idx])):
                    pwr_info.CCK_Diff[path][tx_idx] = tmp_diff
            offset += 1

    return offset


def hal_load_pg_txpwr_info_path_5g(t, pwr_info: TxPowerInfo5G, path: int, txpwr_map: bytes,
                                   pg_offset: int) -> int:
    hal_spec = t.hal_spec
    chk_path = hal_spec.rfpath_num_5g > path
    offset = pg_offset

    for group in range(MAX_CHNL_GROUP_5G):
        if chk_path:
            tmp_base = txpwr_map[offset]
            if (not IS_PG_TXPWR_BASE_INVALID(hal_spec, tmp_base)
                    and IS_PG_TXPWR_BASE_INVALID(hal_spec, pwr_info.IndexBW40_Base[path][group])):
                pwr_info.IndexBW40_Base[path][group] = tmp_base
        offset += 1

    for tx_idx in range(MAX_TX_COUNT):
        if tx_idx == 0:
            if chk_path:
                val = txpwr_map[offset]
                tmp_diff = PG_TXPWR_MSB_DIFF_TO_S8BIT(val)
                if (not IS_PG_TXPWR_DIFF_INVALID(tmp_diff)
                        and IS_PG_TXPWR_DIFF_INVALID(pwr_info.BW20_Diff[path][tx_idx])):
                    pwr_info.BW20_Diff[path][tx_idx] = tmp_diff
                tmp_diff = PG_TXPWR_LSB_DIFF_TO_S8BIT(val)
                if (not IS_PG_TXPWR_DIFF_INVALID(tmp_diff)
                        and IS_PG_TXPWR_DIFF_INVALID(pwr_info.OFDM_Diff[path][tx_idx])):
                    pwr_info.OFDM_Diff[path][tx_idx] = tmp_diff
            offset += 1
        else:
            if chk_path and tx_idx + 1 <= t.max_tx_cnt:
                val = txpwr_map[offset]
                tmp_diff = PG_TXPWR_MSB_DIFF_TO_S8BIT(val)
                if (not IS_PG_TXPWR_DIFF_INVALID(tmp_diff)
                        and IS_PG_TXPWR_DIFF_INVALID(pwr_info.BW40_Diff[path][tx_idx])):
                    pwr_info.BW40_Diff[path][tx_idx] = tmp_diff
                tmp_diff = PG_TXPWR_LSB_DIFF_TO_S8BIT(val)
                if (not IS_PG_TXPWR_DIFF_INVALID(tmp_diff)
                        and IS_PG_TXPWR_DIFF_INVALID(pwr_info.BW20_Diff[path][tx_idx])):
                    pwr_info.BW20_Diff[path][tx_idx] = tmp_diff
            offset += 1

    # OFDM diff 2T ~ 3T
    if chk_path and t.max_tx_cnt > 1:
        val = txpwr_map[offset]
        tmp_diff = PG_TXPWR_MSB_DIFF_TO_S8BIT(val)
        if not IS_PG_TXPWR_DIFF_INVALID(tmp_diff) and IS_PG_TXPWR_DIFF_INVALID(pwr_info.OFDM_Diff[path][1]):
            pwr_info.OFDM_Diff[path][1] = tmp_diff
        if t.max_tx_cnt > 2:
            tmp_diff = PG_TXPWR_LSB_DIFF_TO_S8BIT(val)
            if not IS_PG_TXPWR_DIFF_INVALID(tmp_diff) and IS_PG_TXPWR_DIFF_INVALID(pwr_info.OFDM_Diff[path][2]):
                pwr_info.OFDM_Diff[path][2] = tmp_diff
    offset += 1

    # OFDM diff 4T
    if chk_path and t.max_tx_cnt > 3:
        val = txpwr_map[offset]
        tmp_diff = PG_TXPWR_LSB_DIFF_TO_S8BIT(val)
        if not IS_PG_TXPWR_DIFF_INVALID(tmp_diff) and IS_PG_TXPWR_DIFF_INVALID(pwr_info.OFDM_Diff[path][3]):
            pwr_info.OFDM_Diff[path][3] = tmp_diff
    offset += 1

    for tx_idx in range(MAX_TX_COUNT):
        if chk_path and tx_idx + 1 <= t.max_tx_cnt:
            val = txpwr_map[offset]
            tmp_diff = PG_TXPWR_MSB_DIFF_TO_S8BIT(val)
            if (not IS_PG_TXPWR_DIFF_INVALID(tmp_diff)
                    and IS_PG_TXPWR_DIFF_INVALID(pwr_info.BW80_Diff[path][tx_idx])):
                pwr_info.BW80_Diff[path][tx_idx] = tmp_diff
            tmp_diff = PG_TXPWR_LSB_DIFF_TO_S8BIT(val)
            if (not IS_PG_TXPWR_DIFF_INVALID(tmp_diff)
                    and IS_PG_TXPWR_DIFF_INVALID(pwr_info.BW160_Diff[path][tx_idx])):
                pwr_info.BW160_Diff[path][tx_idx] = tmp_diff
        offset += 1

    return offset


def hal_load_pg_txpwr_info(t, pg_data: bytes) -> tuple[TxPowerInfo24G, TxPowerInfo5G]:
    """PG data first, then the IC default, then the driver default, until every field is valid."""
    pwr_info_2g = hal_init_pg_txpwr_info_2g(t)
    pwr_info_5g = hal_init_pg_txpwr_info_5g(t)

    for txpwr_src, txpwr_map in (("PG_DATA", pg_data), ("IC_DEF", rtl8822b_pg_txpwr_def_info),
                                 ("DEF", pg_txpwr_def_info)):
        if txpwr_src != "PG_DATA":
            logger.info("RTL8822BU: TX power PG incomplete, filling invalid entries from %s", txpwr_src)
        pg_offset = t.hal_spec.pg_txpwr_saddr
        for path in range(RF_PATH_MAX):
            if not t.hal_spec.rfpath_num_2g > path and not t.hal_spec.rfpath_num_5g > path:
                break
            pg_offset = hal_load_pg_txpwr_info_path_2g(t, pwr_info_2g, path, txpwr_map, pg_offset)
            pg_offset = hal_load_pg_txpwr_info_path_5g(t, pwr_info_5g, path, txpwr_map, pg_offset)

        if hal_chk_pg_txpwr_info_2g(t, pwr_info_2g) and hal_chk_pg_txpwr_info_5g(t, pwr_info_5g):
            return pwr_info_2g, pwr_info_5g

    logger.warning("RTL8822BU: TX power PG still invalid after the driver default")
    return pwr_info_2g, pwr_info_5g


def hal_load_txpwr_info(t, pg_data: bytes) -> TxpwrPG:
    hal_spec = t.hal_spec
    diff_factor = hal_spec.pg_txgi_diff_factor
    pwr_info_2g, pwr_info_5g = hal_load_pg_txpwr_info(t, pg_data)
    hal_data = TxpwrPG()

    for rfpath in range(RF_PATH_MAX):
        if hal_spec.rfpath_num_2g > rfpath:
            hal_data.Index24G_CCK_Base[rfpath] = list(pwr_info_2g.IndexCCK_Base[rfpath])
            hal_data.Index24G_BW40_Base[rfpath] = list(pwr_info_2g.IndexBW40_Base[rfpath])
            for tx_idx in range(MAX_TX_COUNT):
                if tx_idx + 1 > t.max_tx_cnt:
                    break
                hal_data.CCK_24G_Diff[rfpath][tx_idx] = pwr_info_2g.CCK_Diff[rfpath][tx_idx] * diff_factor
                hal_data.OFDM_24G_Diff[rfpath][tx_idx] = pwr_info_2g.OFDM_Diff[rfpath][tx_idx] * diff_factor
                hal_data.BW20_24G_Diff[rfpath][tx_idx] = pwr_info_2g.BW20_Diff[rfpath][tx_idx] * diff_factor

        if hal_spec.rfpath_num_5g > rfpath:
            hal_data.Index5G_BW40_Base[rfpath] = list(pwr_info_5g.IndexBW40_Base[rfpath])
            for tx_idx in range(MAX_TX_COUNT):
                if tx_idx + 1 > t.max_tx_cnt:
                    break
                hal_data.OFDM_5G_Diff[rfpath][tx_idx] = pwr_info_5g.OFDM_Diff[rfpath][tx_idx] * diff_factor
                hal_data.BW20_5G_Diff[rfpath][tx_idx] = pwr_info_5g.BW20_Diff[rfpath][tx_idx] * diff_factor
    return hal_data


def _ch_group(ch: int) -> tuple:
    """[SRC] rtw_get_ch_group (rtw_rf.c:505) — (bw40 group, cck group). 5G has no CCK group."""
    if ch <= 14:
        g = 0 if ch <= 2 else 1 if ch <= 5 else 2 if ch <= 8 else 3 if ch <= 11 else 4
        return g, (5 if ch == 14 else g)
    for hi, g in ((42, 0), (48, 1), (58, 2), (64, 3), (106, 4), (114, 5), (122, 6),
                  (130, 7), (138, 8), (144, 9), (155, 10), (161, 11), (171, 12), (177, 13)):
        if ch <= hi:
            return g, None
    return None, None


# rate sections written for a 2T2R card at BW20 (under_survey false): (key, ntx, hw_rate list).
# hw_rate = sequential DESC_RATE index; the register is 0x1d00/0x1d80 + (hw_rate & 0xfc).
_SECTIONS = (
    ("cck", 1, range(0, 4)),          # CCK 1/2/5.5/11M (2.4G only)
    ("ofdm", 1, range(4, 12)),        # OFDM 6..54M
    ("ht1", 1, range(12, 20)),        # HT MCS0-7  (1ss)
    ("ht2", 2, range(20, 28)),        # HT MCS8-15 (2ss)
    ("vht1", 1, range(44, 54)),       # VHT 1SS MCS0-9
    ("vht2", 2, range(54, 64)),       # VHT 2SS MCS0-9
)


def phy_get_current_tx_num(t, ntx: int) -> int:
    """[SRC] hal_com.c:16520-16536; IS_1T_RATE / IS_2T_RATE (ieee80211.h:952-953) is the section's ntx."""
    tx_num = t.txpath_num_nss[ntx - 1]
    return RF_1TX if tx_num == 0 else tx_num - 1


def phy_get_pg_txpwr_idx(pg: TxpwrPG, path: int, ntx_idx: int, ch: int, section: str) -> int:
    """[SRC] hal_com_phycfg.c:2322 at BW20, u8 sum."""
    g, cck_g = _ch_group(ch)
    if ch <= 14:
        if section == "cck":
            txPower = pg.Index24G_CCK_Base[path][cck_g]
            txPower += pg.CCK_24G_Diff[path][RF_1TX]
            if ntx_idx >= RF_2TX:
                txPower += pg.CCK_24G_Diff[path][RF_2TX]
            return txPower & 0xFF
        txPower = pg.Index24G_BW40_Base[path][g]
        if section == "ofdm":
            txPower += pg.OFDM_24G_Diff[path][RF_1TX]
            if ntx_idx >= RF_2TX:
                txPower += pg.OFDM_24G_Diff[path][RF_2TX]
            return txPower & 0xFF
        txPower += pg.BW20_24G_Diff[path][RF_1TX]
        if section in ("ht2", "vht2"):
            txPower += pg.BW20_24G_Diff[path][RF_2TX]
        return txPower & 0xFF
    txPower = pg.Index5G_BW40_Base[path][g]
    if section == "ofdm":
        txPower += pg.OFDM_5G_Diff[path][RF_1TX]
        if ntx_idx >= RF_2TX:
            txPower += pg.OFDM_5G_Diff[path][RF_2TX]
        return txPower & 0xFF
    txPower += pg.BW20_5G_Diff[path][RF_1TX]
    if section in ("ht2", "vht2"):
        txPower += pg.BW20_5G_Diff[path][RF_2TX]
    return txPower & 0xFF


def hal_com_get_txpwr_idx(t, pg: TxpwrPG, rfpath: int, section: str, ntx: int, cch: int) -> int:
    """[SRC] hal_com_phycfg.c:6061-6133 at BW20; the target/amends terms are 0 (module doc)."""
    ntx_idx = phy_get_current_tx_num(t, ntx)                         # hal_com_phycfg.c:6063
    base = _s8(phy_get_pg_txpwr_idx(pg, rfpath, ntx_idx, cch, section))   # s8 base, hal_com_phycfg.c:6061,6082
    power_idx = base
    if power_idx < 0:                                                 # hal_com_phycfg.c:6130-6133
        power_idx = 0
    elif power_idx > t.hal_spec.txgi_max:
        power_idx = t.hal_spec.txgi_max
    return power_idx


def phy_get_tx_power_index(t, pg: TxpwrPG, RFPath: int, Rate: int, Channel: int) -> int:
    """[SRC] hal_com_phycfg.c:3823-3835 for the legacy MGN rates the power tracking passes; mgn_rate_to_rs
    (rtw_ieee80211.c:120-146) is CCK or OFDM for those."""
    rs = "cck" if IS_CCK_RATE(Rate) else "ofdm"
    return hal_com_get_txpwr_idx(t, pg, RFPath, rs, 1, Channel)       # IS_1T_RATE (ieee80211.h:952)


def set_tx_power_level(t, ch: int, pg: TxpwrPG, rf_2t2r: bool = True) -> None:
    """[SRC] rtl8822b_set_tx_power_level — write the per-channel TXAGC table (0x1d00/0x1d80).

    One 4-byte power index is accumulated per path and flushed to `base + (hw_rate & 0xfc)` whenever
    the rate index crosses a dword boundary (`hw_rate % 4 == 3`); the buffer carries across rate
    sections, so a boundary register (e.g. 0x1d34) legitimately mixes VHT-1SS and VHT-2SS rates."""
    for path in (0, 1) if rf_2t2r else (0,):
        buf = 0
        for section, ntx, hw_rates in _SECTIONS:
            if section == "cck" and ch > 14:
                continue
            power_idx = hal_com_get_txpwr_idx(t, pg, path, section, ntx, ch)
            for hw in hw_rates:
                shift = hw & 0x3
                buf |= power_idx << (shift * 8)
                if shift == 3:
                    t.write32(_TXAGC_BASE[path] + (hw & 0xFC), buf & 0xFFFFFFFF)
                    buf = 0
