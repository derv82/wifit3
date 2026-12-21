"""RTL8821CU per-channel TX power (TXAGC) — the `0x1d00` writes that close a channel tune.

`rtl8821c_set_tx_power_level` [SRC] rtl8821c_phy.c:556 loops the rate sections, computes a per-rate
power index, and writes it into the TXAGC table at `0x1d00 + (hw_rate & 0xfc)`, 4 rates packed per
dword (`rtl8821c_set_tx_power_index` [SRC] :420 -> `config_phydm_write_txagc_8821c`). 8821C is 1T1R,
so only the 1SS sections (CCK / OFDM / HT MCS0-7 / VHT-1SS) are written — all to `0x1d00` (the path-A
register, forced by `set_tx_power_index`) even though a BTG card looks the index up on RF_PATH_B.

The full index is `base + min((by_rate + ...), rlimit, limit, ulimit) + tpc + ...` [SRC]
hal_com_phycfg.c:6055. The captured DKMS build compiles **`CONFIG_TXPWR_BY_RATE_EN=n` +
`CONFIG_TXPWR_LIMIT_EN=n`** [SRC] Makefile:94,96, so `by_rate` folds to 0 and the regulatory limit
early-returns; every other term is 0 at init. The index reduces to **`base = phy_get_pg_txpwr_idx`**
(the EFUSE PG base), verified `base == wire` on channel 1 (CCK 0x2d / OFDM 0x2a / HT-VHT 0x28).

Consequence (documented, not silent): wifit3 applies **no regulatory TX-power cap** here, matching
the captured driver's default build. The user owns regional compliance for any manual TX.

PG base block at logical EFUSE `pg_txpwr_saddr = 0x10` [SRC] rtl8821c_halinit.c:61; per-path layout
`PG_TXPWR_1PATH_BYTE_NUM_2G = 18` / `_5G = 24` [SRC] hal_com_phycfg.c:20,23 via
`hal_load_pg_txpwr_info_path_2g` [SRC] :714.
"""
from __future__ import annotations

from dataclasses import dataclass

_TXAGC_BASE_A = 0x1D00
_PG_SADDR = 0x10
_PG_1PATH = 18 + 24                # 2.4G (18) + 5G (24) bytes per path
_GRP_2G = 6                        # MAX_CHNL_GROUP_24G (CCK base count; BW40 base = this - 1)
_SWITCH_TO_BTG = 0


_BYTES_2G = 18                     # PG_TXPWR_1PATH_BYTE_NUM_2G (5G block starts after this)
_GRP_5G = 14                       # MAX_CHNL_GROUP_5G (BW40-1S base groups)

_TXGI_MAX = 63                     # hal_spec->txgi_max [SRC] rtl8821c_halinit.c:48; clamp / base-valid
# IC-default PG bases [SRC] rtl8821c_pg_txpwr_def_info hal_com_phycfg.c:356-363 — the multi-source
# fallback substitutes these for any invalid (> txgi_max) EFUSE base byte (:1004-1071). Diffs need no
# fallback: an unfused 0xFF nibble parses to -1, which the vendor treats as a valid diff.
_IC_DEF_BASE_2G = 0x2D
_IC_DEF_BASE_5G = 0x28


def _base_or_def(raw: int, ic_def: int) -> int:
    """hal_load_pg_txpwr_info base fallback [SRC] hal_com_phycfg.c:742 — IS_PG_TXPWR_BASE_INVALID is
    `base > txgi_max`; an invalid (e.g. unfused 0xFF) EFUSE base drops to the IC-default PG base."""
    return raw if raw <= _TXGI_MAX else ic_def


@dataclass
class TxpwrPG:
    """Per-path PG TX-power base + the 1T BW20-relevant diffs (both bands) — enough for the BW20
    base lookup. The 2T/3T/4T diff bytes are skipped (1T1R)."""
    cck_base: list        # [path][group]  (6 groups)
    bw40_base_2g: list    # [path][group]  (5 groups)
    ofdm_1t: list         # [path]
    bw20_1t: list         # [path]
    bw40_base_5g: list    # [path][group]  (14 groups)
    ofdm_5g_1t: list      # [path]
    bw20_5g_1t: list      # [path]


def _s4(nib: int) -> int:
    """Low-nibble signed-4-bit -> s8 (PG_TXPWR_*_DIFF_TO_S8BIT)."""
    return nib - 16 if (nib & 0x8) else nib


def parse_pg(log_map: bytes, npaths: int = 2) -> TxpwrPG:
    """Decode the PG TX-power base (both paths) from the logical EFUSE map. 2.4G block (18 B): CCK
    base x6, BW40 base x5, diff byte 0 = BW20-1T[7:4] | OFDM-1T[3:0]. 5G block (next 24 B [SRC]
    hal_com_phycfg.c:844): BW40-1S base x14, then diff byte 0 = BW20-1T[7:4] | OFDM-1T[3:0]. The
    rest of each block (2T/3T/4T diffs) is skipped via the fixed per-path stride."""
    cck, bw40, ofdm_1t, bw20_1t = [], [], [], []
    bw40_5g, ofdm_5g, bw20_5g = [], [], []
    for p in range(npaths):
        base = _PG_SADDR + p * _PG_1PATH
        cck.append([_base_or_def(log_map[base + g], _IC_DEF_BASE_2G) for g in range(_GRP_2G)])
        bw40.append([_base_or_def(log_map[base + _GRP_2G + g], _IC_DEF_BASE_2G)
                     for g in range(_GRP_2G - 1)])
        d0 = log_map[base + _GRP_2G + (_GRP_2G - 1)]     # first 2.4G diff byte
        ofdm_1t.append(_s4(d0 & 0xF))
        bw20_1t.append(_s4(d0 >> 4))
        base5 = base + _BYTES_2G
        bw40_5g.append([_base_or_def(log_map[base5 + g], _IC_DEF_BASE_5G) for g in range(_GRP_5G)])
        d5 = log_map[base5 + _GRP_5G]                    # first 5G diff byte
        ofdm_5g.append(_s4(d5 & 0xF))
        bw20_5g.append(_s4(d5 >> 4))
    return TxpwrPG(cck, bw40, ofdm_1t, bw20_1t, bw40_5g, ofdm_5g, bw20_5g)


def _ch_group_2g(ch: int) -> tuple[int, int]:
    """rtw_get_ch_group [SRC] rtw_rf.c:505 — 2.4G (bw40 group, cck group)."""
    g = 0 if ch <= 2 else 1 if ch <= 5 else 2 if ch <= 8 else 3 if ch <= 11 else 4
    return g, (5 if ch == 14 else g)


# 5G BW40-1S group boundaries (upper channel of each group) [SRC] rtw_rf.c:531-558.
_GRP_5G_HI = (42, 48, 58, 64, 106, 114, 122, 130, 138, 144, 155, 161, 171, 177)


def _ch_group_5g(ch: int) -> int:
    """rtw_get_ch_group [SRC] rtw_rf.c:531 — the 5 GHz BW40-1S base group (0-13)."""
    for g, hi in enumerate(_GRP_5G_HI):
        if ch <= hi:
            return g
    return _GRP_5G - 1


# 1T rate sections written at init (under_survey false). hw_rate is the DESC rate index; the
# register is 0x1d00 + (hw_rate & 0xfc). [SRC] rtl8821c_set_tx_power_level rtl8821c_phy.c:556
_SECTIONS = (
    ("cck", range(0, 4)),          # CCK 1/2/5.5/11M
    ("ofdm", range(4, 12)),        # OFDM 6..54M
    ("ht", range(12, 20)),         # HT MCS0-7 (1ss)
    ("vht", range(44, 54)),        # VHT 1SS MCS0-9 (DESC 0x2c-0x35)
)
_SECTIONS_5G = _SECTIONS[1:]       # 5G has no CCK (rate section skipped)
_VHTSS1MCS9 = 53                   # the extra flush point besides hw_rate%4==3


def _pg_base(pg: TxpwrPG, path: int, ch: int, section: str, is_5g: bool) -> int:
    """phy_get_pg_txpwr_idx [SRC] hal_com_phycfg.c:2322 at BW20 — EFUSE PG base + section diff:
    CCK is the CCK base; OFDM adds the OFDM-1T diff; HT/VHT add the BW20-1T diff (per band)."""
    if is_5g:
        base = pg.bw40_base_5g[path][_ch_group_5g(ch)]
        return base + (pg.ofdm_5g_1t[path] if section == "ofdm" else pg.bw20_5g_1t[path])
    g, cck_g = _ch_group_2g(ch)
    if section == "cck":
        return pg.cck_base[path][cck_g]
    base = pg.bw40_base_2g[path][g]
    if section == "ofdm":
        return base + pg.ofdm_1t[path]
    return base + pg.bw20_1t[path]


def phy_get_tx_power_index(info, RFPath: int, rs: str, Channel: int) -> int:
    """[SRC] hal_com_phycfg.c:3824-3836 -> hal_com_get_txpwr_idx :6055 at BW20: the PG base of rate
    section ``rs``, clamped to [0, txgi_max] (:6126-6129)."""
    pg = parse_pg(info.log_map)
    return min(_TXGI_MAX, max(0, _pg_base(pg, RFPath, Channel, rs, Channel > 14)))


def set_tx_power_level(t, info, channel: int) -> None:
    """rtl8821c_set_tx_power_level [SRC] rtl8821c_phy.c:556 — write the per-channel TXAGC table
    (0x1d00). A BTG 2.4 GHz card looks the index up on RF_PATH_B; the register write is always
    path A. 4 rate bytes accumulate per dword, flushed at hw_rate%4==3 (and at the last VHT rate).
    A 5G channel uses RF_PATH_A's 5G PG and skips the CCK section.

    under_survey_ch is FALSE at init, so all four (three on 5G) 1SS sections are written."""
    btg = info.default_rf_set == _SWITCH_TO_BTG
    is_5g = channel > 14
    path = 1 if (channel <= 14 and btg) else 0          # RF_PATH_B for a BTG 2.4 GHz card
    buf = 0
    for section, hw_rates in (_SECTIONS_5G if is_5g else _SECTIONS):
        val = phy_get_tx_power_index(info, path, section, channel)
        for hw in hw_rates:
            shift = hw & 0x3
            buf |= val << (shift * 8)
            if shift == 3 or hw == _VHTSS1MCS9:
                t.write32(_TXAGC_BASE_A + (hw & 0xFC), buf & 0xFFFFFFFF)
                buf = 0
