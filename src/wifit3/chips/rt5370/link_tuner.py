"""rt2800_get_default_vgc / rt2800_reset_tuner for rt2x00link_reset_tuner (rt2800lib.c:5723-5784).

The periodic link tuner never runs: rt2x00link_start_tuner returns for a monitor-only device
(rt2x00link.c:228-229).
"""
from __future__ import annotations

from . import constants as C
from .constants import ChipInfo
from .transport import RT5370Transport


def get_default_vgc(chip: ChipInfo, lna_gain: int, band_2ghz: bool = True) -> int:
    """Default BBP66 VGC for the current band/LNA [SRC rt2800lib.c:5723-5757].

    #TODO untestable: the 5 GHz arm — this card is 2.4 GHz only."""
    if band_2ghz:
        # RT5390/RT5392 (and the rt3/rt5 family) use 0x1c + 2*lna_gain; the legacy
        # 0x2e + lna_gain arm is RT2860/RT2870-class silicon [SRC rt2800lib.c:5728-5741].
        if chip.is_rt(C.RT5390) or chip.is_rt(C.RT5392):
            vgc = 0x1C + 2 * lna_gain
        else:
            vgc = 0x2E + lna_gain
    else:
        vgc = 0x32 + (lna_gain * 5) // 3   # #TODO untestable: 5 GHz, non-HT40 default
    return vgc & 0xFF                      # u8 vgc


def reset_tuner(t: RT5370Transport, chip: ChipInfo, lna_gain: int) -> None:
    """rt2x00link_reset_tuner zeroes qual->vgc_level (rt2x00link.c:269), then rt2800_reset_tuner ->
    rt2800_set_vgc writes BBP66 only if the level differs (rt2800lib.c:5759-5784)."""
    vgc_level = get_default_vgc(chip, lna_gain)
    if vgc_level != 0:
        t.bbp_write(66, vgc_level)
