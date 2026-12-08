"""rt2800_get_default_vgc / rt2800_set_vgc for reset_tuner (rt2800lib.c:5723-5784).

The periodic link tuner never runs: rt2x00link_start_tuner returns for a monitor-only device
(rt2x00link.c:228-229).
"""
from __future__ import annotations

from .transport import RT2870Transport


def get_default_vgc(lna_gain: int, curr_band_2ghz: bool) -> int:
    """rt2800_get_default_vgc (rt2800lib.c:5723-5757), RT2860/RT2872 arms, 20 MHz; u8 vgc."""
    if curr_band_2ghz:
        vgc = 0x2E + lna_gain
    else:
        vgc = 0x32 + (lna_gain * 5) // 3
    return vgc & 0xFF


def reset_tuner(t: RT2870Transport, lna_gain: int, curr_band_2ghz: bool) -> None:
    """rt2800_reset_tuner -> rt2800_set_vgc (rt2800lib.c:5759-5784): qual->vgc_level is 0 after
    rt2x00link_reset_tuner's memset (rt2x00link.c:269), so a default VGC of 0 writes nothing."""
    vgc_level = get_default_vgc(lna_gain, curr_band_2ghz)
    if vgc_level != 0:
        t.bbp_write(66, vgc_level)
