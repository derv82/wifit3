"""rt2800_get_default_vgc / rt2800_set_vgc for reset_tuner (rt2800lib.c:5723-5784).

The periodic link tuner never runs: rt2x00link_start_tuner returns for a monitor-only device
(rt2x00link.c:228-229).
"""
from __future__ import annotations

from .transport import RT3070Transport


def get_default_vgc(lna_gain: int) -> int:
    """rt2800_get_default_vgc (rt2800lib.c:5723-5757), the 2.4 GHz RT3070/RT3071 arm (5727-5739); u8 vgc."""
    vgc = 0x1C + (2 * lna_gain)
    return vgc & 0xFF


def reset_tuner(t: RT3070Transport, lna_gain: int) -> None:
    """rt2800_reset_tuner -> rt2800_set_vgc (rt2800lib.c:5759-5784): qual->vgc_level is 0 after
    rt2x00link_reset_tuner's memset (rt2x00link.c:268), so a default VGC of 0 writes nothing."""
    vgc_level = get_default_vgc(lna_gain)
    if vgc_level != 0:
        t.bbp_write(66, vgc_level)
