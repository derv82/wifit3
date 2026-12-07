"""BBP66 VGC link tuning for the RT2870 family [SRC rt2800lib.c:5723-5830].

``reset_tuner`` runs on every channel config (``rt2x00link_reset_tuner`` zeroes the cached
vgc_level first, so BBP66 is always rewritten). ``link_tuner`` is the periodic worker, which
rt2x00link schedules only for STA/AP interfaces, so a monitor interface never runs it.
"""
from __future__ import annotations

from . import constants as C
from .constants import ChipInfo
from .transport import RT2870Transport


def get_default_vgc(lna_gain: int, band_2ghz: bool) -> int:
    """[SRC rt2800lib.c:5723-5757 rt2800_get_default_vgc], RT2860/RT2872 arms, 20 MHz."""
    if band_2ghz:
        return 0x2E + lna_gain
    return 0x32 + (lna_gain * 5) // 3


def reset_tuner(t: RT2870Transport, lna_gain: int, band_2ghz: bool) -> None:
    """[SRC rt2800lib.c:5781-5785 rt2800_reset_tuner → rt2800_set_vgc]"""
    t.bbp_write(66, get_default_vgc(lna_gain, band_2ghz))


def link_tuner(t: RT2870Transport, chip: ChipInfo, lna_gain: int, band_2ghz: bool,
               rssi: int, vgc_level: int) -> int:
    """[SRC rt2800lib.c:5787-5830 rt2800_link_tuner], the default arm. Returns the new
    vgc_level; BBP66 is written only when it changes."""
    if chip.rt_rev(C.RT2860, C.REV_RT2860C):
        return vgc_level
    vgc = get_default_vgc(lna_gain, band_2ghz)
    if rssi > -80:
        vgc += 0x10
    if vgc != vgc_level:
        t.bbp_write(66, vgc)
    return vgc
