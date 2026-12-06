"""rt2800_get_default_vgc / rt2800_set_vgc for reset_tuner (rt2800lib.c:5723-5778).

The periodic link tuner never runs: rt2x00link_start_tuner returns for a monitor-only device
(rt2x00link.c:228-229).
"""
from __future__ import annotations

from .bbp import bbp_write_with_rx_chain
from .constants import RT_RT3572
from .transport import RT3572Transport


def get_default_vgc(
    silicon_id: int, channel: int, lna_gain: int, *, ht40: bool = False
) -> int:
    """rt2800_get_default_vgc (rt2800lib.c:5723-5756), the RT3572 arms."""
    if channel <= 14:                       # 2.4 GHz
        return (0x1C + 2 * lna_gain) & 0xFF
    # 5 GHz
    base = 0x3A if ht40 else 0x32
    return (base + (lna_gain * 5) // 3) & 0xFF


def set_vgc(
    t: RT3572Transport, silicon_id: int, vgc: int, *, rx_chain_num: int
) -> None:
    """rt2800_set_vgc (rt2800lib.c:5758-5778): RT3572 writes BBP66 on each RX chain."""
    if silicon_id == RT_RT3572:
        bbp_write_with_rx_chain(t, 66, vgc, rx_chain_num=rx_chain_num)
