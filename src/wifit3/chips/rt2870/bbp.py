"""BBP (baseband processor) init for the RT2870 family: ``rt2800_init_bbp`` [SRC
rt2800lib.c:7247-7309] → ``rt2800_init_bbp_28xx`` [SRC rt2800lib.c:6482-6519], then the
EEPROM BBP overlay."""
from __future__ import annotations

from . import constants as C
from .constants import ChipInfo, get_field
from .eeprom import EepromValues
from .transport import RT2870Transport


def init_bbp_28xx(t: RT2870Transport, chip: ChipInfo) -> None:
    """[SRC rt2800lib.c:6482-6519 rt2800_init_bbp_28xx]"""
    t.bbp_write(65, 0x2C)
    t.bbp_write(66, 0x38)

    if chip.rt_rev(C.RT2860, C.REV_RT2860C):   # TODO: verify, untested here, needs an RT2860C
        t.bbp_write(69, 0x16)
        t.bbp_write(73, 0x12)
    else:
        t.bbp_write(69, 0x12)
        t.bbp_write(73, 0x10)

    t.bbp_write(70, 0x0A)
    t.bbp_write(81, 0x37)
    t.bbp_write(82, 0x62)
    t.bbp_write(83, 0x6A)

    if chip.rt_rev(C.RT2860, C.REV_RT2860D):   # TODO: verify, untested here, needs an RT2860D
        t.bbp_write(84, 0x19)
    else:
        t.bbp_write(84, 0x99)

    t.bbp_write(86, 0x00)
    t.bbp_write(91, 0x04)
    t.bbp_write(92, 0x00)
    t.bbp_write(103, 0x00)
    t.bbp_write(105, 0x05)
    t.bbp_write(106, 0x35)


def init_bbp(t: RT2870Transport, chip: ChipInfo, ev: EepromValues) -> None:
    """[SRC rt2800lib.c:7247-7309 rt2800_init_bbp] for RT2860/RT2872 (not a 305x SoC on USB)."""
    init_bbp_28xx(t, chip)

    for i in range(C.EEPROM_BBP_SIZE):
        word = ev.word(C.EEPROM_BBP_START + i)
        if word != 0xFFFF and word != 0x0000:
            t.bbp_write(get_field(word, C.EEPROM_BBP_REG_ID),
                        get_field(word, C.EEPROM_BBP_VALUE))
