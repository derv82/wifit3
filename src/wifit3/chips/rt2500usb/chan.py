"""rt2500usb RF register access + channel tuning.

The RF synthesizer is programmed serially through PHY_CSR9 (low 16 bits)
and PHY_CSR10 (high bits + RF_BUSY trigger + bit count). RF registers are
**write-only** — there is no read path. Port of rt2500usb.c:
  * rt2500usb_rf_write       (179-206)
  * rt2500usb_config_channel (582-611)
  * rf_vals_bg_{2522,2523,2524,2525,2525e} + rf_vals_5222 (1511-1660)

The RF chip is a per-card runtime discriminator (EEPROM_ANTENNA_RF_TYPE); all
six kernel rf_vals tables are ported so the driver tunes whichever synth the
EEPROM reports. The RT2500USB.md reference unit is RF2525E; the other five are
ported 1:1 but not hardware-verified.

Verified against driver_captures/captures_rt2500usb/capture-2 channel-1 set
(frames 1237-1271): the RF2525E "half-band first" RF[2] write
(0x000008aa → PHY_CSR9=0x08aa, PHY_CSR10=0x9400) and the full
RF[1..4] sequence match the kernel 1:1. (The capture used power_level
20, so its RF[3] = 0x00062911; the value is a runtime parameter.)
"""
from __future__ import annotations

from wifit3.errors import SetChannelError

from .bbp import bbp_read, bbp_write
from .constants import (
    ANTENNA_A,
    ANTENNA_HW_DIVERSITY,
    ANTENNA_SW_DIVERSITY,
    BBP_R2_TX_ANTENNA,
    BBP_R2_TX_IQ_FLIP,
    BBP_R14_RX_ANTENNA,
    BBP_R14_RX_IQ_FLIP,
    EEPROM_ANTENNA_RX_DEFAULT,
    EEPROM_ANTENNA_TX_DEFAULT,
    MAX_TXPOWER,
    MIN_TXPOWER,
    PHY_CSR5,
    PHY_CSR5_CCK,
    PHY_CSR5_CCK_FLIP,
    PHY_CSR6,
    PHY_CSR6_OFDM,
    PHY_CSR6_OFDM_FLIP,
    PHY_CSR9,
    PHY_CSR9_RF_VALUE,
    PHY_CSR10,
    PHY_CSR10_RF_BUSY,
    PHY_CSR10_RF_IF_SELECT,
    PHY_CSR10_RF_NUMBER_OF_BITS,
    PHY_CSR10_RF_VALUE,
    RF2522,
    RF2523,
    RF2524,
    RF2525,
    RF2525E,
    RF3_TXPOWER,
    RF5222,
)
from .transport import RT2500USBTransport, get_field16, set_field16

# rf_channel tables: channel -> (rf1, rf2, rf3, rf4). rf3 carries the
# TXPOWER field, overwritten per-tune. rf4 == 0 means "no RF[4] write".
# One table per RF chip, keyed by EEPROM_ANTENNA_RF_TYPE; all six are ported
# 1:1 from the kernel rf_vals_* arrays so the driver tunes whatever synth the
# card's EEPROM reports.

# rt2500usb.c:1511-1526 (RF2522). rf4 == 0: RF2522 issues no RF[4] write.
RF_VALS_2522: dict[int, tuple[int, int, int, int]] = {
    1:  (0x00002050, 0x000c1fda, 0x00000101, 0x00000000),
    2:  (0x00002050, 0x000c1fee, 0x00000101, 0x00000000),
    3:  (0x00002050, 0x000c2002, 0x00000101, 0x00000000),
    4:  (0x00002050, 0x000c2016, 0x00000101, 0x00000000),
    5:  (0x00002050, 0x000c202a, 0x00000101, 0x00000000),
    6:  (0x00002050, 0x000c203e, 0x00000101, 0x00000000),
    7:  (0x00002050, 0x000c2052, 0x00000101, 0x00000000),
    8:  (0x00002050, 0x000c2066, 0x00000101, 0x00000000),
    9:  (0x00002050, 0x000c207a, 0x00000101, 0x00000000),
    10: (0x00002050, 0x000c208e, 0x00000101, 0x00000000),
    11: (0x00002050, 0x000c20a2, 0x00000101, 0x00000000),
    12: (0x00002050, 0x000c20b6, 0x00000101, 0x00000000),
    13: (0x00002050, 0x000c20ca, 0x00000101, 0x00000000),
    14: (0x00002050, 0x000c20fa, 0x00000101, 0x00000000),
}

# rt2500usb.c:1532-1547 (RF2523).
RF_VALS_2523: dict[int, tuple[int, int, int, int]] = {
    1:  (0x00022010, 0x00000c9e, 0x000e0111, 0x00000a1b),
    2:  (0x00022010, 0x00000ca2, 0x000e0111, 0x00000a1b),
    3:  (0x00022010, 0x00000ca6, 0x000e0111, 0x00000a1b),
    4:  (0x00022010, 0x00000caa, 0x000e0111, 0x00000a1b),
    5:  (0x00022010, 0x00000cae, 0x000e0111, 0x00000a1b),
    6:  (0x00022010, 0x00000cb2, 0x000e0111, 0x00000a1b),
    7:  (0x00022010, 0x00000cb6, 0x000e0111, 0x00000a1b),
    8:  (0x00022010, 0x00000cba, 0x000e0111, 0x00000a1b),
    9:  (0x00022010, 0x00000cbe, 0x000e0111, 0x00000a1b),
    10: (0x00022010, 0x00000d02, 0x000e0111, 0x00000a1b),
    11: (0x00022010, 0x00000d06, 0x000e0111, 0x00000a1b),
    12: (0x00022010, 0x00000d0a, 0x000e0111, 0x00000a1b),
    13: (0x00022010, 0x00000d0e, 0x000e0111, 0x00000a1b),
    14: (0x00022010, 0x00000d1a, 0x000e0111, 0x00000a03),
}

# rt2500usb.c:1553-1568 (RF2524).
RF_VALS_2524: dict[int, tuple[int, int, int, int]] = {
    1:  (0x00032020, 0x00000c9e, 0x00000101, 0x00000a1b),
    2:  (0x00032020, 0x00000ca2, 0x00000101, 0x00000a1b),
    3:  (0x00032020, 0x00000ca6, 0x00000101, 0x00000a1b),
    4:  (0x00032020, 0x00000caa, 0x00000101, 0x00000a1b),
    5:  (0x00032020, 0x00000cae, 0x00000101, 0x00000a1b),
    6:  (0x00032020, 0x00000cb2, 0x00000101, 0x00000a1b),
    7:  (0x00032020, 0x00000cb6, 0x00000101, 0x00000a1b),
    8:  (0x00032020, 0x00000cba, 0x00000101, 0x00000a1b),
    9:  (0x00032020, 0x00000cbe, 0x00000101, 0x00000a1b),
    10: (0x00032020, 0x00000d02, 0x00000101, 0x00000a1b),
    11: (0x00032020, 0x00000d06, 0x00000101, 0x00000a1b),
    12: (0x00032020, 0x00000d0a, 0x00000101, 0x00000a1b),
    13: (0x00032020, 0x00000d0e, 0x00000101, 0x00000a1b),
    14: (0x00032020, 0x00000d1a, 0x00000101, 0x00000a03),
}

# rt2500usb.c:1574-1589 (RF2525) and 1595-1610 (RF2525E).
RF_VALS_2525: dict[int, tuple[int, int, int, int]] = {
    1:  (0x00022020, 0x00080c9e, 0x00060111, 0x00000a1b),
    2:  (0x00022020, 0x00080ca2, 0x00060111, 0x00000a1b),
    3:  (0x00022020, 0x00080ca6, 0x00060111, 0x00000a1b),
    4:  (0x00022020, 0x00080caa, 0x00060111, 0x00000a1b),
    5:  (0x00022020, 0x00080cae, 0x00060111, 0x00000a1b),
    6:  (0x00022020, 0x00080cb2, 0x00060111, 0x00000a1b),
    7:  (0x00022020, 0x00080cb6, 0x00060111, 0x00000a1b),
    8:  (0x00022020, 0x00080cba, 0x00060111, 0x00000a1b),
    9:  (0x00022020, 0x00080cbe, 0x00060111, 0x00000a1b),
    10: (0x00022020, 0x00080d02, 0x00060111, 0x00000a1b),
    11: (0x00022020, 0x00080d06, 0x00060111, 0x00000a1b),
    12: (0x00022020, 0x00080d0a, 0x00060111, 0x00000a1b),
    13: (0x00022020, 0x00080d0e, 0x00060111, 0x00000a1b),
    14: (0x00022020, 0x00080d1a, 0x00060111, 0x00000a03),
}

RF_VALS_2525E: dict[int, tuple[int, int, int, int]] = {
    1:  (0x00022010, 0x0000089a, 0x00060111, 0x00000e1b),
    2:  (0x00022010, 0x0000089e, 0x00060111, 0x00000e07),
    3:  (0x00022010, 0x0000089e, 0x00060111, 0x00000e1b),
    4:  (0x00022010, 0x000008a2, 0x00060111, 0x00000e07),
    5:  (0x00022010, 0x000008a2, 0x00060111, 0x00000e1b),
    6:  (0x00022010, 0x000008a6, 0x00060111, 0x00000e07),
    7:  (0x00022010, 0x000008a6, 0x00060111, 0x00000e1b),
    8:  (0x00022010, 0x000008aa, 0x00060111, 0x00000e07),
    9:  (0x00022010, 0x000008aa, 0x00060111, 0x00000e1b),
    10: (0x00022010, 0x000008ae, 0x00060111, 0x00000e07),
    11: (0x00022010, 0x000008ae, 0x00060111, 0x00000e1b),
    12: (0x00022010, 0x000008b2, 0x00060111, 0x00000e07),
    13: (0x00022010, 0x000008b2, 0x00060111, 0x00000e1b),
    14: (0x00022010, 0x000008b6, 0x00060111, 0x00000e23),
}

# RF2525E half-band-higher RF[2] pre-write (rt2500usb.c:594-599), per channel.
RF2525E_HALFBAND: dict[int, int] = {
    1: 0x000008aa, 2: 0x000008ae, 3: 0x000008ae, 4: 0x000008b2,
    5: 0x000008b2, 6: 0x000008b6, 7: 0x000008b6, 8: 0x000008ba,
    9: 0x000008ba, 10: 0x000008be, 11: 0x000008b7, 12: 0x00000902,
    13: 0x00000902, 14: 0x00000906,
}

# rt2500usb.c:1616-1660 (RF5222). RF5222 shares RF2525E/RF5222's TX I/Q flip but has
# no half-band pre-tune (that is RF2525E-only in config_channel).
RF_VALS_5222: dict[int, tuple[int, int, int, int]] = {
    1:  (0x00022020, 0x00001136, 0x00000101, 0x00000a0b),
    2:  (0x00022020, 0x0000113a, 0x00000101, 0x00000a0b),
    3:  (0x00022020, 0x0000113e, 0x00000101, 0x00000a0b),
    4:  (0x00022020, 0x00001182, 0x00000101, 0x00000a0b),
    5:  (0x00022020, 0x00001186, 0x00000101, 0x00000a0b),
    6:  (0x00022020, 0x0000118a, 0x00000101, 0x00000a0b),
    7:  (0x00022020, 0x0000118e, 0x00000101, 0x00000a0b),
    8:  (0x00022020, 0x00001192, 0x00000101, 0x00000a0b),
    9:  (0x00022020, 0x00001196, 0x00000101, 0x00000a0b),
    10: (0x00022020, 0x0000119a, 0x00000101, 0x00000a0b),
    11: (0x00022020, 0x0000119e, 0x00000101, 0x00000a0b),
    12: (0x00022020, 0x000011a2, 0x00000101, 0x00000a0b),
    13: (0x00022020, 0x000011a6, 0x00000101, 0x00000a0b),
    14: (0x00022020, 0x000011ae, 0x00000101, 0x00000a1b),

    # 802.11 UNI / HyperLan 2
    36:  (0x00022010, 0x00018896, 0x00000101, 0x00000a1f),
    40:  (0x00022010, 0x0001889a, 0x00000101, 0x00000a1f),
    44:  (0x00022010, 0x0001889e, 0x00000101, 0x00000a1f),
    48:  (0x00022010, 0x000188a2, 0x00000101, 0x00000a1f),
    52:  (0x00022010, 0x000188a6, 0x00000101, 0x00000a1f),
    66:  (0x00022010, 0x000188aa, 0x00000101, 0x00000a1f),     # the C's 66 (rt2500usb.c:1638), between 52 and 60
    60:  (0x00022010, 0x000188ae, 0x00000101, 0x00000a1f),
    64:  (0x00022010, 0x000188b2, 0x00000101, 0x00000a1f),

    # 802.11 HyperLan 2
    100: (0x00022010, 0x00008802, 0x00000101, 0x00000a0f),
    104: (0x00022010, 0x00008806, 0x00000101, 0x00000a0f),
    108: (0x00022010, 0x0000880a, 0x00000101, 0x00000a0f),
    112: (0x00022010, 0x0000880e, 0x00000101, 0x00000a0f),
    116: (0x00022010, 0x00008812, 0x00000101, 0x00000a0f),
    120: (0x00022010, 0x00008816, 0x00000101, 0x00000a0f),
    124: (0x00022010, 0x0000881a, 0x00000101, 0x00000a0f),
    128: (0x00022010, 0x0000881e, 0x00000101, 0x00000a0f),
    132: (0x00022010, 0x00008822, 0x00000101, 0x00000a0f),
    136: (0x00022010, 0x00008826, 0x00000101, 0x00000a0f),

    # 802.11 UNII
    140: (0x00022010, 0x0000882a, 0x00000101, 0x00000a0f),
    149: (0x00022020, 0x000090a6, 0x00000101, 0x00000a07),
    153: (0x00022020, 0x000090ae, 0x00000101, 0x00000a07),
    157: (0x00022020, 0x000090b6, 0x00000101, 0x00000a07),
    161: (0x00022020, 0x000090be, 0x00000101, 0x00000a07),
}

_RF_TABLES: dict[int, dict[int, tuple[int, int, int, int]]] = {
    RF2522: RF_VALS_2522, RF2523: RF_VALS_2523, RF2524: RF_VALS_2524,
    RF2525: RF_VALS_2525, RF2525E: RF_VALS_2525E, RF5222: RF_VALS_5222,
}


def TXPOWER_TO_DEV(txpower: int) -> int:
    """rt2500usb.h:841-842: clamp_t(u8, ...) casts to u8, then clamps."""
    return min(max(txpower & 0xFF, MIN_TXPOWER), MAX_TXPOWER)


def rf_write(t: RT2500USBTransport, word: int, value: int) -> None:
    """Serially program RF register ``word`` with a 20-bit ``value``
    (rt2500usb.c:179-206).

    PHY_CSR9 takes the low 16 bits; PHY_CSR10 takes bits 16-19 plus the
    20-bit-count + RF_BUSY trigger. ``word`` is not transmitted to the
    chip; it indexes the RF shadow ``t.rf``.
    """
    with t.csr_mutex:
        available, _ = t.regbusy_read(PHY_CSR10, PHY_CSR10_RF_BUSY)
        if available:
            t.register_write_lock(PHY_CSR9, set_field16(0, PHY_CSR9_RF_VALUE, value & 0xFFFF))

            reg = 0
            reg = set_field16(reg, PHY_CSR10_RF_VALUE, (value >> 16) & 0xFF)
            reg = set_field16(reg, PHY_CSR10_RF_NUMBER_OF_BITS, 20)
            reg = set_field16(reg, PHY_CSR10_RF_IF_SELECT, 0)
            reg = set_field16(reg, PHY_CSR10_RF_BUSY, 1)
            t.register_write_lock(PHY_CSR10, reg)
            t.rf[word - 1] = value                  # rt2x00_rf_write (rt2x00.h:1056-1061)


def config_channel(
    t: RT2500USBTransport,
    rf_type: int,
    channel: int,
    txpower: int,
) -> None:
    """Tune the RF to ``channel`` (rt2500usb.c:582-611).

    ``rf_type`` is the per-card EEPROM RF chip (EEPROM_ANTENNA_RF_TYPE); each
    of the six chips has its own rf_vals table. Only RF2525E gets the half-band pre-tune.
    """
    table = _RF_TABLES[rf_type]
    if channel not in table:
        raise SetChannelError(f"channel {channel} out of range for this RF")

    rf1, rf2, rf3, rf4 = table[channel]

    # set_field16 is width-agnostic; RF3_TXPOWER is a 32-bit-space mask.
    rf3 = set_field16(rf3, RF3_TXPOWER, TXPOWER_TO_DEV(txpower))

    # RF2525E: pre-tune RF[2] half a band higher, then RF[4] (584-604).
    if rf_type == RF2525E:
        rf_write(t, 2, RF2525E_HALFBAND[channel])
        if rf4:
            rf_write(t, 4, rf4)

    rf_write(t, 1, rf1)
    rf_write(t, 2, rf2)
    rf_write(t, 3, rf3)
    if rf4:
        rf_write(t, 4, rf4)


def config_txpower(t: RT2500USBTransport, txpower: int) -> None:
    """Set TX power without retuning (rt2500usb_config_txpower, rt2500usb.c:613-622)."""
    rf3 = t.rf[3 - 1]                               # rt2x00_rf_read (rt2x00.h:1049-1054)
    rf3 = set_field16(rf3, RF3_TXPOWER, TXPOWER_TO_DEV(txpower))
    rf_write(t, 3, rf3)


def antenna_defaults(antenna_word: int) -> tuple[int, int]:
    """Extract (tx, rx) default antenna from the EEPROM_ANTENNA word, with
    SW_DIVERSITY → HW_DIVERSITY substitution (rt2500usb.c:1461-1475)."""
    tx = get_field16(antenna_word, EEPROM_ANTENNA_TX_DEFAULT)
    rx = get_field16(antenna_word, EEPROM_ANTENNA_RX_DEFAULT)
    if tx == ANTENNA_SW_DIVERSITY:
        tx = ANTENNA_HW_DIVERSITY
    if rx == ANTENNA_SW_DIVERSITY:
        rx = ANTENNA_HW_DIVERSITY
    return tx, rx


def config_ant(t: RT2500USBTransport, rf_type: int, ant_tx: int, ant_rx: int) -> None:
    """Port of rt2500usb_config_ant (rt2500usb.c:500-580).

    Sets the TX/RX antenna selection (BBP R2/R14 + PHY_CSR5/6) and, for
    RF2525E/RF5222, the TX I/Q flip. RF2525E does *not* flip RX I/Q. This
    matters for correct demodulation on RF2525E, so it runs as part of the
    RX bring-up. ``ant_tx``/``ant_rx`` come from antenna_defaults().
    """
    assert not (ant_rx == ANTENNA_SW_DIVERSITY or ant_tx == ANTENNA_SW_DIVERSITY)   # BUG_ON

    r2 = bbp_read(t, 2)
    r14 = bbp_read(t, 14)
    csr5 = t.read16(PHY_CSR5)
    csr6 = t.read16(PHY_CSR6)

    # TX antenna.
    if ant_tx == ANTENNA_HW_DIVERSITY:
        r2 = set_field16(r2, BBP_R2_TX_ANTENNA, 1)
        csr5 = set_field16(csr5, PHY_CSR5_CCK, 1)
        csr6 = set_field16(csr6, PHY_CSR6_OFDM, 1)
    elif ant_tx == ANTENNA_A:
        r2 = set_field16(r2, BBP_R2_TX_ANTENNA, 0)
        csr5 = set_field16(csr5, PHY_CSR5_CCK, 0)
        csr6 = set_field16(csr6, PHY_CSR6_OFDM, 0)
    else:   # ANTENNA_B / default
        r2 = set_field16(r2, BBP_R2_TX_ANTENNA, 2)
        csr5 = set_field16(csr5, PHY_CSR5_CCK, 2)
        csr6 = set_field16(csr6, PHY_CSR6_OFDM, 2)

    # RX antenna.
    if ant_rx == ANTENNA_HW_DIVERSITY:
        r14 = set_field16(r14, BBP_R14_RX_ANTENNA, 1)
    elif ant_rx == ANTENNA_A:
        r14 = set_field16(r14, BBP_R14_RX_ANTENNA, 0)
    else:   # ANTENNA_B / default
        r14 = set_field16(r14, BBP_R14_RX_ANTENNA, 2)

    # RF2525E / RF5222 need TX I/Q flip; RF2525E keeps RX I/Q unflipped.
    if rf_type in (RF2525E, RF5222):
        r2 = set_field16(r2, BBP_R2_TX_IQ_FLIP, 1)
        csr5 = set_field16(csr5, PHY_CSR5_CCK_FLIP, 1)
        csr6 = set_field16(csr6, PHY_CSR6_OFDM_FLIP, 1)
        if rf_type == RF2525E:
            r14 = set_field16(r14, BBP_R14_RX_IQ_FLIP, 0)
    else:
        csr5 = set_field16(csr5, PHY_CSR5_CCK_FLIP, 0)
        csr6 = set_field16(csr6, PHY_CSR6_OFDM_FLIP, 0)

    bbp_write(t, 2, r2)
    bbp_write(t, 14, r14)
    t.write16(PHY_CSR5, csr5)
    t.write16(PHY_CSR6, csr6)
