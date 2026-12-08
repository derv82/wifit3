"""EEPROM read, validation and decode for the RT2870 family [SRC rt2800usb.c:582-608,
rt2800lib.c:10894-11330].

An RT2870 card stores its calibration in an external EEPROM (``EFUSE_CTRL_PRESENT`` clear) or
in EFUSE; ``read_eeprom`` takes whichever the chip reports, as ``rt2800usb_read_eeprom`` does.
EFUSE blocks are addressed by u16-WORD index [SRC rt2800lib.c:10955-10963].
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass

from wifit3.errors import BringUpError

from . import constants as C
from .transport import RT2870Transport

logger = logging.getLogger(__name__)


def efuse_detect(t: RT2870Transport) -> bool:
    """EFUSE_CTRL_PRESENT — is calibration stored in EFUSE? [SRC rt2800lib.c:10894-10906]"""
    reg = t.register_read(C.EFUSE_CTRL)
    return bool(C.get_field(reg, C.EFUSE_CTRL_PRESENT))


def _efuse_read_block(t: RT2870Transport, eeprom: bytearray, i: int) -> None:
    """Read one 16-byte EFUSE block into ``eeprom`` at u16-word index ``i``.

    [SRC rt2800lib.c:10909-10953 rt2800_efuse_read]. Data comes back "end to
    start" (DATA3 first), each u32 stored little-endian; ``i`` is the word index
    so the byte offset is ``i * 2``.
    """
    with t.csr_mutex:
        reg = t.register_read_lock(C.EFUSE_CTRL)
        reg = C.set_field(reg, C.EFUSE_CTRL_ADDRESS_IN, i)
        reg = C.set_field(reg, C.EFUSE_CTRL_MODE, 0)
        reg = C.set_field(reg, C.EFUSE_CTRL_KICK, 1)
        t.register_write_lock(C.EFUSE_CTRL, reg)

        t.regbusy_read(C.EFUSE_CTRL, C.EFUSE_CTRL_KICK)

        byte_off = i * 2
        for n, data_reg in enumerate((C.EFUSE_DATA3, C.EFUSE_DATA2,
                                      C.EFUSE_DATA1, C.EFUSE_DATA0)):
            reg = t.register_read_lock(data_reg)
            pos = byte_off + n * 4
            eeprom[pos:pos + 4] = (reg & 0xFFFFFFFF).to_bytes(4, "little")


def read_eeprom_efuse(t: RT2870Transport) -> bytes:
    """[SRC rt2800lib.c:10955-10963 rt2800_read_eeprom_efuse]"""
    eeprom = bytearray(C.EEPROM_SIZE)
    for i in range(0, C.EEPROM_SIZE // 2, 8):   # u16-word index: 0, 8, …, 248
        _efuse_read_block(t, eeprom, i)
    return bytes(eeprom)


def efuse_detect_usb(t: RT2870Transport) -> bool:
    """[SRC rt2800usb.c:582-592 rt2800usb_efuse_detect]: an AutoRun NIC reads its EFUSE."""
    retval = t.autorun_detect()
    if retval is None:
        raise IOError("rt2870: autorun detect failed")
    if retval:
        return True
    return efuse_detect(t)


def read_eeprom(t: RT2870Transport) -> bytes:
    """[SRC rt2800usb.c:594-608 rt2800usb_read_eeprom]"""
    if efuse_detect_usb(t):
        return read_eeprom_efuse(t)
    return t.eeprom_read(C.EEPROM_SIZE)


def _write_word(buf: bytearray, index: int, value: int) -> None:
    buf[index * 2] = value & 0xFF
    buf[index * 2 + 1] = (value >> 8) & 0xFF


def _txmixer_gain(word: int, field: int) -> int:
    """[SRC rt2800lib.c:10996-11024 rt2800_get_txmixer_gain_24g/_5g] on RT2860/RT2872."""
    return C.get_field(word, field) if (word & 0x00FF) != 0x00FF else 0


def validate_eeprom(buf: bytes, chip: C.ChipInfo) -> tuple[bytearray, int, int]:
    """rt2800_validate_eeprom (rt2800lib.c:11026-11169) after the read, on the in-RAM image.
    Returns the image, drv_data->txmixer_gain_24g and drv_data->txmixer_gain_5g."""
    out = bytearray(buf)

    def word(i: int) -> int:
        return out[i * 2] | (out[i * 2 + 1] << 8)

    # rt2x00lib_set_mac_address (rt2x00dev.c:999-1002)
    mac = out[C.EEPROM_MAC_ADDR_0 * 2:C.EEPROM_MAC_ADDR_0 * 2 + 6]
    if mac[0] & 0x01 or not any(mac):           # !is_valid_ether_addr
        mac = bytearray(os.urandom(6))          # eth_random_addr
        mac[0] &= 0xFE
        mac[0] |= 0x02
        out[C.EEPROM_MAC_ADDR_0 * 2:C.EEPROM_MAC_ADDR_0 * 2 + 6] = mac
        logger.debug("MAC: %s", ":".join(f"{b:02x}" for b in mac))

    nic0 = word(C.EEPROM_NIC_CONF0)
    if nic0 == 0xFFFF:
        nic0 = C.set_field(nic0, C.EEPROM_NIC_CONF0_RXPATH, 2)
        nic0 = C.set_field(nic0, C.EEPROM_NIC_CONF0_TXPATH, 1)
        nic0 = C.set_field(nic0, C.EEPROM_NIC_CONF0_RF_TYPE, C.RF2820)
        _write_word(out, C.EEPROM_NIC_CONF0, nic0)
    elif chip.is_rt(C.RT2860) or chip.is_rt(C.RT2872):
        # There is a max of 2 RX streams for RT28x0 series.
        if C.get_field(nic0, C.EEPROM_NIC_CONF0_RXPATH) > 2:
            nic0 = C.set_field(nic0, C.EEPROM_NIC_CONF0_RXPATH, 2)
        _write_word(out, C.EEPROM_NIC_CONF0, nic0)

    if word(C.EEPROM_NIC_CONF1) == 0xFFFF:
        _write_word(out, C.EEPROM_NIC_CONF1, 0)   # zeroing every field == word 0

    freq = word(C.EEPROM_FREQ)
    if (freq & 0x00FF) == 0x00FF:
        freq = C.set_field(freq, C.EEPROM_FREQ_OFFSET, 0)
        _write_word(out, C.EEPROM_FREQ, freq)
    if (freq & 0xFF00) == 0xFF00:
        freq = C.set_field(freq, C.EEPROM_FREQ_LED_MODE, C.LED_MODE_TXRX_ACTIVITY)
        freq = C.set_field(freq, C.EEPROM_FREQ_LED_POLARITY, 0)
        _write_word(out, C.EEPROM_FREQ, freq)
        _write_word(out, C.EEPROM_LED_AG_CONF, 0x5555)
        _write_word(out, C.EEPROM_LED_ACT_CONF, 0x2221)
        _write_word(out, C.EEPROM_LED_POLARITY, 0xA9F8)

    # lna0 is the fallback gain for the other (zero/0xff) per-chain LNA fields.
    default_lna_gain = C.get_field(word(C.EEPROM_LNA), C.EEPROM_LNA_A0)

    def _clamp_offsets(word_idx: int, fields: tuple[int, ...],
                       lna_field: int = 0, lna_default: int = 0) -> None:
        w = word(word_idx)
        for f in fields:
            if C.get_field(w, f) > 10:            # kernel abs() on the u8 field (kernel quirk)
                w = C.set_field(w, f, 0)
        if lna_field and C.get_field(w, lna_field) in (0x00, 0xFF):
            w = C.set_field(w, lna_field, lna_default)
        _write_word(out, word_idx, w)

    _clamp_offsets(C.EEPROM_RSSI_BG, (C.EEPROM_RSSI_BG_OFFSET0, C.EEPROM_RSSI_BG_OFFSET1))
    # TXMIXER_GAIN_BG is the RSSI_BG2 word, read before its clamp (rt2800lib.c:11119)
    txmixer_gain_24g = _txmixer_gain(word(C.EEPROM_TXMIXER_GAIN_BG), C.EEPROM_TXMIXER_GAIN_BG_VAL)
    _clamp_offsets(C.EEPROM_RSSI_BG2, (C.EEPROM_RSSI_BG2_OFFSET2,),
                   C.EEPROM_RSSI_BG2_LNA_A1, default_lna_gain)
    # TXMIXER_GAIN_A is the RSSI_A2 word, read before its clamp (rt2800lib.c:11133)
    txmixer_gain_5g = _txmixer_gain(word(C.EEPROM_TXMIXER_GAIN_A), C.EEPROM_TXMIXER_GAIN_A_VAL)
    _clamp_offsets(C.EEPROM_RSSI_A, (C.EEPROM_RSSI_A_OFFSET0, C.EEPROM_RSSI_A_OFFSET1))
    _clamp_offsets(C.EEPROM_RSSI_A2, (C.EEPROM_RSSI_A2_OFFSET2,),
                   C.EEPROM_RSSI_A2_LNA_A2, default_lna_gain)
    # EXT_LNA2 fix-up is RT3593/RT3883-only, not reached by RT2860/RT2872.
    return out, txmixer_gain_24g, txmixer_gain_5g


@dataclass
class EepromValues:
    """Decoded EEPROM image; ``word`` reads any word like ``rt2800_eeprom_read``."""

    raw: bytes
    mac: bytes
    rf: int                  # rt2x00_set_rf: NIC_CONF0.RF_TYPE on RT2860/RT2872
    tx_chain_num: int
    rx_chain_num: int
    freq_offset: int
    led_mcu_reg: int         # EEPROM_FREQ word, the MCU LED mode/polarity
    txmixer_gain_24g: int    # drv_data->txmixer_gain_24g, set in validate_eeprom
    txmixer_gain_5g: int     # drv_data->txmixer_gain_5g, set in validate_eeprom
    external_lna_a: bool     # CAPABILITY_EXTERNAL_LNA_A
    external_lna_bg: bool    # CAPABILITY_EXTERNAL_LNA_BG
    hw_button: bool          # CAPABILITY_HW_BUTTON
    bt_coexist: bool         # CAPABILITY_BT_COEXIST
    power_limit: bool        # CAPABILITY_POWER_LIMIT
    external_tx_alc: bool    # NIC_CONF1 EXTERNAL_TX_ALC, the gain-calibration gate

    def word(self, index: int) -> int:
        off = index * 2
        return self.raw[off] | (self.raw[off + 1] << 8)

    def power_byte(self, word_index: int, i: int) -> int:
        """Signed TX-power byte ``i`` of the s8 array based at ``word_index`` [SRC
        rt2800lib.c:11923-11936 ``rt2800_eeprom_addr(...)[i]``]."""
        b = self.raw[word_index * 2 + i]
        return b - 0x100 if b >= 0x80 else b

    def byte(self, word_index: int, i: int) -> int:
        return self.raw[word_index * 2 + i]


# rt2800_init_eeprom's accepted RF chipsets [SRC rt2800lib.c:11201-11231].
VALID_RF = frozenset({
    C.RF2820, C.RF2850, C.RF2720, C.RF2750, C.RF3020, C.RF2020, C.RF3021, C.RF3022, C.RF3052,
    C.RF3053, C.RF3070, C.RF3290, C.RF3320, C.RF3322, C.RF3853, C.RF5350, C.RF5360, C.RF5362,
    C.RF5370, C.RF5372, C.RF5390, C.RF5392, C.RF5592, C.RF7620,
})


def init_eeprom(buf: bytes, chip: C.ChipInfo, txmixer_gain_24g: int, txmixer_gain_5g: int) -> EepromValues:
    """[SRC rt2800lib.c:11171-11330 rt2800_init_eeprom] for RT2860/RT2872, which identify the
    RF from NIC_CONF0.RF_TYPE; an RF outside the C's switch fails the probe (-ENODEV)."""
    def word(index: int) -> int:
        return buf[index * 2] | (buf[index * 2 + 1] << 8)

    nic0 = word(C.EEPROM_NIC_CONF0)
    rf = C.get_field(nic0, C.EEPROM_NIC_CONF0_RF_TYPE)
    if rf not in VALID_RF:
        raise BringUpError("probe", f"Invalid RF chipset 0x{rf:04x} detected")

    logger.info("RF chipset %04x detected", rf)   # rt2x00_set_rf (rt2x00.h:1115-1121)
    nic1 = word(C.EEPROM_NIC_CONF1)
    eirp_2g = C.get_field(word(C.EEPROM_EIRP_MAX_TX_POWER), C.EEPROM_EIRP_MAX_TX_POWER_2GHZ)
    return EepromValues(
        raw=bytes(buf),
        mac=bytes(buf[C.EEPROM_MAC_ADDR_0 * 2:C.EEPROM_MAC_ADDR_0 * 2 + 6]),
        rf=rf,
        tx_chain_num=C.get_field(nic0, C.EEPROM_NIC_CONF0_TXPATH),
        rx_chain_num=C.get_field(nic0, C.EEPROM_NIC_CONF0_RXPATH),
        freq_offset=C.get_field(word(C.EEPROM_FREQ), C.EEPROM_FREQ_OFFSET),
        led_mcu_reg=word(C.EEPROM_FREQ),
        txmixer_gain_24g=txmixer_gain_24g,
        txmixer_gain_5g=txmixer_gain_5g,
        external_lna_a=bool(C.get_field(nic1, C.EEPROM_NIC_CONF1_EXTERNAL_LNA_5G)),
        external_lna_bg=bool(C.get_field(nic1, C.EEPROM_NIC_CONF1_EXTERNAL_LNA_2G)),
        hw_button=bool(C.get_field(nic1, C.EEPROM_NIC_CONF1_HW_RADIO)),
        bt_coexist=bool(C.get_field(nic1, C.EEPROM_NIC_CONF1_BT_COEXIST)),
        power_limit=eirp_2g < C.EIRP_MAX_TX_POWER_LIMIT,
        external_tx_alc=bool(C.get_field(nic1, C.EEPROM_NIC_CONF1_EXTERNAL_TX_ALC)),
    )


RF_NAMES = {C.RF2820: "RF2820", C.RF2850: "RF2850", C.RF2720: "RF2720", C.RF2750: "RF2750"}


def rf_name(rf: int) -> str:
    return RF_NAMES.get(rf, f"RF 0x{rf:04x}")
