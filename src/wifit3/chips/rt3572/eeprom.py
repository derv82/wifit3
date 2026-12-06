"""EEPROM reader for rt3572: EFUSE, else USB_EEPROM_READ (rt2800usb.c:582-608).

The rt2800 chips store per-unit calibration data (MAC address, RF cal,
LNA gain, TX power per channel, antenna config, etc.) in an embedded
fuse (EFUSE) array. The kernel reads all 512 bytes at the very start
of bring-up via EFUSE_CTRL's bit-bang protocol — without these values
loaded, downstream BBP/RFCSR writes use chip defaults that often gate
RX.

EFUSE_CTRL protocol (rt2800lib.c:10909-10963). ADDRESS_IN is a u16-WORD
index (the kernel loops i += 8 words), so the fetched fuse address is
byte_offset // 2 while the 16-byte result is stored back at byte_offset:

    for byte_offset in range(0, 512, 16):
        # 1) Set up read request
        reg = read32(EFUSE_CTRL)
        reg.ADDRESS_IN = byte_offset // 2  # bits 25:17 — u16-word index
        reg.MODE = 0                    # bits 7:6
        reg.KICK = 1                    # bit 30
        write32(EFUSE_CTRL, reg)
        # 2) Poll KICK until clear (chip signals "read complete")
        while read32(EFUSE_CTRL) & KICK: pass
        # 3) Read 16 bytes (4 dwords), HIGH dwords first into low offsets
        eeprom[offset+ 0..3] = read32(EFUSE_DATA3)    # LE bytes
        eeprom[offset+ 4..7] = read32(EFUSE_DATA2)
        eeprom[offset+ 8..11] = read32(EFUSE_DATA1)
        eeprom[offset+12..15] = read32(EFUSE_DATA0)

EEPROM word layout (rt2800lib.c:308-347 rt2800_eeprom_map):

    word 0x02  MAC_ADDR_0  (bytes 0,1)
    word 0x03  MAC_ADDR_1  (bytes 2,3)
    word 0x04  MAC_ADDR_2  (bytes 4,5)
    word 0x1A  NIC_CONF0   (TX/RX path counts in low byte)
    word 0x1B  NIC_CONF1   (BT coex, antenna diversity, ext LNA bits)
    word 0x1D  FREQ        (freq_offset low byte → RFCSR17.CODE)
    word 0x22  LNA         (LNA_BG, LNA_A0, LNA_A1, LNA_A2)
    word 0x23  RSSI_BG     (per-path RSSI offsets for 2.4 GHz)

Each 16-bit "word" is 2 bytes, LE.
"""
from __future__ import annotations

import logging
import os
import struct
from dataclasses import dataclass

from wifit3.errors import BringUpError

from .constants import (
    EEPROM_FREQ_LED_MODE, EEPROM_FREQ_LED_POLARITY, EEPROM_FREQ_OFFSET,
    EEPROM_NIC_CONF0_RF_TYPE, EEPROM_NIC_CONF0_RXPATH, EEPROM_NIC_CONF0_TXPATH,
    EEPROM_NIC_CONF1_ANT_DIVERSITY_MASK, EEPROM_NIC_CONF1_BROADBAND_EXT_LNA,
    EEPROM_NIC_CONF1_BT_COEXIST, EEPROM_NIC_CONF1_BW40M_2G, EEPROM_NIC_CONF1_BW40M_5G,
    EEPROM_NIC_CONF1_BW40M_SB_2G, EEPROM_NIC_CONF1_BW40M_SB_5G, EEPROM_NIC_CONF1_CARDBUS_ACCEL,
    EEPROM_NIC_CONF1_DAC_TEST, EEPROM_NIC_CONF1_EXTERNAL_LNA_2G, EEPROM_NIC_CONF1_EXTERNAL_LNA_5G,
    EEPROM_NIC_CONF1_EXTERNAL_TX_ALC, EEPROM_NIC_CONF1_HW_RADIO, EEPROM_NIC_CONF1_INTERNAL_TX_ALC,
    EEPROM_NIC_CONF1_WPS_PBC, LED_MODE_TXRX_ACTIVITY,
    REGISTER_USB_BUSY_COUNT,
)
from .transport import RT3572Transport

logger = logging.getLogger(__name__)

EFUSE_CTRL = 0x0580
EFUSE_DATA0 = 0x0590
EFUSE_DATA1 = 0x0594
EFUSE_DATA2 = 0x0598
EFUSE_DATA3 = 0x059C

EFUSE_CTRL_ADDRESS_IN = 0x03FE0000
EFUSE_CTRL_MODE = 0x000000C0
EFUSE_CTRL_KICK = 0x40000000
EFUSE_CTRL_PRESENT = 0x80000000

EEPROM_SIZE = 0x0200          # 512 bytes = 256 words
EFUSE_READ_CHUNK = 16         # bytes per EFUSE read iteration

# Word offsets in the EEPROM buffer (kernel rt2800_eeprom_map)
EEPROM_OFFSET_MAC_ADDR_0 = 0x02
EEPROM_OFFSET_NIC_CONF0 = 0x1A
EEPROM_OFFSET_NIC_CONF1 = 0x1B
EEPROM_OFFSET_FREQ = 0x1D
EEPROM_OFFSET_LED_AG_CONF = 0x1E     # per-band LED config words (enable_radio LED tail)
EEPROM_OFFSET_LED_ACT_CONF = 0x1F
EEPROM_OFFSET_LED_POLARITY = 0x20
EEPROM_OFFSET_LNA = 0x22
EEPROM_OFFSET_RSSI_BG = 0x23
EEPROM_OFFSET_RSSI_BG2 = 0x24    # OFFSET2 (low) + LNA_A1 (high)
EEPROM_OFFSET_RSSI_A = 0x25      # A OFFSET0 (low) + OFFSET1 (high)
EEPROM_OFFSET_RSSI_A2 = 0x26     # A2 OFFSET2 (low) + LNA_A2 (high)

# TX mixer gain -> RFCSR16.TXMIXER_GAIN (bits[2:0]). The words overlap the
# RSSI_BG2/RSSI_A2 words above (kernel map comment "overlaps with RSSI_*"); only
# bits[2:0] belong to TXMIXER_GAIN. [SRC] rt2800lib.c:324-327 (map),
# rt2800.h:2785 EEPROM_TXMIXER_GAIN_BG_VAL / 2802 EEPROM_TXMIXER_GAIN_A_VAL.
EEPROM_OFFSET_TXMIXER_GAIN_BG = 0x24
EEPROM_OFFSET_TXMIXER_GAIN_A = 0x26
EEPROM_TXMIXER_GAIN_VAL = 0x0007

# Per-channel + per-rate TX-power word offsets (kernel rt2800_eeprom_map,
# non-ext format — RT3572 is not RT3593/RT3883). Each array is
# indexed by BYTE (kernel `s8 *default_power1; default_power1[i]`), so the
# byte offset into the EFUSE dump is (word << 1). [SRC] rt2800lib.c:308-347
EEPROM_OFFSET_TXPOWER_DELTA = 0x28
EEPROM_OFFSET_TXPOWER_BG1 = 0x29     # byte 0x52: 2.4 GHz chain-0 power, ch1..14
EEPROM_OFFSET_TXPOWER_BG2 = 0x30     # byte 0x60: 2.4 GHz chain-1 power, ch1..14
EEPROM_OFFSET_TSSI_BOUND_BG1 = 0x37
EEPROM_OFFSET_TSSI_BOUND_BG2 = 0x38
EEPROM_OFFSET_TSSI_BOUND_BG3 = 0x39
EEPROM_OFFSET_TSSI_BOUND_BG4 = 0x3A
EEPROM_OFFSET_TSSI_BOUND_BG5 = 0x3B
EEPROM_OFFSET_TXPOWER_A1 = 0x3C      # byte 0x78: 5 GHz chain-0 power, indexed i-14
EEPROM_OFFSET_TXPOWER_A2 = 0x53      # byte 0xa6: 5 GHz chain-1 power, indexed i-14
EEPROM_OFFSET_TSSI_BOUND_A1 = 0x6A
EEPROM_OFFSET_TSSI_BOUND_A2 = 0x6B
EEPROM_OFFSET_TSSI_BOUND_A3 = 0x6C
EEPROM_OFFSET_TSSI_BOUND_A4 = 0x6D
EEPROM_OFFSET_TSSI_BOUND_A5 = 0x6E
EEPROM_OFFSET_TXPOWER_BYRATE = 0x6F  # byte 0xde: per-rate power, 9 words
EEPROM_TXPOWER_BYRATE_SIZE = 9       # [SRC] rt2800.h:2941

# [SRC] rt2800.h:2838-2936
EEPROM_TSSI_BOUND_BG1_MINUS4 = 0x00FF
EEPROM_TSSI_BOUND_BG1_MINUS3 = 0xFF00
EEPROM_TSSI_BOUND_BG2_MINUS2 = 0x00FF
EEPROM_TSSI_BOUND_BG2_MINUS1 = 0xFF00
EEPROM_TSSI_BOUND_BG3_REF = 0x00FF
EEPROM_TSSI_BOUND_BG3_PLUS1 = 0xFF00
EEPROM_TSSI_BOUND_BG4_PLUS2 = 0x00FF
EEPROM_TSSI_BOUND_BG4_PLUS3 = 0xFF00
EEPROM_TSSI_BOUND_BG5_PLUS4 = 0x00FF
EEPROM_TSSI_BOUND_BG5_AGC_STEP = 0xFF00
EEPROM_TSSI_BOUND_A1_MINUS4 = 0x00FF
EEPROM_TSSI_BOUND_A1_MINUS3 = 0xFF00
EEPROM_TSSI_BOUND_A2_MINUS2 = 0x00FF
EEPROM_TSSI_BOUND_A2_MINUS1 = 0xFF00
EEPROM_TSSI_BOUND_A3_REF = 0x00FF
EEPROM_TSSI_BOUND_A3_PLUS1 = 0xFF00
EEPROM_TSSI_BOUND_A4_PLUS2 = 0x00FF
EEPROM_TSSI_BOUND_A4_PLUS3 = 0xFF00
EEPROM_TSSI_BOUND_A5_PLUS4 = 0x00FF
EEPROM_TSSI_BOUND_A5_AGC_STEP = 0xFF00

# [SRC] rt2800lib.c:346 (map), rt2800.h:2951-2953
EEPROM_OFFSET_BBP_START = 0x78
EEPROM_BBP_SIZE = 16
EEPROM_BBP_VALUE = 0x00FF
EEPROM_BBP_REG_ID = 0xFF00

# txpower_to_dev clamp bounds [SRC] rt2800.h:3171-3174
MIN_G_TXPOWER = 0
MAX_G_TXPOWER = 31
MIN_A_TXPOWER = -7
MAX_A_TXPOWER = 15


def _set_field32(reg: int, mask: int, value: int) -> int:
    shift = (mask & -mask).bit_length() - 1
    return ((reg & ~mask) | ((value << shift) & mask)) & 0xFFFFFFFF


def efuse_detect(t: RT3572Transport) -> bool:
    """Check EFUSE_CTRL.PRESENT bit — kernel rt2800_efuse_detect."""
    return bool(t.read32(EFUSE_CTRL) & EFUSE_CTRL_PRESENT)


def _efuse_read_chunk(t: RT3572Transport, byte_offset: int) -> bytes:
    """Read 16 bytes from EFUSE starting at byte_offset.

    Mirrors rt2800_efuse_read (rt2800lib.c:10909-10953) — request,
    poll, read 4 data regs in HIGH→LOW order, each LE.
    """
    with t.csr_mutex:
        reg = t.read32_lock(EFUSE_CTRL)
        # ADDRESS_IN is a u16-word index, not a byte address: rt2800_efuse_read
        # loops in word units (i += 8) and EFUSE_CTRL_ADDRESS_IN = FIELD32(0x03fe0000).
        # The 16-byte result is stored at byte_offset in the buffer, but the fuse
        # itself must be addressed by word. [SRC] rt2800lib.c:10955
        reg = _set_field32(reg, EFUSE_CTRL_ADDRESS_IN, byte_offset // 2)
        reg = _set_field32(reg, EFUSE_CTRL_MODE, 0)
        reg = _set_field32(reg, EFUSE_CTRL_KICK, 1)
        t.write32_lock(EFUSE_CTRL, reg)

        # Poll until KICK clears; on timeout the C logs and reads the data regs anyway
        # (rt2800lib.c:10940, rt2x00usb.c:154-163).
        for _ in range(REGISTER_USB_BUSY_COUNT):
            cur = t.read32_lock(EFUSE_CTRL)
            if not (cur & EFUSE_CTRL_KICK):
                break
        else:
            logger.error("Indirect register access failed: offset=0x%.08x, value=0x%.08x", EFUSE_CTRL, cur)

        # Read 4 dwords. Kernel comment: "Apparently the data is read from
        # end to start" — DATA3 first, then DATA2, DATA1, DATA0.
        # Each dword is 4 bytes LE.
        chunk = bytearray(16)
        for i, addr in enumerate((EFUSE_DATA3, EFUSE_DATA2, EFUSE_DATA1, EFUSE_DATA0)):
            v = t.read32_lock(addr)
            chunk[i * 4: i * 4 + 4] = struct.pack("<I", v)
        return bytes(chunk)


def read_eeprom_efuse(t: RT3572Transport) -> bytes:
    """rt2800_read_eeprom_efuse (rt2800lib.c:10955-10963): all 512 bytes, 16 per EFUSE read."""
    buf = bytearray(EEPROM_SIZE)
    for offset in range(0, EEPROM_SIZE, EFUSE_READ_CHUNK):
        buf[offset: offset + EFUSE_READ_CHUNK] = _efuse_read_chunk(t, offset)
    return bytes(buf)


def rt2800usb_efuse_detect(t: RT3572Transport) -> bool:
    """AutoRun counts as EFUSE present. Raises where the C returns retval < 0 (rt2800usb.c:586-588)."""
    retval = t.autorun_detect()
    if retval is None:
        raise IOError("rt3572: autorun detect failed")
    if retval:
        return True
    return efuse_detect(t)


def rt2800usb_read_eeprom(t: RT3572Transport) -> bytes:
    """EFUSE, else USB_EEPROM_READ."""
    if rt2800usb_efuse_detect(t):
        return read_eeprom_efuse(t)
    return t.read_eeprom(EEPROM_SIZE)


# ----------------------------------------------------------------------
# Parsers for the EEPROM byte buffer
# ----------------------------------------------------------------------
@dataclass(frozen=True)
class EepromValues:
    mac_address: bytes        # 6 bytes
    nic_conf0: int            # u16
    nic_conf1: int            # u16
    freq_offset: int          # u8 (low byte of FREQ word)
    lna_gain_bg: int          # u8 LNA_BG — 2.4 GHz LNA gain
    lna_gain_a: int           # u8 LNA_A0 — 5 GHz ch 15–64 LNA gain
    rssi_bg_offset0: int
    rssi_bg_offset1: int
    rssi_bg_offset2: int = 0
    rssi_a_offset0: int = 0
    rssi_a_offset1: int = 0
    rssi_a_offset2: int = 0
    lna_gain_a1: int = 0      # 5 GHz ch 65–128 LNA (RSSI_BG2 high byte)
    lna_gain_a2: int = 0      # 5 GHz ch > 128 LNA (RSSI_A2 high byte)
    raw: bytes = b""          # full 512-byte EFUSE dump, for TX-power byte/word access

    # NIC_CONF1 capability bits — kernel `rt2x00_has_cap_*`, set from the
    # EEPROM_NIC_CONF1 fields in rt2800_init_eeprom (rt2800lib.c:11280-11296).
    # [SRC] rt2800.h:2706-2720 EEPROM_NIC_CONF1_* field definitions.
    @property
    def has_cap_bt_coexist(self) -> bool:
        return bool(self.nic_conf1 & 0x4000)         # BT_COEXIST, bit 14

    @property
    def has_cap_external_lna_bg(self) -> bool:
        return bool(self.nic_conf1 & 0x0004)         # EXTERNAL_LNA_2G, bit 2

    @property
    def has_cap_external_lna_a(self) -> bool:
        return bool(self.nic_conf1 & 0x0008)         # EXTERNAL_LNA_5G, bit 3

    @property
    def rxpath(self) -> int:
        """default_ant.rx_chain_num (rt2800lib.c:11241-11242)."""
        return self.nic_conf0 & EEPROM_NIC_CONF0_RXPATH

    @property
    def txpath(self) -> int:
        """default_ant.tx_chain_num (rt2800lib.c:11239-11240)."""
        return (self.nic_conf0 & EEPROM_NIC_CONF0_TXPATH) >> 4

    def word(self, word_index: int) -> int:
        """16-bit LE word at ``word_index`` of the raw EFUSE dump."""
        off = word_index * 2
        return self.raw[off] | (self.raw[off + 1] << 8)

    def power_byte(self, word_index: int, i: int) -> int:
        """Signed per-channel TX-power byte ``i`` of the s8 array based at
        ``word_index`` [SRC rt2800lib.c:11923-11957 ``default_power1[i]``].
        Stored as s8 in the EEPROM."""
        b = self.raw[word_index * 2 + i]
        return b - 0x100 if b >= 0x80 else b

    def _txmixer_gain(self, word_index: int) -> int:
        """rt2800_get_txmixer_gain_24g / _5g (rt2800lib.c:10996, 11011): bits[2:0] of the
        word, 0 when its low byte is 0xff."""
        off = word_index * 2
        if off + 1 >= len(self.raw):
            return 0
        word = self.raw[off] | (self.raw[off + 1] << 8)
        if (word & 0x00FF) == 0x00FF:
            return 0
        return word & EEPROM_TXMIXER_GAIN_VAL

    @property
    def txmixer_gain_bg(self) -> int:
        """2.4 GHz TX mixer gain (EEPROM word 0x24) -> RFCSR16 in the RF3052
        2.4 GHz tune. [SRC] rt2800lib.c:10996."""
        return self._txmixer_gain(EEPROM_OFFSET_TXMIXER_GAIN_BG)

    @property
    def txmixer_gain_a(self) -> int:
        """5 GHz TX mixer gain (EEPROM word 0x26) -> RFCSR16 in the RF3052
        5 GHz tune. [SRC] rt2800lib.c:11011."""
        return self._txmixer_gain(EEPROM_OFFSET_TXMIXER_GAIN_A)

    @property
    def rf_type(self) -> int:
        """RF companion-chip id from NIC_CONF0.RF_TYPE (bits[11:8]) — kernel
        EEPROM_NIC_CONF0_RF_TYPE = FIELD16(0x0f00). This is how RT28xx/RT30xx
        (incl. RT3572) encode which RF chip is fitted, distinct from the RT MAC
        silicon read from MAC_CSR0. [SRC] rt2800.h:2683, rt2800lib.c:11201."""
        return (self.nic_conf0 & EEPROM_NIC_CONF0_RF_TYPE) >> 8


def _word(eeprom: bytes, word_offset: int) -> int:
    """Read a 16-bit LE word at the given word offset (× 2 = byte offset)."""
    byte_offset = word_offset * 2
    return eeprom[byte_offset] | (eeprom[byte_offset + 1] << 8)


def _sanitize_rssi_offset(raw: int) -> int:
    """kernel rt2800_validate_eeprom: an RSSI offset with abs > 10 is junk → 0."""
    return raw if abs(raw) <= 10 else 0


def _sanitize_lna(raw: int, default: int) -> int:
    """kernel rt2800_validate_eeprom: LNA_A1/A2 of 0x00 or 0xff → LNA_A0."""
    return default if raw in (0x00, 0xFF) else raw


def txpower_to_dev(channel: int, txpower: int) -> int:
    """Clamp a per-channel EEPROM TX-power byte to the chip's device range
    [SRC rt2800lib.c:4112-4129 rt2800_txpower_to_dev]. RT3572 is not
    RT3593/RT3883, so the EEPROM_TXPOWER_ALC field + the _3593 bounds don't
    apply."""
    if channel <= 14:
        return max(MIN_G_TXPOWER, min(txpower, MAX_G_TXPOWER))
    return max(MIN_A_TXPOWER, min(txpower, MAX_A_TXPOWER))


def _eeprom_write(eeprom: bytearray, word_offset: int, word: int) -> None:
    """rt2800_eeprom_write: the in-RAM EEPROM copy only."""
    struct.pack_into("<H", eeprom, word_offset * 2, word)


def validate_eeprom(eeprom: bytearray) -> None:
    """rt2800_validate_eeprom (rt2800lib.c:11043-11102) after the read; parse_eeprom does
    its RSSI/LNA half (11104-11166)."""
    mac = eeprom[EEPROM_OFFSET_MAC_ADDR_0 * 2:EEPROM_OFFSET_MAC_ADDR_0 * 2 + 6]
    if mac[0] & 0x01 or not any(mac):           # rt2x00lib_set_mac_address: !is_valid_ether_addr
        mac = bytearray(os.urandom(6))          # eth_random_addr
        mac[0] &= 0xFE
        mac[0] |= 0x02
        eeprom[EEPROM_OFFSET_MAC_ADDR_0 * 2:EEPROM_OFFSET_MAC_ADDR_0 * 2 + 6] = mac
        logger.debug("MAC: %s", mac.hex(":"))

    word = _word(eeprom, EEPROM_OFFSET_NIC_CONF0)
    if word == 0xFFFF:
        word = _set_field32(word, EEPROM_NIC_CONF0_RXPATH, 2)
        word = _set_field32(word, EEPROM_NIC_CONF0_TXPATH, 1)
        word = _set_field32(word, EEPROM_NIC_CONF0_RF_TYPE, RF2820)
        _eeprom_write(eeprom, EEPROM_OFFSET_NIC_CONF0, word)
        logger.debug("Antenna: 0x%04x", word)

    word = _word(eeprom, EEPROM_OFFSET_NIC_CONF1)
    if word == 0xFFFF:
        for field in (EEPROM_NIC_CONF1_HW_RADIO, EEPROM_NIC_CONF1_EXTERNAL_TX_ALC,
                      EEPROM_NIC_CONF1_EXTERNAL_LNA_2G, EEPROM_NIC_CONF1_EXTERNAL_LNA_5G,
                      EEPROM_NIC_CONF1_CARDBUS_ACCEL, EEPROM_NIC_CONF1_BW40M_SB_2G,
                      EEPROM_NIC_CONF1_BW40M_SB_5G, EEPROM_NIC_CONF1_WPS_PBC,
                      EEPROM_NIC_CONF1_BW40M_2G, EEPROM_NIC_CONF1_BW40M_5G,
                      EEPROM_NIC_CONF1_BROADBAND_EXT_LNA, EEPROM_NIC_CONF1_ANT_DIVERSITY_MASK,
                      EEPROM_NIC_CONF1_INTERNAL_TX_ALC, EEPROM_NIC_CONF1_BT_COEXIST,
                      EEPROM_NIC_CONF1_DAC_TEST):
            word = _set_field32(word, field, 0)
        _eeprom_write(eeprom, EEPROM_OFFSET_NIC_CONF1, word)
        logger.debug("NIC: 0x%04x", word)

    word = _word(eeprom, EEPROM_OFFSET_FREQ)
    if (word & 0x00FF) == 0x00FF:
        word = _set_field32(word, EEPROM_FREQ_OFFSET, 0)
        _eeprom_write(eeprom, EEPROM_OFFSET_FREQ, word)
        logger.debug("Freq: 0x%04x", word)
    if (word & 0xFF00) == 0xFF00:
        word = _set_field32(word, EEPROM_FREQ_LED_MODE, LED_MODE_TXRX_ACTIVITY)
        word = _set_field32(word, EEPROM_FREQ_LED_POLARITY, 0)
        _eeprom_write(eeprom, EEPROM_OFFSET_FREQ, word)
        _eeprom_write(eeprom, EEPROM_OFFSET_LED_AG_CONF, 0x5555)
        _eeprom_write(eeprom, EEPROM_OFFSET_LED_ACT_CONF, 0x2221)
        _eeprom_write(eeprom, EEPROM_OFFSET_LED_POLARITY, 0xA9F8)
        logger.debug("Led Mode: 0x%04x", word)


def parse_eeprom(eeprom: bytes) -> EepromValues:
    """Extract the subset of EEPROM values that monitor-mode RX needs."""
    mac0 = _word(eeprom, EEPROM_OFFSET_MAC_ADDR_0)
    mac1 = _word(eeprom, EEPROM_OFFSET_MAC_ADDR_0 + 1)
    mac2 = _word(eeprom, EEPROM_OFFSET_MAC_ADDR_0 + 2)
    mac = bytes((
        mac0 & 0xFF, (mac0 >> 8) & 0xFF,
        mac1 & 0xFF, (mac1 >> 8) & 0xFF,
        mac2 & 0xFF, (mac2 >> 8) & 0xFF,
    ))
    nic0 = _word(eeprom, EEPROM_OFFSET_NIC_CONF0)
    nic1 = _word(eeprom, EEPROM_OFFSET_NIC_CONF1)
    freq = _word(eeprom, EEPROM_OFFSET_FREQ) & EEPROM_FREQ_OFFSET
    lna_word = _word(eeprom, EEPROM_OFFSET_LNA)
    lna_bg = lna_word & 0xFF
    lna_a0 = (lna_word >> 8) & 0xFF          # LNA_A0; also the default for A1/A2
    rssi_bg = _word(eeprom, EEPROM_OFFSET_RSSI_BG)
    rssi_bg2 = _word(eeprom, EEPROM_OFFSET_RSSI_BG2)
    rssi_a = _word(eeprom, EEPROM_OFFSET_RSSI_A)
    rssi_a2 = _word(eeprom, EEPROM_OFFSET_RSSI_A2)

    return EepromValues(
        mac_address=mac,
        nic_conf0=nic0,
        nic_conf1=nic1,
        freq_offset=freq,
        lna_gain_bg=lna_bg,
        lna_gain_a=lna_a0,
        lna_gain_a1=_sanitize_lna((rssi_bg2 >> 8) & 0xFF, lna_a0),
        lna_gain_a2=_sanitize_lna((rssi_a2 >> 8) & 0xFF, lna_a0),
        rssi_bg_offset0=_sanitize_rssi_offset(rssi_bg & 0xFF),
        rssi_bg_offset1=_sanitize_rssi_offset((rssi_bg >> 8) & 0xFF),
        rssi_bg_offset2=_sanitize_rssi_offset(rssi_bg2 & 0xFF),
        rssi_a_offset0=_sanitize_rssi_offset(rssi_a & 0xFF),
        rssi_a_offset1=_sanitize_rssi_offset((rssi_a >> 8) & 0xFF),
        rssi_a_offset2=_sanitize_rssi_offset(rssi_a2 & 0xFF),
        raw=bytes(eeprom),
    )


# ----------------------------------------------------------------------
# RF chip ids [SRC] rt2800.h:49-73, in rt2800_init_eeprom's switch order (rt2800lib.c:11203-11233).
# ----------------------------------------------------------------------
RF2820 = 0x0001
RF2850 = 0x0002
RF2720 = 0x0003
RF2750 = 0x0004
RF3020 = 0x0005
RF2020 = 0x0006
RF3021 = 0x0007
RF3022 = 0x0008
RF3052 = 0x0009
RF3053 = 0x000D
RF3070 = 0x3070
RF3290 = 0x3290
RF3320 = 0x000B
RF3322 = 0x000C
RF3853 = 0x3853
RF5350 = 0x5350
RF5360 = 0x5360
RF5362 = 0x5362
RF5370 = 0x5370
RF5372 = 0x5372
RF5390 = 0x5390
RF5392 = 0x5392
RF5592 = 0x000F
RF7620 = 0x7620


def resolve_rf_chip(ev: EepromValues) -> int:
    """The RF identification of rt2800_init_eeprom (rt2800lib.c:11182-11235): RT3572 takes
    NIC_CONF0 RF_TYPE (11200-11201); an unknown RF fails the probe (-ENODEV)."""
    rf = ev.rf_type

    if rf not in (RF2820, RF2850, RF2720, RF2750, RF3020, RF2020, RF3021, RF3022, RF3052, RF3053,
                  RF3070, RF3290, RF3320, RF3322, RF3853, RF5350, RF5360, RF5362, RF5370, RF5372,
                  RF5390, RF5392, RF5592, RF7620):
        raise BringUpError("init_eeprom", f"Invalid RF chipset 0x{rf:04x} detected")

    logger.info("RF chipset %04x detected", rf)   # rt2x00_set_rf (rt2x00.h:1115-1121)
    return rf
