"""rt3572 channel tune (2.4 GHz + 5 GHz): rt2800_config_channel with the RF3052 tune.

[SRC] rt2800lib.c:2625-2795 (config_channel_rf3052)
      rt2800lib.c:4161-4563 (config_channel dispatcher + post-RF block)
      rt2800lib.c:11435-11494 (rf_vals_3x table — 2.4 GHz + 5 GHz)
"""
from __future__ import annotations

import logging
import time

from .bbp import (
    bbp_read,
    bbp_write,
    bbp_write_with_rx_chain,
)
from .constants import (
    ANTENNA_A,
    ANTENNA_B,
    BBP1_TX_ANTENNA,
    BBP1_TX_POWER_CTRL,
    BBP3_HT40_MINUS,
    BBP3_RX_ADC,
    BBP3_RX_ANTENNA,
    BBP4_BANDWIDTH,
    CH_BUSY_STA,
    CH_BUSY_STA_SEC,
    CH_IDLE_STA,
    EEPROM_FREQ_LED_MODE,
    EEPROM_NIC_CONF1_EXTERNAL_TX_ALC,
    GPIO_CTRL,
    GPIO_CTRL_DIR3,
    GPIO_CTRL_DIR7,
    GPIO_CTRL_VAL3,
    GPIO_CTRL_VAL7,
    GPIO_SWITCH,
    GPIO_SWITCH_0,
    GPIO_SWITCH_1,
    LED_CFG,
    LED_CFG_G_LED_MODE,
    LED_CFG_LED_POLAR,
    LED_CFG_R_LED_MODE,
    MCU_ANT_SELECT,
    MCU_BAND_SELECT,
    NL80211_BAND_2GHZ,
    RFCSR1_RX0_PD,
    RFCSR1_RX1_PD,
    RFCSR1_RX2_PD,
    RFCSR1_TX0_PD,
    RFCSR1_TX1_PD,
    RFCSR1_TX2_PD,
    RFCSR5_R1,
    RFCSR6_R1,
    RFCSR6_TXDIV,
    RFCSR7_BIT2,
    RFCSR7_BIT3,
    RFCSR7_BIT4,
    RFCSR7_BITS67,
    RFCSR7_RF_TUNING,
    RFCSR12_DR0,
    RFCSR12_TX_POWER,
    RFCSR13_DR0,
    RFCSR13_TX_POWER,
    RFCSR16_TXMIXER_GAIN,
    RFCSR23_FREQ_OFFSET,
    RT_RT3572,
    TX_BAND_CFG_A,
    TX_BAND_CFG_BG_BIT,
    TX_BAND_CFG_HT40_MINUS,
    TX_BAND_CFG_REG,
    TX_PWR_CFG_0,
    TX_PWR_CFG_1,
    TX_PWR_CFG_2,
    TX_PWR_CFG_3,
    TX_PWR_CFG_4,
    TX_PIN_CFG_LNA_PE_A0_EN_BIT,
    TX_PIN_CFG_LNA_PE_A1_EN,
    TX_PIN_CFG_LNA_PE_A2_EN,
    TX_PIN_CFG_LNA_PE_G0_EN_BIT,
    TX_PIN_CFG_LNA_PE_G1_EN,
    TX_PIN_CFG_LNA_PE_G2_EN,
    TX_PIN_CFG_PA_PE_A0_EN_BIT,
    TX_PIN_CFG_PA_PE_A1_EN,
    TX_PIN_CFG_PA_PE_A2_EN,
    TX_PIN_CFG_PA_PE_G0_EN_BIT,
    TX_PIN_CFG_PA_PE_G1_EN,
    TX_PIN_CFG_PA_PE_G2_EN,
    TX_PIN_CFG_REG,
    TX_PIN_CFG_RFTR_EN_BIT,
    TX_PIN_CFG_TRSW_EN_BIT,
)
from .eeprom import (
    EEPROM_OFFSET_FREQ,
    EEPROM_OFFSET_NIC_CONF1,
    EEPROM_OFFSET_TSSI_BOUND_A1,
    EEPROM_OFFSET_TSSI_BOUND_A2,
    EEPROM_OFFSET_TSSI_BOUND_A3,
    EEPROM_OFFSET_TSSI_BOUND_A4,
    EEPROM_OFFSET_TSSI_BOUND_A5,
    EEPROM_OFFSET_TSSI_BOUND_BG1,
    EEPROM_OFFSET_TSSI_BOUND_BG2,
    EEPROM_OFFSET_TSSI_BOUND_BG3,
    EEPROM_OFFSET_TSSI_BOUND_BG4,
    EEPROM_OFFSET_TSSI_BOUND_BG5,
    EEPROM_OFFSET_TXPOWER_A1,
    EEPROM_OFFSET_TXPOWER_A2,
    EEPROM_OFFSET_TXPOWER_BG1,
    EEPROM_OFFSET_TXPOWER_BG2,
    EEPROM_OFFSET_TXPOWER_BYRATE,
    EEPROM_TSSI_BOUND_A1_MINUS3,
    EEPROM_TSSI_BOUND_A1_MINUS4,
    EEPROM_TSSI_BOUND_A2_MINUS1,
    EEPROM_TSSI_BOUND_A2_MINUS2,
    EEPROM_TSSI_BOUND_A3_PLUS1,
    EEPROM_TSSI_BOUND_A3_REF,
    EEPROM_TSSI_BOUND_A4_PLUS2,
    EEPROM_TSSI_BOUND_A4_PLUS3,
    EEPROM_TSSI_BOUND_A5_AGC_STEP,
    EEPROM_TSSI_BOUND_A5_PLUS4,
    EEPROM_TSSI_BOUND_BG1_MINUS3,
    EEPROM_TSSI_BOUND_BG1_MINUS4,
    EEPROM_TSSI_BOUND_BG2_MINUS1,
    EEPROM_TSSI_BOUND_BG2_MINUS2,
    EEPROM_TSSI_BOUND_BG3_PLUS1,
    EEPROM_TSSI_BOUND_BG3_REF,
    EEPROM_TSSI_BOUND_BG4_PLUS2,
    EEPROM_TSSI_BOUND_BG4_PLUS3,
    EEPROM_TSSI_BOUND_BG5_AGC_STEP,
    EEPROM_TSSI_BOUND_BG5_PLUS4,
    EEPROM_TXPOWER_BYRATE_SIZE,
    EepromValues,
    txpower_to_dev,
)
from .firmware import mcu_request
from .rfcsr import RfFilterCal, rfcsr_read, rfcsr_write
from .transport import RT3572Transport

logger = logging.getLogger(__name__)


# ----------------------------------------------------------------------
# rf_vals_3x table — 2.4 GHz (channels 1-14) + 5 GHz (UNII-1/2 + HyperLAN-2
# + UNII-3, channels 36-173). Ported verbatim from rt2800lib.c:11435-11494.
# Tuple format: (rf1, rf2, rf3), written to RFCSR2/6_R1/3 by _set_channel_3572.
# ----------------------------------------------------------------------
_RF_VALS_3X = {
    # ---- 2.4 GHz ----
    1:  (241, 2, 2),
    2:  (241, 2, 7),
    3:  (242, 2, 2),
    4:  (242, 2, 7),
    5:  (243, 2, 2),
    6:  (243, 2, 7),
    7:  (244, 2, 2),
    8:  (244, 2, 7),
    9:  (245, 2, 2),
    10: (245, 2, 7),
    11: (246, 2, 2),
    12: (246, 2, 7),
    13: (247, 2, 2),
    14: (248, 2, 4),
    # ---- 5 GHz UNII-1 + half-channel offsets ----
    36: (0x56, 0,  4),
    38: (0x56, 0,  6),
    40: (0x56, 0,  8),
    44: (0x57, 0,  0),
    46: (0x57, 0,  2),
    48: (0x57, 0,  4),
    52: (0x57, 0,  8),
    54: (0x57, 0, 10),
    56: (0x58, 0,  0),
    60: (0x58, 0,  4),
    62: (0x58, 0,  6),
    64: (0x58, 0,  8),
    # ---- 5 GHz HyperLAN-2 ----
    100: (0x5b, 0,  8),
    102: (0x5b, 0, 10),
    104: (0x5c, 0,  0),
    108: (0x5c, 0,  4),
    110: (0x5c, 0,  6),
    112: (0x5c, 0,  8),
    116: (0x5d, 0,  0),
    118: (0x5d, 0,  2),
    120: (0x5d, 0,  4),
    124: (0x5d, 0,  8),
    126: (0x5d, 0, 10),
    128: (0x5e, 0,  0),
    132: (0x5e, 0,  4),
    134: (0x5e, 0,  6),
    136: (0x5e, 0,  8),
    140: (0x5f, 0,  0),
    # ---- 5 GHz UNII-3 + extended UNII-3 ----
    149: (0x5f, 0,  9),
    151: (0x5f, 0, 11),
    153: (0x60, 0,  1),
    157: (0x60, 0,  5),
    159: (0x60, 0,  7),
    161: (0x60, 0,  9),
    165: (0x61, 0,  1),
    167: (0x61, 0,  3),
    169: (0x61, 0,  5),
    171: (0x61, 0,  7),
    173: (0x61, 0,  9),
}

# ----------------------------------------------------------------------
# RT3572 / RF3052 2.4 GHz + 5 GHz channel tune.
#
# Single function with a band-switch (`is_2g = channel <= 14`) — matches
# the kernel's `rt2800_config_channel_rf3052` shape (one function,
# `if (rf->channel <= 14)` branches throughout). The post-RF tail is
# `rt2800_config_channel`'s body downstream of the RF-chip dispatch.
#
# [SRC] rt2800lib.c:2625-2795 (config_channel_rf3052)
#       rt2800lib.c:4257-4423 (post-RF tail of config_channel — RT3572
#                              branches at 4298+, 4308+, 4329+, 4413+)
#       rt2800lib.c:11435-11494 (rf_vals_3x channels 1..173)
# ----------------------------------------------------------------------
def _set_channel_3572(
    t: RT3572Transport,
    channel: int,
    *,
    freq_offset: int = 0,
    lna_gain: int = 0,
    txmixer_gain_24g: int = 0,
    txmixer_gain_5g: int = 0,
    tx_chain_num: int = 2,
    rx_chain_num: int = 2,
    has_cap_bt_coexist: bool = False,
    has_cap_external_lna_a: bool = False,
    has_cap_external_lna_bg: bool = False,
    cal_result: RfFilterCal,
    default_power1: int = 0,
    default_power2: int = 0,
) -> None:
    rf1, rf2, rf3 = _RF_VALS_3X[channel]
    is_2g = channel <= 14

    # ---- (1) BBP25/26 — restore-from-cal for 2.4G, hardcoded for 5G ----
    # 5G hardcodes 0x09/0xFF for IQ phase correction enable + value.
    # [SRC] rt2800lib.c:2634-2640
    if is_2g:
        bbp_write(t, 25, cal_result.bbp25)
        bbp_write(t, 26, cal_result.bbp26)
    else:
        bbp_write(t, 25, 0x09)
        bbp_write(t, 26, 0xFF)

    # ---- (2) Synthesizer + dividers (RF3052 layout) -----------------
    rfcsr_write(t, 2, rf1)
    rfcsr_write(t, 3, rf3)

    rfcsr = rfcsr_read(t, 6)
    rfcsr = (rfcsr & ~RFCSR6_R1) | (rf2 & RFCSR6_R1)
    # TXDIV: 2.4G → 2, 5G → 1.  [SRC] rt2800lib.c:2647-2650
    txdiv = 2 if is_2g else 1
    rfcsr = (rfcsr & ~RFCSR6_TXDIV) | ((txdiv << 2) & RFCSR6_TXDIV)
    rfcsr_write(t, 6, rfcsr & 0xFF)

    rfcsr = rfcsr_read(t, 5)
    # R1: 2.4G → 1, 5G → 2.  [SRC] rt2800lib.c:2653-2657
    r1 = 1 if is_2g else 2
    rfcsr = (rfcsr & ~RFCSR5_R1) | ((r1 << 2) & RFCSR5_R1)
    rfcsr_write(t, 5, rfcsr & 0xFF)

    # ---- (3) TX power (RFCSR12/13) ----------------------------------
    # 2.4G: DR0=3, TX_POWER = default_power1 (low 5 bits).
    # 5G:   DR0=7, TX_POWER = (p & 0x3) | ((p & 0xC) << 1) — 4-bit
    #       split encoding. [SRC] rt2800lib.c:2660-2683
    def _tx_power_5g(p: int) -> int:
        return ((p & 0x3) | ((p & 0xC) << 1)) & 0xFF

    rfcsr = rfcsr_read(t, 12)
    if is_2g:
        rfcsr = (rfcsr & ~RFCSR12_DR0) | ((3 << 5) & RFCSR12_DR0)
        rfcsr = (rfcsr & ~RFCSR12_TX_POWER) | (default_power1 & RFCSR12_TX_POWER)
    else:
        rfcsr = (rfcsr & ~RFCSR12_DR0) | ((7 << 5) & RFCSR12_DR0)
        rfcsr = (
            (rfcsr & ~RFCSR12_TX_POWER)
            | (_tx_power_5g(default_power1) & RFCSR12_TX_POWER)
        )
    rfcsr_write(t, 12, rfcsr & 0xFF)

    rfcsr = rfcsr_read(t, 13)
    if is_2g:
        rfcsr = (rfcsr & ~RFCSR13_DR0) | ((3 << 5) & RFCSR13_DR0)
        rfcsr = (rfcsr & ~RFCSR13_TX_POWER) | (default_power2 & RFCSR13_TX_POWER)
    else:
        rfcsr = (rfcsr & ~RFCSR13_DR0) | ((7 << 5) & RFCSR13_DR0)
        rfcsr = (
            (rfcsr & ~RFCSR13_TX_POWER)
            | (_tx_power_5g(default_power2) & RFCSR13_TX_POWER)
        )
    rfcsr_write(t, 13, rfcsr & 0xFF)

    # ---- (4) RFCSR1 chain power-downs -------------------------------
    rfcsr = rfcsr_read(t, 1)
    pd_mask = (
        RFCSR1_RX0_PD | RFCSR1_TX0_PD
        | RFCSR1_RX1_PD | RFCSR1_TX1_PD
        | RFCSR1_RX2_PD | RFCSR1_TX2_PD
    )
    rfcsr &= ~pd_mask & 0xFF

    if has_cap_bt_coexist:
        # [SRC] rt2800lib.c:2693-2699
        # BT coex on 2.4 GHz powers down the primary chains so BT shares
        # the antenna. On 5 GHz only the tertiary chains are powered
        # down (BT is 2.4 GHz only so no antenna sharing).
        if is_2g:
            rfcsr |= RFCSR1_RX0_PD | RFCSR1_TX0_PD
        rfcsr |= RFCSR1_RX2_PD | RFCSR1_TX2_PD
    else:
        if tx_chain_num == 1:
            rfcsr |= RFCSR1_TX1_PD | RFCSR1_TX2_PD
        elif tx_chain_num == 2:
            rfcsr |= RFCSR1_TX2_PD
        if rx_chain_num == 1:
            rfcsr |= RFCSR1_RX1_PD | RFCSR1_RX2_PD
        elif rx_chain_num == 2:
            rfcsr |= RFCSR1_RX2_PD
    rfcsr_write(t, 1, rfcsr & 0xFF)

    # ---- (5) Frequency offset trim ---------------------------------
    rfcsr = rfcsr_read(t, 23)
    rfcsr = (rfcsr & ~RFCSR23_FREQ_OFFSET) | (freq_offset & RFCSR23_FREQ_OFFSET)
    rfcsr_write(t, 23, rfcsr & 0xFF)

    # ---- (6) Replay filter-calibration values ----------------------
    # HT20 monitor only — always use calibration_bw20 (both bands).
    rfcsr_write(t, 24, cal_result.calibration_bw20)
    rfcsr_write(t, 31, cal_result.calibration_bw20)

    # ---- (7) RF3052 band-specific block ----------------------------
    if is_2g:
        # [SRC] rt2800lib.c:2733-2749
        rfcsr_write(t, 7, 0xD8)
        rfcsr_write(t, 9, 0xC3)
        rfcsr_write(t, 10, 0xF1)
        rfcsr_write(t, 11, 0xB9)
        rfcsr_write(t, 15, 0x53)

        rfcsr16 = 0x4C
        rfcsr16 = (rfcsr16 & ~RFCSR16_TXMIXER_GAIN) | (
            txmixer_gain_24g & RFCSR16_TXMIXER_GAIN
        )
        rfcsr_write(t, 16, rfcsr16 & 0xFF)

        rfcsr_write(t, 17, 0x23)
        rfcsr_write(t, 19, 0x93)
        rfcsr_write(t, 20, 0xB3)
        rfcsr_write(t, 25, 0x15)
        rfcsr_write(t, 26, 0x85)
        rfcsr_write(t, 27, 0x00)
        rfcsr_write(t, 29, 0x9B)
    else:
        # [SRC] rt2800lib.c:2750-2782 — 5 GHz block.
        # RFCSR7 is RMW (preserves RF_TUNING + bits we don't touch);
        # set BIT2=1, BIT4=1, clear BIT3 + BITS67.
        rfcsr = rfcsr_read(t, 7)
        rfcsr = (rfcsr & ~(RFCSR7_BIT3 | RFCSR7_BITS67)) | (
            RFCSR7_BIT2 | RFCSR7_BIT4
        )
        rfcsr_write(t, 7, rfcsr & 0xFF)

        rfcsr_write(t, 9, 0xC0)
        rfcsr_write(t, 10, 0xF1)
        rfcsr_write(t, 11, 0x00)
        rfcsr_write(t, 15, 0x43)

        rfcsr16 = 0x7A
        rfcsr16 = (rfcsr16 & ~RFCSR16_TXMIXER_GAIN) | (
            txmixer_gain_5g & RFCSR16_TXMIXER_GAIN
        )
        rfcsr_write(t, 16, rfcsr16 & 0xFF)

        rfcsr_write(t, 17, 0x23)

        # Per sub-band RFCSR19/20/25.  [SRC] rt2800lib.c:2766-2778
        if channel <= 64:
            rfcsr_write(t, 19, 0xB7)
            rfcsr_write(t, 20, 0xF6)
            rfcsr_write(t, 25, 0x3D)
        elif channel <= 128:
            rfcsr_write(t, 19, 0x74)
            rfcsr_write(t, 20, 0xF4)
            rfcsr_write(t, 25, 0x01)
        else:
            rfcsr_write(t, 19, 0x72)
            rfcsr_write(t, 20, 0xF3)
            rfcsr_write(t, 25, 0x01)

        rfcsr_write(t, 26, 0x87)
        rfcsr_write(t, 27, 0x01)
        rfcsr_write(t, 29, 0x9F)

    # ---- (8) GPIO_CTRL band-switch (#7 high = 2.4G, low = 5G) -------
    reg = t.read32(GPIO_CTRL)
    reg &= ~GPIO_CTRL_DIR7              # output
    if is_2g:
        reg |= GPIO_CTRL_VAL7
    else:
        reg &= ~GPIO_CTRL_VAL7
    t.write32(GPIO_CTRL, reg & 0xFFFFFFFF)

    # ---- (9) Kick the new tune (RFCSR7_RF_TUNING = 1) --------------
    rfcsr = rfcsr_read(t, 7)
    rfcsr |= RFCSR7_RF_TUNING
    rfcsr_write(t, 7, rfcsr & 0xFF)

    # ---- (10) Post-RF dispatcher tail (rt2800lib.c:4257+) ----------
    # NB: kernel's RFCSR30 H20M + RFCSR3 VCOCAL block at lines
    # 4228-4254 is gated on RF chip == RF3070/53xx → RT3572 (RF3052)
    # skips it entirely. We jump straight to the BBP changes.

    # BBP noise-floor writes (uses lna_gain from EEPROM).
    nf = (0x37 - (lna_gain & 0xFF)) & 0xFF
    bbp_write(t, 62, nf)
    bbp_write(t, 63, nf)
    bbp_write(t, 64, nf)
    bbp_write(t, 86, 0x00)                # RT3572 != RT6352 → 0

    # BBP82/75 — band-specific. [SRC] rt2800lib.c:4308-4345
    if is_2g:
        # 2.4G RX-AGC front-end coefficients (RT3572 is not RT5390/RT5392/
        # RT6352, so this block runs). external_lna_bg (NIC_CONF1.
        # EXTERNAL_LNA_2G) selects the coefficients for a card with an
        # external 2.4 GHz LNA: BBP82=0x62 (written twice, mirroring the
        # kernel) + BBP75=0x46; else (RT3572 is not RT3593) BBP82=0x84 +
        # BBP75=0x50. [SRC] rt2800lib.c:4312-4322. [WIRE] the AWUS051NH v2
        # takes the external-LNA branch — captures_rt3572_tx_diff/aireplay.pcap
        # writes BBP82=0x62 (×2) + BBP75=0x46 on every 2.4 GHz tune.
        if has_cap_external_lna_bg:
            bbp_write(t, 82, 0x62)
            bbp_write(t, 82, 0x62)
            bbp_write(t, 75, 0x46)
        else:
            bbp_write(t, 82, 0x84)
            bbp_write(t, 75, 0x50)
    else:
        # 5G branch: RT3572 → BBP82 = 0x94.
        bbp_write(t, 82, 0x94)
        # BBP75: 0x46 if external LNA-A, else 0x50.
        bbp_write(t, 75, 0x46 if has_cap_external_lna_a else 0x50)

    # TX_BAND_CFG — HT20 + band routing.
    reg = t.read32(TX_BAND_CFG_REG)
    reg &= ~TX_BAND_CFG_HT40_MINUS
    if is_2g:
        reg &= ~TX_BAND_CFG_A
        reg |= TX_BAND_CFG_BG_BIT
    else:
        reg |= TX_BAND_CFG_A
        reg &= ~TX_BAND_CFG_BG_BIT
    t.write32(TX_BAND_CFG_REG, reg & 0xFFFFFFFF)

    # RT3572-only RFCSR8 pre-AGC write (both bands).
    rfcsr_write(t, 8, 0)

    # Assemble TX_PIN_CFG. Kernel starts from 0 (not RT6352).
    # [SRC] rt2800lib.c:4356-4411
    tx_pin = 0

    # switch (tx_chain_num) with fall-through; 0 or > 3 sets no PA. [SRC] rt2800lib.c:4363-4389
    if tx_chain_num == 3:
        if is_2g:
            tx_pin |= TX_PIN_CFG_PA_PE_G2_EN
        else:
            tx_pin |= TX_PIN_CFG_PA_PE_A2_EN
    if tx_chain_num in (2, 3):
        if is_2g:
            tx_pin |= TX_PIN_CFG_PA_PE_G1_EN
        else:
            tx_pin |= TX_PIN_CFG_PA_PE_A1_EN
    if tx_chain_num in (1, 2, 3):
        if not is_2g:
            tx_pin |= TX_PIN_CFG_PA_PE_A0_EN_BIT
        if has_cap_bt_coexist or is_2g:
            tx_pin |= TX_PIN_CFG_PA_PE_G0_EN_BIT

    # switch (rx_chain_num) with fall-through; 0 or > 3 sets no LNA. [SRC] rt2800lib.c:4390-4405
    if rx_chain_num == 3:
        tx_pin |= TX_PIN_CFG_LNA_PE_A2_EN | TX_PIN_CFG_LNA_PE_G2_EN
    if rx_chain_num in (2, 3):
        tx_pin |= TX_PIN_CFG_LNA_PE_A1_EN | TX_PIN_CFG_LNA_PE_G1_EN
    if rx_chain_num in (1, 2, 3):
        tx_pin |= TX_PIN_CFG_LNA_PE_A0_EN_BIT | TX_PIN_CFG_LNA_PE_G0_EN_BIT

    # RFTR + TRSW always on.
    tx_pin |= TX_PIN_CFG_RFTR_EN_BIT | TX_PIN_CFG_TRSW_EN_BIT

    t.write32(TX_PIN_CFG_REG, tx_pin & 0xFFFFFFFF)

    # RT3572 AGC init: RFCSR8 = 0x80, then BBP66 across each RX chain.
    # Formula differs by band — [SRC] rt2800lib.c:4413-4423.
    rfcsr_write(t, 8, 0x80)
    if is_2g:
        bbp66 = (0x1C + 2 * (lna_gain & 0xFF)) & 0xFF
    else:
        bbp66 = (0x22 + ((lna_gain & 0xFF) * 5) // 3) & 0xFF
    bbp_write_with_rx_chain(t, 66, bbp66, rx_chain_num=rx_chain_num)

    # BBP4 BANDWIDTH = 0 (HT20).
    bbp = bbp_read(t, 4)
    bbp = bbp & ~BBP4_BANDWIDTH
    bbp_write(t, 4, bbp & 0xFF)

    # BBP3 HT40_MINUS = 0 (HT20).
    bbp = bbp_read(t, 3)
    bbp = bbp & ~BBP3_HT40_MINUS
    bbp_write(t, 3, bbp & 0xFF)

    time.sleep(0.001)

    # Clear channel-activity counters as a side-effect of reading.
    t.read32(CH_IDLE_STA)
    t.read32(CH_BUSY_STA)
    t.read32(CH_BUSY_STA_SEC)

    logger.debug(
        "set_channel_3572: ch=%d band=%s rf=(%d,%d,%d) tx/rx_chain=(%d,%d) "
        "cal_bw20=0x%02x bbp25/26=0x%02x/0x%02x freq_off=%d "
        "txmixer=(%d,%d) bbp66=0x%02x",
        channel, "2g" if is_2g else "5g", rf1, rf2, rf3,
        tx_chain_num, rx_chain_num,
        cal_result.calibration_bw20, cal_result.bbp25, cal_result.bbp26,
        freq_offset, txmixer_gain_24g, txmixer_gain_5g, bbp66,
    )


# ----------------------------------------------------------------------
# Per-channel + per-rate TX power (EEPROM-derived).
#
# The kernel builds a channel-info array once (rt2800lib.c:11923-11957):
# 2.4 GHz power1/2 = EEPROM TXPOWER_BG1/BG2[ch-1]; 5 GHz = TXPOWER_A1/A2
# indexed by the channel's position after the 14 2.4 GHz channels of
# rf_vals_3x. config_channel_rf3052 writes them, clamped by
# rt2800_txpower_to_dev, to RFCSR12/13.
# ----------------------------------------------------------------------
def txpower_5g_index(channel: int) -> int:
    """Index into the EEPROM TXPOWER_A1/A2 arrays for a 5 GHz ``channel``:
    its 0-based position among the >14 channels of rf_vals_3x
    (== kernel ``i - 14``). [SRC] rt2800lib.c:11952-11957."""
    return [ch for ch in _RF_VALS_3X if ch > 14].index(channel)


def default_power(ev: EepromValues, channel: int) -> tuple[int, int]:
    """Per-channel (chain-0, chain-1) TX power from the EEPROM, clamped to the device
    range. [SRC] rt2800lib.c:4170-4177 + 11923-11957."""
    if channel <= 14:
        p1 = txpower_to_dev(channel, ev.power_byte(EEPROM_OFFSET_TXPOWER_BG1, channel - 1))
        p2 = txpower_to_dev(channel, ev.power_byte(EEPROM_OFFSET_TXPOWER_BG2, channel - 1))
    else:
        idx = txpower_5g_index(channel)
        p1 = txpower_to_dev(channel, ev.power_byte(EEPROM_OFFSET_TXPOWER_A1, idx))
        p2 = txpower_to_dev(channel, ev.power_byte(EEPROM_OFFSET_TXPOWER_A2, idx))
    return p1, p2


_TX_PWR_CFG_REGS = (TX_PWR_CFG_0, TX_PWR_CFG_1, TX_PWR_CFG_2, TX_PWR_CFG_3, TX_PWR_CFG_4)


def _compensate_txpower(txpower: int, delta: int) -> int:
    """rt2800_compensate_txpower (rt2800lib.c:4748-4797). No regulatory domain (wont-fix.md):
    reg_limit is 0 with or without CAPABILITY_POWER_LIMIT, so the 0xc cap is the only limit."""
    reg_limit = 0
    txpower = max(0, txpower + delta - reg_limit) & 0xFF
    return min(txpower, 0xC)


def config_3572bt_ant(t: RT3572Transport, ev: EepromValues, is_2g: bool) -> None:
    """rt2800_config_3572bt_ant (rt2800lib.c:2267-2299)."""
    reg = t.read32(GPIO_SWITCH)
    if not is_2g:
        reg |= GPIO_SWITCH_0 | GPIO_SWITCH_1
    else:
        reg &= ~(GPIO_SWITCH_0 | GPIO_SWITCH_1)
    t.write32(GPIO_SWITCH, reg & 0xFFFFFFFF)

    reg = t.read32(LED_CFG)
    if reg & LED_CFG_LED_POLAR:
        led_g_mode = 3
        led_r_mode = 0
    else:
        led_g_mode = 0
        led_r_mode = 3
    if (led_g_mode != (reg & LED_CFG_G_LED_MODE) >> 26
            or led_r_mode != (reg & LED_CFG_R_LED_MODE) >> 24):
        eeprom = ev.word(EEPROM_OFFSET_FREQ)
        led_ctrl = (eeprom & EEPROM_FREQ_LED_MODE) >> 8
        if led_ctrl == 0 or led_ctrl > 0x40:
            reg = (reg & ~LED_CFG_G_LED_MODE) | (led_g_mode << 26)
            reg = (reg & ~LED_CFG_R_LED_MODE) | (led_r_mode << 24)
            t.write32(LED_CFG, reg & 0xFFFFFFFF)
        else:
            mcu_request(t, MCU_BAND_SELECT, token=0xFF,
                        arg0=(led_g_mode << 2) | led_r_mode, arg1=1)


def set_ant_diversity(t: RT3572Transport, ant: int) -> None:
    """rt2800_set_ant_diversity, USB path (rt2800lib.c:2301-2320)."""
    if ant == ANTENNA_A:
        eesk_pin = 1
        gpio_bit3 = 0
    else:
        eesk_pin = 0
        gpio_bit3 = 1
    mcu_request(t, MCU_ANT_SELECT, token=0xFF, arg0=eesk_pin, arg1=0)

    reg = t.read32(GPIO_CTRL)
    reg &= ~GPIO_CTRL_DIR3
    reg = (reg & ~GPIO_CTRL_VAL3) | (gpio_bit3 << 3)
    t.write32(GPIO_CTRL, reg & 0xFFFFFFFF)


def config_ant(t: RT3572Transport, silicon_id: int, ev: EepromValues, is_2g: bool,
               tx_chain_num: int, rx_chain_num: int) -> None:
    """rt2800_config_ant (rt2800lib.c:2322-2398); the RT3070/RT3090/RT3352/RT3390 and
    RT3593/RT3883 branches are left out."""
    r1 = bbp_read(t, 1)
    r3 = bbp_read(t, 3)

    if silicon_id == RT_RT3572 and ev.has_cap_bt_coexist:
        config_3572bt_ant(t, ev, is_2g)

    # Chain counts outside 1..3 leave the field unchanged (switch with no default).
    if tx_chain_num == 1:
        r1 = (r1 & ~BBP1_TX_ANTENNA) | (0 << 3)
    elif tx_chain_num == 2:
        if silicon_id == RT_RT3572 and ev.has_cap_bt_coexist:
            r1 = (r1 & ~BBP1_TX_ANTENNA) | (1 << 3)
        else:
            r1 = (r1 & ~BBP1_TX_ANTENNA) | (2 << 3)
    elif tx_chain_num == 3:
        r1 = (r1 & ~BBP1_TX_ANTENNA) | (2 << 3)

    if rx_chain_num == 1:
        r3 = (r3 & ~BBP3_RX_ANTENNA) | (0 << 3)
    elif rx_chain_num == 2:
        if silicon_id == RT_RT3572 and ev.has_cap_bt_coexist:
            r3 = (r3 & ~BBP3_RX_ADC) | 1
            if is_2g:
                r3 = (r3 & ~BBP3_RX_ANTENNA) | (0 << 3)
            else:
                r3 = (r3 & ~BBP3_RX_ANTENNA) | (1 << 3)
            set_ant_diversity(t, ANTENNA_B)
        else:
            r3 = (r3 & ~BBP3_RX_ANTENNA) | (1 << 3)
    elif rx_chain_num == 3:
        r3 = (r3 & ~BBP3_RX_ANTENNA) | (2 << 3)

    bbp_write(t, 3, r3 & 0xFF)
    bbp_write(t, 1, r1 & 0xFF)


def get_gain_calibration_delta(t: RT3572Transport, ev: EepromValues, curr_band: int) -> int:
    """rt2800_get_gain_calibration_delta (rt2800lib.c:4566-4683)."""
    eeprom = ev.word(EEPROM_OFFSET_NIC_CONF1)
    if not eeprom & EEPROM_NIC_CONF1_EXTERNAL_TX_ALC:
        return 0

    tssi_bounds = [0] * 9
    if curr_band == NL80211_BAND_2GHZ:
        eeprom = ev.word(EEPROM_OFFSET_TSSI_BOUND_BG1)
        tssi_bounds[0] = eeprom & EEPROM_TSSI_BOUND_BG1_MINUS4
        tssi_bounds[1] = (eeprom & EEPROM_TSSI_BOUND_BG1_MINUS3) >> 8

        eeprom = ev.word(EEPROM_OFFSET_TSSI_BOUND_BG2)
        tssi_bounds[2] = eeprom & EEPROM_TSSI_BOUND_BG2_MINUS2
        tssi_bounds[3] = (eeprom & EEPROM_TSSI_BOUND_BG2_MINUS1) >> 8

        eeprom = ev.word(EEPROM_OFFSET_TSSI_BOUND_BG3)
        tssi_bounds[4] = eeprom & EEPROM_TSSI_BOUND_BG3_REF
        tssi_bounds[5] = (eeprom & EEPROM_TSSI_BOUND_BG3_PLUS1) >> 8

        eeprom = ev.word(EEPROM_OFFSET_TSSI_BOUND_BG4)
        tssi_bounds[6] = eeprom & EEPROM_TSSI_BOUND_BG4_PLUS2
        tssi_bounds[7] = (eeprom & EEPROM_TSSI_BOUND_BG4_PLUS3) >> 8

        eeprom = ev.word(EEPROM_OFFSET_TSSI_BOUND_BG5)
        tssi_bounds[8] = eeprom & EEPROM_TSSI_BOUND_BG5_PLUS4

        step = (eeprom & EEPROM_TSSI_BOUND_BG5_AGC_STEP) >> 8
    else:
        eeprom = ev.word(EEPROM_OFFSET_TSSI_BOUND_A1)
        tssi_bounds[0] = eeprom & EEPROM_TSSI_BOUND_A1_MINUS4
        tssi_bounds[1] = (eeprom & EEPROM_TSSI_BOUND_A1_MINUS3) >> 8

        eeprom = ev.word(EEPROM_OFFSET_TSSI_BOUND_A2)
        tssi_bounds[2] = eeprom & EEPROM_TSSI_BOUND_A2_MINUS2
        tssi_bounds[3] = (eeprom & EEPROM_TSSI_BOUND_A2_MINUS1) >> 8

        eeprom = ev.word(EEPROM_OFFSET_TSSI_BOUND_A3)
        tssi_bounds[4] = eeprom & EEPROM_TSSI_BOUND_A3_REF
        tssi_bounds[5] = (eeprom & EEPROM_TSSI_BOUND_A3_PLUS1) >> 8

        eeprom = ev.word(EEPROM_OFFSET_TSSI_BOUND_A4)
        tssi_bounds[6] = eeprom & EEPROM_TSSI_BOUND_A4_PLUS2
        tssi_bounds[7] = (eeprom & EEPROM_TSSI_BOUND_A4_PLUS3) >> 8

        eeprom = ev.word(EEPROM_OFFSET_TSSI_BOUND_A5)
        tssi_bounds[8] = eeprom & EEPROM_TSSI_BOUND_A5_PLUS4

        step = (eeprom & EEPROM_TSSI_BOUND_A5_AGC_STEP) >> 8

    if tssi_bounds[4] == 0xFF or step == 0xFF:
        return 0

    current_tssi = bbp_read(t, 49)

    i = 0
    while i <= 3:
        if current_tssi > tssi_bounds[i]:
            break
        i += 1

    if i == 4:
        i = 8
        while i >= 5:
            if current_tssi < tssi_bounds[i]:
                break
            i -= 1

    return (i - 4) * step


def config_txpower(t: RT3572Transport, silicon_id: int, ev: EepromValues, curr_band: int) -> None:
    """rt2800_config_txpower_rt28xx (rt2800lib.c:5338-5519). HT20 only, so bw_comp is 0;
    no regulatory domain (wont-fix.md), so reg_delta is 0."""
    delta = 0

    # switch (rt2x00dev->chip.rt), rt2800lib.c:5361-5372: RT3572 is the only listed chip this port runs.
    if silicon_id == RT_RT3572:
        delta += get_gain_calibration_delta(t, ev, curr_band)

    if delta <= -12:
        power_ctrl = 2
        delta += 12
    elif delta <= -6:
        power_ctrl = 1
        delta += 6
    else:
        power_ctrl = 0
    r1 = bbp_read(t, 1)
    r1 = (r1 & ~BBP1_TX_POWER_CTRL) | power_ctrl
    bbp_write(t, 1, r1 & 0xFF)

    for reg_i, i in enumerate(range(0, EEPROM_TXPOWER_BYRATE_SIZE, 2)):
        offset = _TX_PWR_CFG_REGS[reg_i]
        reg = t.read32(offset)
        lo = ev.word(EEPROM_OFFSET_TXPOWER_BYRATE + i)
        hi = ev.word(EEPROM_OFFSET_TXPOWER_BYRATE + i + 1)
        for k in range(4):
            tp = _compensate_txpower((lo >> (4 * k)) & 0xF, delta)
            reg = (reg & ~(0xF << (4 * k))) | (tp << (4 * k))
        for k in range(4):
            tp = _compensate_txpower((hi >> (4 * k)) & 0xF, delta)
            reg = (reg & ~(0xF << (4 * (4 + k)))) | (tp << (4 * (4 + k)))
        t.write32(offset, reg & 0xFFFFFFFF)


def set_channel(
    t: RT3572Transport,
    silicon_id: int,
    channel: int,
    *,
    freq_offset: int = 0,
    lna_gain: int = 0,
    cal_result: RfFilterCal,
    txmixer_gain_24g: int = 0,
    txmixer_gain_5g: int = 0,
    tx_chain_num: int = 1,
    rx_chain_num: int = 1,
    has_cap_bt_coexist: bool = False,
    has_cap_external_lna_a: bool = False,
    has_cap_external_lna_bg: bool = False,
    default_power1: int = 0,
    default_power2: int = 0,
    eeprom: EepromValues | None = None,
    curr_band: int = NL80211_BAND_2GHZ,
) -> None:
    """rt2800_config_channel through the RF3052 tune, then config_txpower (rt2800lib.c:5693-5696)."""
    if channel not in _RF_VALS_3X:
        raise ValueError(
            f"channel {channel} not in rf_vals_3x table (valid: 1..14, "
            "36-173 per kernel rt2800lib.c:11435-11494)"
        )
    _set_channel_3572(
        t, channel,
        freq_offset=freq_offset,
        lna_gain=lna_gain,
        cal_result=cal_result,
        txmixer_gain_24g=txmixer_gain_24g,
        txmixer_gain_5g=txmixer_gain_5g,
        tx_chain_num=tx_chain_num,
        rx_chain_num=rx_chain_num,
        has_cap_bt_coexist=has_cap_bt_coexist,
        has_cap_external_lna_a=has_cap_external_lna_a,
        has_cap_external_lna_bg=has_cap_external_lna_bg,
        default_power1=default_power1,
        default_power2=default_power2,
    )
    if eeprom is not None:
        config_txpower(t, silicon_id, eeprom, curr_band)
