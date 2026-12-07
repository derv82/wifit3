"""Channel tuning and TX power for the RT2870 family (RF2720/RF2750/RF2820/RF2850).

``set_channel`` is ``rt2x00mac_config(CHANGE_CHANNEL)`` [SRC rt2x00mac.c:307-352,
rt2x00config.c:104-163]: stop RX, ``rt2800_config`` (lna gain → survey →
``rt2800_config_channel`` → ``rt2800_config_txpower``), the antenna reconfigure, start RX.
The RF is programmed by ``rt2800_config_channel_rf2xxx`` from the ``rf_vals`` table, through
the RF_CSR_CFG0 serial interface. 20 MHz only, so every ``conf_is_ht40`` term is 0.
"""
from __future__ import annotations

import time
from dataclasses import dataclass

from . import constants as C
from . import mac
from .constants import ChipInfo, get_field, set_field
from .eeprom import EepromValues
from .link_tuner import reset_tuner
from .transport import RT2870Transport

# rt2800_probe_hw_mode [SRC rt2800lib.c:11794-11806]: RF2720/RF2820 take the 14 2.4 GHz rows.
RF_2G_ONLY = frozenset({C.RF2720, C.RF2820})
RF_2XXX = frozenset({C.RF2720, C.RF2750, C.RF2820, C.RF2850})


def supported_channels(rf: int) -> list[int]:
    """The ``spec->channels`` rows the RF gets [SRC rt2800lib.c:11794-11806]."""
    channels = list(C.rf_vals)
    return channels[:14] if rf in RF_2G_ONLY else channels


@dataclass
class ChannelInfo:
    """``struct channel_info``: the EEPROM per-channel TX power [SRC rt2800lib.c:11923-11958]."""
    default_power1: int
    default_power2: int


def channel_info(ev: EepromValues, channel: int) -> ChannelInfo:
    """[SRC rt2800lib.c:11923-11958 rt2800_probe_hw_mode]: ``info[i]`` from TXPOWER_BG1/BG2 for
    rows 0-13 and TXPOWER_A1/A2 for the 5 GHz rows (tx_chain_num <= 2: no default_power3)."""
    i = list(C.rf_vals).index(channel)
    if i < 14:
        return ChannelInfo(ev.power_byte(C.EEPROM_TXPOWER_BG1, i),
                           ev.power_byte(C.EEPROM_TXPOWER_BG2, i))
    return ChannelInfo(ev.power_byte(C.EEPROM_TXPOWER_A1, i - 14),
                       ev.power_byte(C.EEPROM_TXPOWER_A2, i - 14))


def _clamp(value: int, lo: int, hi: int) -> int:
    return max(lo, min(value, hi))


def txpower_to_dev(channel: int, txpower: int) -> int:
    """[SRC rt2800lib.c:4112-4129 rt2800_txpower_to_dev], non-RT3593/RT3883."""
    if channel <= 14:
        return _clamp(txpower, C.MIN_G_TXPOWER, C.MAX_G_TXPOWER)
    return _clamp(txpower, C.MIN_A_TXPOWER, C.MAX_A_TXPOWER)


# ---------------------------------------------------------------------------
# TX power
# ---------------------------------------------------------------------------

def get_txpower_bw_comp(ev: EepromValues, band_2ghz: bool) -> int:
    """[SRC rt2800lib.c:4683-4725 rt2800_get_txpower_bw_comp]: HT40 compensation, 0 unless
    CONFIG_CHANNEL_HT40, which a 20 MHz tune never sets."""
    return 0


def get_gain_calibration_delta(t: RT2870Transport, ev: EepromValues, band_2ghz: bool) -> int:
    """[SRC rt2800lib.c:4566-4681 rt2800_get_gain_calibration_delta]: TSSI temperature
    compensation, gated on EEPROM EXTERNAL_TX_ALC."""
    if not ev.external_tx_alc:
        return 0
    # TODO: verify, untested here, needs an EXTERNAL_TX_ALC card
    if band_2ghz:
        w1, w2, w3, w4, w5 = (ev.word(C.EEPROM_TSSI_BOUND_BG1), ev.word(C.EEPROM_TSSI_BOUND_BG2),
                              ev.word(C.EEPROM_TSSI_BOUND_BG3), ev.word(C.EEPROM_TSSI_BOUND_BG4),
                              ev.word(C.EEPROM_TSSI_BOUND_BG5))
        tssi_bounds = [
            get_field(w1, C.EEPROM_TSSI_BOUND_BG1_MINUS4), get_field(w1, C.EEPROM_TSSI_BOUND_BG1_MINUS3),
            get_field(w2, C.EEPROM_TSSI_BOUND_BG2_MINUS2), get_field(w2, C.EEPROM_TSSI_BOUND_BG2_MINUS1),
            get_field(w3, C.EEPROM_TSSI_BOUND_BG3_REF), get_field(w3, C.EEPROM_TSSI_BOUND_BG3_PLUS1),
            get_field(w4, C.EEPROM_TSSI_BOUND_BG4_PLUS2), get_field(w4, C.EEPROM_TSSI_BOUND_BG4_PLUS3),
            get_field(w5, C.EEPROM_TSSI_BOUND_BG5_PLUS4),
        ]
        step = get_field(w5, C.EEPROM_TSSI_BOUND_BG5_AGC_STEP)
    else:
        w1, w2, w3, w4, w5 = (ev.word(C.EEPROM_TSSI_BOUND_A1), ev.word(C.EEPROM_TSSI_BOUND_A2),
                              ev.word(C.EEPROM_TSSI_BOUND_A3), ev.word(C.EEPROM_TSSI_BOUND_A4),
                              ev.word(C.EEPROM_TSSI_BOUND_A5))
        tssi_bounds = [
            get_field(w1, C.EEPROM_TSSI_BOUND_A1_MINUS4), get_field(w1, C.EEPROM_TSSI_BOUND_A1_MINUS3),
            get_field(w2, C.EEPROM_TSSI_BOUND_A2_MINUS2), get_field(w2, C.EEPROM_TSSI_BOUND_A2_MINUS1),
            get_field(w3, C.EEPROM_TSSI_BOUND_A3_REF), get_field(w3, C.EEPROM_TSSI_BOUND_A3_PLUS1),
            get_field(w4, C.EEPROM_TSSI_BOUND_A4_PLUS2), get_field(w4, C.EEPROM_TSSI_BOUND_A4_PLUS3),
            get_field(w5, C.EEPROM_TSSI_BOUND_A5_PLUS4),
        ]
        step = get_field(w5, C.EEPROM_TSSI_BOUND_A5_AGC_STEP)

    if tssi_bounds[4] == 0xFF or step == 0xFF:
        return 0

    current_tssi = t.bbp_read(49)
    i = next((k for k in range(4) if current_tssi > tssi_bounds[k]), 4)
    if i == 4:
        i = next((k for k in range(8, 4, -1) if current_tssi < tssi_bounds[k]), 4)
    return (i - 4) * step


def get_txpower_reg_delta(ev: EepromValues, power_level: int, max_power: int) -> int:
    """[SRC rt2800lib.c:4727-4746 rt2800_get_txpower_reg_delta]"""
    if ev.power_limit:
        return 0
    return min(power_level - max_power, 0)


def compensate_txpower(ev: EepromValues, is_rate_b: int, band_2ghz: bool, power_level: int,
                       txpower: int, delta: int) -> int:
    """[SRC rt2800lib.c:4748-4797 rt2800_compensate_txpower], non-RT3593/RT3883. ``eirp`` and
    ``reg_limit`` are u8 in the C."""
    if ev.power_limit:
        # TODO: verify, untested here, needs a CAPABILITY_POWER_LIMIT card
        criterion = get_field(ev.word(C.EEPROM_TXPOWER_BYRATE + 1), C.EEPROM_TXPOWER_BYRATE_RATE0)
        eirp_word = ev.word(C.EEPROM_EIRP_MAX_TX_POWER)
        eirp_criterion = get_field(eirp_word, C.EEPROM_EIRP_MAX_TX_POWER_2GHZ if band_2ghz
                                   else C.EEPROM_EIRP_MAX_TX_POWER_5GHZ)
        eirp = (eirp_criterion + (txpower - criterion) + (4 if is_rate_b else 0) + delta) & 0xFF
        reg_limit = (eirp - power_level) & 0xFF if eirp > power_level else 0
    else:
        reg_limit = 0
    return min(max(0, txpower + delta - reg_limit), 0xC)


def config_txpower(t: RT2870Transport, chip: ChipInfo, ev: EepromValues, band_2ghz: bool,
                   curr_band_2ghz: bool, power_level: int, max_power: int) -> None:
    """[SRC rt2800lib.c:5338-5519 rt2800_config_txpower_rt28xx]. ``band_2ghz`` is chan->band;
    ``curr_band_2ghz`` is rt2x00dev->curr_band, which the TSSI compensation reads."""
    delta = get_txpower_bw_comp(ev, band_2ghz)
    delta += get_gain_calibration_delta(t, ev, curr_band_2ghz)     # RT2860/RT2872 arm
    delta += get_txpower_reg_delta(ev, power_level, max_power)

    if delta <= -12:
        power_ctrl, delta = 2, delta + 12
    elif delta <= -6:
        power_ctrl, delta = 1, delta + 6
    else:
        power_ctrl = 0

    r1 = t.bbp_read(1)
    r1 = set_field(r1, C.BBP1_TX_POWER_CTRL, power_ctrl)
    t.bbp_write(1, r1)

    offset = C.TX_PWR_CFG_0
    for i in range(0, C.EEPROM_TXPOWER_BYRATE_SIZE, 2):
        if offset > C.TX_PWR_CFG_4:
            break
        reg = t.register_read(offset)
        lo = ev.word(C.EEPROM_TXPOWER_BYRATE + i)
        is_rate_b = 0 if i else 1
        for k in range(4):
            tp = compensate_txpower(ev, is_rate_b, band_2ghz, power_level,
                                    get_field(lo, C._EEPROM_TXPOWER_BYRATE_RATE[k]), delta)
            reg = set_field(reg, C._TX_PWR_CFG_RATE[k], tp)
        hi = ev.word(C.EEPROM_TXPOWER_BYRATE + i + 1)
        for k in range(4):
            tp = compensate_txpower(ev, 0, band_2ghz, power_level,
                                    get_field(hi, C._EEPROM_TXPOWER_BYRATE_RATE[k]), delta)
            reg = set_field(reg, C._TX_PWR_CFG_RATE[4 + k], tp)
        t.register_write(offset, reg)
        offset += 4


# ---------------------------------------------------------------------------
# Per-config helpers
# ---------------------------------------------------------------------------

def config_lna_gain(ev: EepromValues, channel: int) -> int:
    """[SRC rt2800lib.c:2401-2438 rt2800_config_lna_gain], non-RT3593/RT3883."""
    if channel <= 14:
        return get_field(ev.word(C.EEPROM_LNA), C.EEPROM_LNA_BG)
    if channel <= 64:
        return get_field(ev.word(C.EEPROM_LNA), C.EEPROM_LNA_A0)
    if channel <= 128:
        return get_field(ev.word(C.EEPROM_RSSI_BG2), C.EEPROM_RSSI_BG2_LNA_A1)
    return get_field(ev.word(C.EEPROM_RSSI_A2), C.EEPROM_RSSI_A2_LNA_A2)


def update_survey(t: RT2870Transport) -> None:
    """[SRC rt2800lib.c:1255-1264 rt2800_update_survey]: the counters clear on read."""
    t.register_read(C.CH_IDLE_STA)
    t.register_read(C.CH_BUSY_STA)
    t.register_read(C.CH_BUSY_STA_SEC)


def config_ant(t: RT2870Transport, ev: EepromValues) -> None:
    """[SRC rt2800lib.c:2322-2398 rt2800_config_ant] for RT2860/RT2872 (no RT3572 BT or
    RT30xx antenna diversity arms)."""
    r1 = t.bbp_read(1)
    r3 = t.bbp_read(3)

    if ev.tx_chain_num == 1:
        r1 = set_field(r1, C.BBP1_TX_ANTENNA, 0)
    elif ev.tx_chain_num in (2, 3):                 # TODO: verify, untested here, needs a 2T/3T card
        r1 = set_field(r1, C.BBP1_TX_ANTENNA, 2)

    if ev.rx_chain_num == 1:                        # TODO: verify, untested here, needs a 1R card
        r3 = set_field(r3, C.BBP3_RX_ANTENNA, 0)
    elif ev.rx_chain_num == 2:
        r3 = set_field(r3, C.BBP3_RX_ANTENNA, 1)
    elif ev.rx_chain_num == 3:                      # TODO: verify, untested here, needs a 3R card
        r3 = set_field(r3, C.BBP3_RX_ANTENNA, 2)

    t.bbp_write(3, r3)
    t.bbp_write(1, r1)


# ---------------------------------------------------------------------------
# Channel tune
# ---------------------------------------------------------------------------

def config_channel_rf2xxx(t: RT2870Transport, ev: EepromValues, channel: int,
                          rf_regs: tuple[int, int, int, int], info: ChannelInfo) -> None:
    """[SRC rt2800lib.c:2482-2545 rt2800_config_channel_rf2xxx]"""
    rf1, rf2, rf3, rf4 = rf_regs
    rf4 = set_field(rf4, C.RF4_FREQ_OFFSET, ev.freq_offset)

    if ev.tx_chain_num == 1:
        rf2 = set_field(rf2, C.RF2_ANTENNA_TX1, 1)

    if ev.rx_chain_num == 1:                        # TODO: verify, untested here, needs a 1R card
        rf2 = set_field(rf2, C.RF2_ANTENNA_RX1, 1)
        rf2 = set_field(rf2, C.RF2_ANTENNA_RX2, 1)
    elif ev.rx_chain_num == 2:
        rf2 = set_field(rf2, C.RF2_ANTENNA_RX2, 1)

    if channel > 14:
        # A TX power below 0 is raised by 7, with the 7 dBm boost flag clear.
        rf3 = set_field(rf3, C.RF3_TXPOWER_A_7DBM_BOOST, int(info.default_power1 >= 0))
        if info.default_power1 < 0:
            info.default_power1 += 7
        rf3 = set_field(rf3, C.RF3_TXPOWER_A, info.default_power1)

        rf4 = set_field(rf4, C.RF4_TXPOWER_A_7DBM_BOOST, int(info.default_power2 >= 0))
        if info.default_power2 < 0:
            info.default_power2 += 7
        rf4 = set_field(rf4, C.RF4_TXPOWER_A, info.default_power2)
    else:
        rf3 = set_field(rf3, C.RF3_TXPOWER_G, info.default_power1)
        rf4 = set_field(rf4, C.RF4_TXPOWER_G, info.default_power2)

    rf4 = set_field(rf4, C.RF4_HT40, 0)

    t.rf_write(1, rf1)
    t.rf_write(2, rf2)
    t.rf_write(3, rf3 & ~0x00000004)
    t.rf_write(4, rf4)
    # udelay(200): sub-ms, no sleep

    t.rf_write(1, rf1)
    t.rf_write(2, rf2)
    t.rf_write(3, rf3 | 0x00000004)
    t.rf_write(4, rf4)
    # udelay(200): sub-ms, no sleep

    t.rf_write(1, rf1)
    t.rf_write(2, rf2)
    t.rf_write(3, rf3 & ~0x00000004)
    t.rf_write(4, rf4)


def config_channel(t: RT2870Transport, chip: ChipInfo, ev: EepromValues, channel: int,
                   lna_gain: int) -> None:
    """[SRC rt2800lib.c:4161-4564 rt2800_config_channel], the RT2860/RT2872 + RF2xxx path."""
    info = channel_info(ev, channel)
    info.default_power1 = txpower_to_dev(channel, info.default_power1)
    info.default_power2 = txpower_to_dev(channel, info.default_power2)

    if ev.rf not in RF_2XXX:
        raise NotImplementedError(f"rt2870: no config_channel arm ported for RF 0x{ev.rf:04x}")
    config_channel_rf2xxx(t, ev, channel, C.rf_vals[channel], info)

    t.bbp_write(62, 0x37 - lna_gain)
    t.bbp_write(63, 0x37 - lna_gain)
    t.bbp_write(64, 0x37 - lna_gain)
    t.bbp_write(86, 0)

    if channel <= 14:
        if ev.external_lna_bg:                      # TODO: verify, untested here, needs an ext-LNA card
            t.bbp_write(82, 0x62)
            t.bbp_write(82, 0x62)
            t.bbp_write(75, 0x46)
        else:
            t.bbp_write(82, 0x84)
            t.bbp_write(75, 0x50)
    else:
        t.bbp_write(82, 0xF2)
        if ev.external_lna_a:                       # TODO: verify, untested here, needs an ext-LNA card
            t.bbp_write(75, 0x46)
        else:
            t.bbp_write(75, 0x50)

    reg = t.register_read(C.TX_BAND_CFG)
    reg = set_field(reg, C.TX_BAND_CFG_HT40_MINUS, 0)
    reg = set_field(reg, C.TX_BAND_CFG_A, int(channel > 14))
    reg = set_field(reg, C.TX_BAND_CFG_BG, int(channel <= 14))
    t.register_write(C.TX_BAND_CFG, reg)

    is_a, is_g = int(channel > 14), int(channel <= 14)
    # rt2800lib.c:4362-4406: case 3 falls through to 2 and 1; no default, so a chain count
    # outside 1..3 sets no PA/LNA bits.
    tx_pin = 0
    if ev.tx_chain_num == 3:                        # TODO: verify, untested here, needs a 3T card
        tx_pin = set_field(tx_pin, C.TX_PIN_CFG_PA_PE_A2_EN, is_a)
        tx_pin = set_field(tx_pin, C.TX_PIN_CFG_PA_PE_G2_EN, is_g)
    if ev.tx_chain_num in (2, 3):                   # TODO: verify, untested here, needs a 2T card
        tx_pin = set_field(tx_pin, C.TX_PIN_CFG_PA_PE_A1_EN, is_a)
        tx_pin = set_field(tx_pin, C.TX_PIN_CFG_PA_PE_G1_EN, is_g)
    if ev.tx_chain_num in (1, 2, 3):
        tx_pin = set_field(tx_pin, C.TX_PIN_CFG_PA_PE_A0_EN, is_a)
        tx_pin = set_field(tx_pin, C.TX_PIN_CFG_PA_PE_G0_EN, 1 if ev.bt_coexist else is_g)
    if ev.rx_chain_num == 3:                        # TODO: verify, untested here, needs a 3R card
        tx_pin = set_field(tx_pin, C.TX_PIN_CFG_LNA_PE_A2_EN, 1)
        tx_pin = set_field(tx_pin, C.TX_PIN_CFG_LNA_PE_G2_EN, 1)
    if ev.rx_chain_num in (2, 3):
        tx_pin = set_field(tx_pin, C.TX_PIN_CFG_LNA_PE_A1_EN, 1)
        tx_pin = set_field(tx_pin, C.TX_PIN_CFG_LNA_PE_G1_EN, 1)
    if ev.rx_chain_num in (1, 2, 3):
        tx_pin = set_field(tx_pin, C.TX_PIN_CFG_LNA_PE_A0_EN, 1)
        tx_pin = set_field(tx_pin, C.TX_PIN_CFG_LNA_PE_G0_EN, 1)
    tx_pin = set_field(tx_pin, C.TX_PIN_CFG_RFTR_EN, 1)
    tx_pin = set_field(tx_pin, C.TX_PIN_CFG_TRSW_EN, 1)
    t.register_write(C.TX_PIN_CFG, tx_pin)

    bbp = t.bbp_read(4)
    bbp = set_field(bbp, C.BBP4_BANDWIDTH, 0)
    t.bbp_write(4, bbp)

    bbp = t.bbp_read(3)
    bbp = set_field(bbp, C.BBP3_HT40_MINUS, 0)
    t.bbp_write(3, bbp)

    if chip.rt_rev(C.RT2860, C.REV_RT2860C):        # TODO: verify, untested here, needs an RT2860C
        t.bbp_write(69, 0x16)
        t.bbp_write(70, 0x08)
        t.bbp_write(73, 0x11)

    time.sleep(0.001)                               # usleep_range(1000, 1500)

    t.register_read(C.CH_IDLE_STA)
    t.register_read(C.CH_BUSY_STA)
    t.register_read(C.CH_BUSY_STA_SEC)


# ---------------------------------------------------------------------------
# set_channel: the rt2x00mac_config(CHANGE_CHANNEL) wrapper
# ---------------------------------------------------------------------------

@dataclass
class ConfState:
    """rt2x00_dev state ``rt2x00lib_config`` updates after each config [SRC
    rt2x00config.c:252-254]: ``curr_band`` and ``tx_power`` (mac80211's power_level)."""
    curr_band_2ghz: bool = True
    tx_power: int | None = None


def set_channel(t: RT2870Transport, chip: ChipInfo, ev: EepromValues, conf: ConfState,
                channel: int, power_level: int, max_power: int) -> None:
    """Tune to ``channel`` as ``rt2x00mac_config`` does [SRC rt2x00mac.c:307-352,
    rt2x00config.c:193-264]: stop RX → rt2800_config (lna_gain → survey → config_channel →
    config_txpower, again when mac80211's power_level changed: CONF_CHANGE_POWER) →
    reset_tuner → config_ant → reset_tuner → start RX, all but the stop under conf_mutex.
    rt2x00dev->lna_gain is ``t.lna_gain`` (rt2800lib.c:2437)."""
    band_2ghz = channel <= 14
    power_changed = conf.tx_power is not None and power_level != conf.tx_power
    mac.stop_queue_rx(t)
    with t.conf_mutex:                              # rt2x00mac.c:326-349
        try:
            t.lna_gain = config_lna_gain(ev, channel)
            update_survey(t)
            config_channel(t, chip, ev, channel, t.lna_gain)
            config_txpower(t, chip, ev, band_2ghz, conf.curr_band_2ghz, power_level, max_power)
            if power_changed:
                config_txpower(t, chip, ev, band_2ghz, conf.curr_band_2ghz, power_level, max_power)
            conf.curr_band_2ghz = band_2ghz
            conf.tx_power = power_level
            reset_tuner(t, t.lna_gain, band_2ghz)
            config_ant(t, ev)
            reset_tuner(t, t.lna_gain, band_2ghz)
        finally:
            mac.start_queue_rx(t)
