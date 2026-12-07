"""Monitor-mode entry: the register sequence ``airmon-ng start`` triggers.

In wire order: ``configure_filter`` with the interface-up flags (RX_FILTER_CFG 0x97), the
first ``rt2x00mac_config`` (POWER|RETRY|PS, no channel), then ``configure_filter`` with
CONFIG_MONITORING set (0x93, DROP_NOT_TO_ME clear) [SRC rt2x00mac.c, rt2800lib.c].
"""
from __future__ import annotations

from . import chan, mac
from . import constants as C
from .constants import ChipInfo, set_field
from .eeprom import EepromValues
from .link_tuner import reset_tuner
from .transport import RT2870Transport

# A monitor vif's MONITOR_FLAG_CONTROL | MONITOR_FLAG_OTHER_BSS (iface.c:1920-1921, 1139-1143,
# main.c:59-66), with FIF_ALLMULTI forced by rt2x00mac_configure_filter (rt2x00mac.c:380).
MONITOR_FILTER = C.FIF_ALLMULTI | C.FIF_CONTROL | C.FIF_OTHER_BSS | C.FIF_PSPOLL

# mac80211 hw->conf retry defaults (IEEE80211 short=7 / long=4) [SRC mac80211 conf].
DEFAULT_SHORT_RETRY = 7
DEFAULT_LONG_RETRY = 4


def config_retry_limit(t: RT2870Transport, short_retry: int = DEFAULT_SHORT_RETRY,
                       long_retry: int = DEFAULT_LONG_RETRY) -> None:
    """TX retry limits [SRC rt2800lib.c:5636-5647 rt2800_config_retry_limit]."""
    reg = t.register_read(C.TX_RTY_CFG)
    reg = set_field(reg, C.TX_RTY_CFG_SHORT_RTY_LIMIT, short_retry)
    reg = set_field(reg, C.TX_RTY_CFG_LONG_RTY_LIMIT, long_retry)
    t.register_write(C.TX_RTY_CFG, reg)


def config_ps(t: RT2870Transport) -> None:
    """Power-save config, STATE_AWAKE path [SRC rt2800lib.c:5649-5677
    rt2800_config_ps]. Monitor never sleeps: clear AUTOWAKEUP_CFG, then wake the MCU
    (``set_device_state(STATE_AWAKE)``)."""
    reg = t.register_read(C.AUTOWAKEUP_CFG)
    reg = set_field(reg, C.AUTOWAKEUP_CFG_AUTO_LEAD_TIME, 0)
    reg = set_field(reg, C.AUTOWAKEUP_CFG_TBCN_BEFORE_WAKE, 0)
    reg = set_field(reg, C.AUTOWAKEUP_CFG_AUTOWAKE, 0)
    t.register_write(C.AUTOWAKEUP_CFG, reg)
    mac.wakeup(t)


def initial_config(t: RT2870Transport, chip: ChipInfo, ev: EepromValues,
                   conf: chan.ConfState, power_level: int, max_power: int) -> None:
    """The first ``rt2x00mac_config`` after the radio is up: POWER|RETRY|PS, no channel
    [SRC rt2x00mac.c:307-352]. libconf.rf is zeroed without CHANGE_CHANNEL, so the LNA gain
    takes the BG arm; the band is mac80211's default channel 1."""
    mac.stop_queue_rx(t)
    with t.conf_mutex:                                                   # rt2x00mac.c:326-349
        t.lna_gain = chan.config_lna_gain(ev, 0)
        chan.config_txpower(t, chip, ev, True, conf.curr_band_2ghz, power_level, max_power)
        conf.curr_band_2ghz = True
        conf.tx_power = power_level
        config_retry_limit(t)                                            # CONF_CHANGE_RETRY_LIMITS
        config_ps(t)                                                     # CONF_CHANGE_PS
        chan.config_ant(t, ev)                                           # rt2x00lib_config_antenna
        reset_tuner(t, t.lna_gain, True)
        mac.start_queue_rx(t)


def enable_monitor(t: RT2870Transport, chip: ChipInfo, ev: EepromValues,
                   conf: chan.ConfState, power_level: int, max_power: int) -> None:
    """Bring up monitor mode: interface-up filter (0x97) → initial config →
    monitor filter (0x93). Mirrors the ``airmon-ng start`` callback order."""
    mac.config_filter(t, MONITOR_FILTER, monitoring=False)   # 0x97
    initial_config(t, chip, ev, conf, power_level, max_power)
    mac.config_filter(t, MONITOR_FILTER, monitoring=True)    # 0x93
