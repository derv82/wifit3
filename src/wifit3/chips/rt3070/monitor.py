"""Monitor-mode entry for the RT3070 / RT3071 — the ``airmon-ng start`` register sequence.

Reproduces, in wire order, the mac80211 callbacks the kernel runs when a monitor
interface comes up:

  1. ``configure_filter`` with the interface-up flags (CONFIG_MONITORING not yet set)
     ⇒ RX_FILTER_CFG = 0x97.
  2. ``rt2x00mac_config`` with the post-radio flags (POWER|RETRY|PS, no channel) —
     ``config_txpower`` + ``config_retry_limit`` + ``config_ps`` wrapped by the RX
     stop/start and the antenna reconfigure.
  3. ``configure_filter`` again, now with CONFIG_MONITORING set ⇒ 0x93 (clears
     DROP_NOT_TO_ME so the card receives every frame).

The channel tunes that follow (airodump/iw) are ``chan.set_channel`` calls, not part
of entry.

Ported from ``rt2800lib.c`` (``config_ps`` 5649, ``config_retry_limit`` 5636) and
``rt2x00mac.c`` / ``rt2x00config.c`` (the config wrapper).
"""
from __future__ import annotations

from . import chan, mac
from . import constants as C
from .constants import ChipInfo, set_field
from .eeprom import EepromValues
from .link_tuner import reset_tuner
from .state import DrvData
from .transport import RT3070Transport

# A monitor vif's MONITOR_FLAG_CONTROL | MONITOR_FLAG_OTHER_BSS (iface.c:1920-1921, 1139-1143,
# main.c:59-66), with FIF_ALLMULTI forced by rt2x00mac_configure_filter (rt2x00mac.c:380).
MONITOR_FILTER = C.FIF_ALLMULTI | C.FIF_CONTROL | C.FIF_OTHER_BSS | C.FIF_PSPOLL

# mac80211 hw->conf retry defaults (IEEE80211 short=7 / long=4) [SRC mac80211 conf].
DEFAULT_SHORT_RETRY = 7
DEFAULT_LONG_RETRY = 4


def config_retry_limit(t: RT3070Transport, short_retry: int = DEFAULT_SHORT_RETRY,
                       long_retry: int = DEFAULT_LONG_RETRY) -> None:
    """TX retry limits [SRC rt2800lib.c:5636-5647 rt2800_config_retry_limit]."""
    reg = t.register_read(C.TX_RTY_CFG)
    reg = set_field(reg, C.TX_RTY_CFG_SHORT_RTY_LIMIT, short_retry)
    reg = set_field(reg, C.TX_RTY_CFG_LONG_RTY_LIMIT, long_retry)
    t.register_write(C.TX_RTY_CFG, reg)


def config_ps(t: RT3070Transport) -> None:
    """Power-save config, STATE_AWAKE path [SRC rt2800lib.c:5649-5677
    rt2800_config_ps]. Monitor never sleeps: clear AUTOWAKEUP_CFG, then wake the MCU
    (``set_device_state(STATE_AWAKE)``)."""
    reg = t.register_read(C.AUTOWAKEUP_CFG)
    reg = set_field(reg, C.AUTOWAKEUP_CFG_AUTO_LEAD_TIME, 0)
    reg = set_field(reg, C.AUTOWAKEUP_CFG_TBCN_BEFORE_WAKE, 0)
    reg = set_field(reg, C.AUTOWAKEUP_CFG_AUTOWAKE, 0)
    t.register_write(C.AUTOWAKEUP_CFG, reg)
    mac.wakeup(t)


def initial_config(t: RT3070Transport, chip: ChipInfo, ev: EepromValues) -> None:
    """The first ``rt2x00mac_config`` after the radio is up — flags POWER|RETRY|PS,
    no channel change [SRC rt2x00mac.c:307-352]. Same stop/antenna/start frame as
    ``chan.set_channel`` but the body runs txpower + retry + ps instead of a tune."""
    mac.stop_queue_rx(t)
    with t.conf_mutex:
        t.lna_gain = chan.config_lna_gain(ev)         # rf.channel=0 ⇒ 2.4 GHz BG arm
        chan.config_txpower(t, chip, ev)              # CONF_CHANGE_POWER
        config_retry_limit(t)                         # CONF_CHANGE_RETRY_LIMITS
        config_ps(t)                                  # CONF_CHANGE_PS
        chan.config_ant(t, chip, ev)                  # rt2x00lib_config_antenna
        reset_tuner(t, t.lna_gain)                    # config_antenna's reset_tuner
        mac.start_queue_rx(t)                         # config_antenna's start_queue


def enable_monitor(t: RT3070Transport, chip: ChipInfo, ev: EepromValues,
                   drv: DrvData) -> None:
    """Bring up monitor mode: interface-up filter (0x97) → initial config →
    monitor filter (0x93). Mirrors the ``airmon-ng start`` callback order."""
    mac.config_filter(t, MONITOR_FILTER, monitoring=False)   # 0x97
    initial_config(t, chip, ev)
    mac.config_filter(t, MONITOR_FILTER, monitoring=True)    # 0x93
