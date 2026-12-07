"""Constants for the RT2870 port: the generated kernel registers (``regs.py``), plus the
values the kernel takes from outside the rt2x00 headers, and the FIELD helpers."""
from __future__ import annotations

from dataclasses import dataclass

from .regs import *  # noqa: F403
from .regs import (EEPROM_TXPOWER_BYRATE_RATE0, EEPROM_TXPOWER_BYRATE_RATE1,
                   EEPROM_TXPOWER_BYRATE_RATE2, EEPROM_TXPOWER_BYRATE_RATE3,
                   HW_BEACON_BASE0, HW_BEACON_BASE1, HW_BEACON_BASE2, HW_BEACON_BASE3,
                   HW_BEACON_BASE4, HW_BEACON_BASE5, HW_BEACON_BASE6, HW_BEACON_BASE7,
                   MAC_IVEIV_TABLE_BASE, MAC_WCID_ATTRIBUTE_BASE, MAC_WCID_BASE,
                   SHARED_KEY_MODE_BASE, TX_PWR_CFG_0_1MBS, TX_PWR_CFG_0_2MBS,
                   TX_PWR_CFG_0_55MBS, TX_PWR_CFG_0_11MBS, TX_PWR_CFG_0_6MBS,
                   TX_PWR_CFG_0_9MBS, TX_PWR_CFG_0_12MBS, TX_PWR_CFG_0_18MBS)

# bmRequestType of a vendor request (rt2x00usb.h:42-44: USB_TYPE_VENDOR | USB_RECIP_DEVICE).
USB_VENDOR_REQUEST_IN = 0xC0
USB_VENDOR_REQUEST_OUT = 0x40

LED_TYPE_RADIO = 0    # enum led_type, rt2x00leds.h:16-21
LED_TYPE_ASSOC = 1

# rt2800usb_queue_init (rt2800usb.c) RX entry count, used by the USB_DMA_CFG bulk-agg limit.
RX_QUEUE_LIMIT = 128
IEEE80211_MAX_RTS_THRESHOLD = 2353       # include/linux/ieee80211.h

# include/linux/ieee80211.h:44-63, 85-86, 100, 237-246
IEEE80211_FCTL_FTYPE = 0x000c
IEEE80211_FCTL_STYPE = 0x00f0
IEEE80211_FCTL_TODS = 0x0100
IEEE80211_FCTL_FROMDS = 0x0200
IEEE80211_FCTL_MOREFRAGS = 0x0400
IEEE80211_FCTL_ORDER = 0x8000
IEEE80211_SCTL_FRAG = 0x000F
IEEE80211_FTYPE_MGMT = 0x0000
IEEE80211_FTYPE_CTL = 0x0004
IEEE80211_FTYPE_DATA = 0x0008
IEEE80211_FTYPE_EXT = 0x000c
IEEE80211_STYPE_RTS = 0x00B0
IEEE80211_STYPE_CTS = 0x00C0
IEEE80211_STYPE_QOS_DATA = 0x0080
IEEE80211_QOS_CTL_LEN = 2
IEEE80211_QOS_CTL_TAG1D_MASK = 0x0007
IEEE80211_QOS_CTL_ACK_POLICY_NOACK = 0x0020
IEEE80211_HT_CTL_LEN = 4                 # ieee80211-ht.h in v6.19, not in driver_sources (v6.18.12 ieee80211.h:307)

# rt2800usb.c RX descriptor trailer: one __le32 RXD after the frame.
RXD_DESC_SIZE = 4


# rt2800_agc_to_rssi base offset on everything but RT6352.
RSSI_BASE_VAL = -12

# mac80211 FIF_* filter flags the RX filter maps; only membership matters.
FIF_ALLMULTI = 0x01
FIF_FCSFAIL = 0x02
FIF_PLCPFAIL = 0x04
FIF_CONTROL = 0x08
FIF_PSPOLL = 0x10

# The six *_PROT_CFG registers share one layout (rt2800.h CCK_PROT_CFG_*).
PROT_CFG_PROTECT_RATE = CCK_PROT_CFG_PROTECT_RATE                 # noqa: F405
PROT_CFG_PROTECT_CTRL = CCK_PROT_CFG_PROTECT_CTRL                 # noqa: F405
PROT_CFG_PROTECT_NAV_SHORT = CCK_PROT_CFG_PROTECT_NAV_SHORT       # noqa: F405
PROT_CFG_PROTECT_NAV_LONG = CCK_PROT_CFG_PROTECT_NAV_LONG         # noqa: F405
PROT_CFG_TX_OP_ALLOW_CCK = CCK_PROT_CFG_TX_OP_ALLOW_CCK           # noqa: F405
PROT_CFG_TX_OP_ALLOW_OFDM = CCK_PROT_CFG_TX_OP_ALLOW_OFDM         # noqa: F405
PROT_CFG_TX_OP_ALLOW_MM20 = CCK_PROT_CFG_TX_OP_ALLOW_MM20         # noqa: F405
PROT_CFG_TX_OP_ALLOW_MM40 = CCK_PROT_CFG_TX_OP_ALLOW_MM40         # noqa: F405
PROT_CFG_TX_OP_ALLOW_GF20 = CCK_PROT_CFG_TX_OP_ALLOW_GF20         # noqa: F405
PROT_CFG_TX_OP_ALLOW_GF40 = CCK_PROT_CFG_TX_OP_ALLOW_GF40         # noqa: F405
PROT_CFG_RTS_TH_EN = CCK_PROT_CFG_RTS_TH_EN                       # noqa: F405

# Eight contiguous 4-bit fields per word: HT/LG fallback MCS and TX_PWR_CFG rates.
_NIBBLES = tuple(0x0000000F << (4 * n) for n in range(8))
_TX_PWR_CFG_RATE = (TX_PWR_CFG_0_1MBS, TX_PWR_CFG_0_2MBS, TX_PWR_CFG_0_55MBS,
                    TX_PWR_CFG_0_11MBS, TX_PWR_CFG_0_6MBS, TX_PWR_CFG_0_9MBS,
                    TX_PWR_CFG_0_12MBS, TX_PWR_CFG_0_18MBS)
_EEPROM_TXPOWER_BYRATE_RATE = (EEPROM_TXPOWER_BYRATE_RATE0, EEPROM_TXPOWER_BYRATE_RATE1,
                               EEPROM_TXPOWER_BYRATE_RATE2, EEPROM_TXPOWER_BYRATE_RATE3)

_HW_BEACON_BASE = (HW_BEACON_BASE0, HW_BEACON_BASE1, HW_BEACON_BASE2, HW_BEACON_BASE3,
                   HW_BEACON_BASE4, HW_BEACON_BASE5, HW_BEACON_BASE6, HW_BEACON_BASE7)


def hw_beacon_base(index: int) -> int:
    return _HW_BEACON_BASE[index]


def shared_key_mode_entry(idx: int) -> int:
    return SHARED_KEY_MODE_BASE + idx * 4


def mac_wcid_entry(idx: int) -> int:
    return MAC_WCID_BASE + idx * 8


def mac_iveiv_entry(idx: int) -> int:
    return MAC_IVEIV_TABLE_BASE + idx * 8


def mac_wcid_attr_entry(idx: int) -> int:
    return MAC_WCID_ATTRIBUTE_BASE + idx * 4


@dataclass(frozen=True)
class ChipInfo:
    """MAC_CSR0 chip id + revision, with the kernel's ``rt2x00_rt*`` predicates."""

    rt: int
    rev: int

    def is_rt(self, rt: int) -> bool:
        return self.rt == rt

    def rt_rev(self, rt: int, rev: int) -> bool:
        return self.rt == rt and self.rev == rev

    def rt_rev_lt(self, rt: int, rev: int) -> bool:
        return self.rt == rt and self.rev < rev

    def rt_rev_gte(self, rt: int, rev: int) -> bool:
        return self.rt == rt and self.rev >= rev


def _shift(mask: int) -> int:
    return (mask & -mask).bit_length() - 1


def set_field(reg: int, mask: int, value: int) -> int:
    """``rt2x00_set_field32``: replace the ``mask`` bits of ``reg`` with ``value``."""
    shift = _shift(mask)
    return ((reg & ~mask) | ((value << shift) & mask)) & 0xFFFFFFFF


def get_field(reg: int, mask: int) -> int:
    """``rt2x00_get_field32``: the ``mask`` bits of ``reg``, shifted down."""
    return (reg & mask) >> _shift(mask)
