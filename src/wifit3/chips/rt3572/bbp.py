"""BBP (baseband processor) indirect register access + RT3572 init.

The BBP isn't memory-mapped — it's accessed through the BBP_CSR_CFG
register at 0x101C using a busy/owner protocol:

  Write:
    BBP_CSR_CFG = VALUE | (REGNUM << 8) | BUSY | RW_MODE  (READ_CONTROL=0)
  Read:
    BBP_CSR_CFG = (REGNUM << 8) | BUSY | RW_MODE | READ_CONTROL
    (poll BUSY clears, then read VALUE field)

Both ports are 1-byte payloads.

[SRC] rt2800lib.c:53-54 (WAIT_FOR_BBP macro),
      rt2800lib.c:83-140 (rt2800_bbp_write / rt2800_bbp_read),
      rt2800lib.c:6764-6799 (rt2800_init_bbp_3572).
"""
from __future__ import annotations

import logging
import time

from .constants import (
    BBP27_RX_CHAIN_SEL,
    BBP_CSR_CFG,
    BBP_CSR_CFG_BBP_RW_MODE,
    BBP_CSR_CFG_BUSY,
    BBP_CSR_CFG_READ_CONTROL,
    BBP_CSR_CFG_REGNUM,
    BBP_CSR_CFG_VALUE,
    H2M_BBP_AGENT,
    H2M_INT_SRC,
    H2M_MAILBOX_CSR,
    MCU_BOOT_SIGNAL,
    REGISTER_BUSY_COUNT,
    REGISTER_USB_BUSY_COUNT,
    RT_RT3572,
)
from .eeprom import (
    EEPROM_BBP_REG_ID,
    EEPROM_BBP_SIZE,
    EEPROM_BBP_VALUE,
    EEPROM_OFFSET_BBP_START,
    EepromValues,
)
from .transport import RT3572Transport

logger = logging.getLogger(__name__)


# ----------------------------------------------------------------------
# BBP busy-wait helper (rt2800_regbusy_read on BBP_CSR_CFG.BUSY).
# ----------------------------------------------------------------------
def _wait_for_bbp(t: RT3572Transport) -> int:
    """Poll BBP_CSR_CFG until BUSY clears.  Returns the final register
    value (caller may read VALUE field from it).  Returns 0xFFFFFFFF on
    timeout — matches the kernel "we couldn't get the BBP" pattern."""
    for _ in range(REGISTER_USB_BUSY_COUNT):
        reg = t.read32_lock(BBP_CSR_CFG)
        if not (reg & BBP_CSR_CFG_BUSY):
            return reg
    logger.error("Indirect register access failed: offset=0x%.08x, value=0x%.08x", BBP_CSR_CFG, reg)
    return 0xFFFFFFFF


def bbp_write(t: RT3572Transport, word: int, value: int) -> None:
    """Write a single BBP register.  Mirrors rt2800_bbp_write."""
    with t.csr_mutex:
        reg = _wait_for_bbp(t)
        if reg == 0xFFFFFFFF:
            return                       # kernel just swallows the write
        reg = 0
        reg |= value & BBP_CSR_CFG_VALUE
        reg |= (word << 8) & BBP_CSR_CFG_REGNUM
        reg |= BBP_CSR_CFG_BUSY
        reg |= BBP_CSR_CFG_BBP_RW_MODE
        # READ_CONTROL stays 0 for writes.
        t.write32_lock(BBP_CSR_CFG, reg)


def bbp_read(t: RT3572Transport, word: int) -> int:
    """Read a single BBP register.  Mirrors rt2800_bbp_read.  Returns
    0xFF on timeout (kernel convention)."""
    with t.csr_mutex:
        reg = _wait_for_bbp(t)
        if reg == 0xFFFFFFFF:
            return 0xFF
        reg = 0
        reg |= (word << 8) & BBP_CSR_CFG_REGNUM
        reg |= BBP_CSR_CFG_BUSY
        reg |= BBP_CSR_CFG_READ_CONTROL
        reg |= BBP_CSR_CFG_BBP_RW_MODE
        t.write32_lock(BBP_CSR_CFG, reg)

        reg = _wait_for_bbp(t)
        if reg == 0xFFFFFFFF:
            return 0xFF
        return reg & BBP_CSR_CFG_VALUE


# ----------------------------------------------------------------------
# rt2800_disable_unused_dac_adc — the kernel reads EEPROM_NIC_CONF0 and gates
# each power-down on the validated NIC_CONF0 path field == 1.
#
# [SRC] rt2800lib.c:6434-6446
# ----------------------------------------------------------------------
def disable_unused_dac_adc(
    t: RT3572Transport, *, txpath: int, rxpath: int
) -> None:
    value = bbp_read(t, 138)
    if txpath == 1:
        value |= 0x20       # BBP138_TX_DAC1 — power DOWN unused DAC1
    if rxpath == 1:
        value &= ~0x02      # BBP138_RX_ADC1 — power UP ADC1 (clear = active)
    bbp_write(t, 138, value & 0xFF)


# ----------------------------------------------------------------------
# rt2800_bbp_write_with_rx_chain — fan-out a BBP write across each
# active RX path. The kernel writes BBP27.RX_CHAIN_SEL to switch which
# chain's BBP register is exposed, then writes the target word. Used
# by config_channel_rf3052 for the AGC init (BBP66).
#
# [SRC] rt2800lib.c:4011-4024
# ----------------------------------------------------------------------
def bbp_write_with_rx_chain(
    t: RT3572Transport, word: int, value: int, *, rx_chain_num: int
) -> None:
    for chain in range(rx_chain_num):
        reg = bbp_read(t, 27)
        reg = (reg & ~BBP27_RX_CHAIN_SEL) | ((chain << 5) & BBP27_RX_CHAIN_SEL)
        bbp_write(t, 27, reg & 0xFF)
        bbp_write(t, word, value & 0xFF)


# ----------------------------------------------------------------------
# wait_bbp_rf_ready + wait_bbp_ready — kernel preludes that MUST run
# between init_registers and init_bbp/init_rfcsr.
#
# [SRC] rt2800lib.c:2225-2241 (wait_bbp_rf_ready)
#       rt2800lib.c:2243-2266 (wait_bbp_ready)
#       rt2800lib.c:10797-10827 (rt2800_enable_radio orchestration)
# ----------------------------------------------------------------------
MAC_STATUS_CFG = 0x1200
MAC_STATUS_CFG_BBP_RF_BUSY = 0x00000003   # bits 0+1


def wait_bbp_rf_ready(t: RT3572Transport) -> bool:
    """Poll MAC_STATUS_CFG until BBP_RF_BUSY (bits 0-1) clears.
    Returns True on success."""
    for _ in range(REGISTER_BUSY_COUNT):
        reg = t.read32(MAC_STATUS_CFG)
        if not (reg & MAC_STATUS_CFG_BBP_RF_BUSY):
            return True
    logger.warning("MAC_STATUS_CFG.BBP_RF_BUSY never cleared")
    return False


def wait_bbp_ready(t: RT3572Transport) -> bool:
    """Reactivate BBP after FW load, then poll BBP[0] until it has a
    real value (not 0x00 or 0xff).  Mirrors the kernel comment
    "BBP was enabled after firmware was loaded, but we need to
    reactivate it now."
    """
    t.write32(H2M_BBP_AGENT, 0)
    t.write32(H2M_MAILBOX_CSR, 0)
    time.sleep(0.001)
    for _ in range(REGISTER_BUSY_COUNT):
        v = bbp_read(t, 0)
        if v not in (0x00, 0xFF):
            return True
    logger.warning("BBP[0] never returned a valid value")
    return False


def prepare_bbp(t: RT3572Transport) -> None:
    """Bring the BBP up between init_registers and init_bbp.

    Order from rt2800_enable_radio (rt2800lib.c:10797-10827):
      1. wait_bbp_rf_ready (MAC_STATUS_CFG.BBP_RF_BUSY clears)
      2. H2M_BBP_AGENT = 0, H2M_MAILBOX_CSR = 0, H2M_INT_SRC = 0
      3. mcu_request(MCU_BOOT_SIGNAL, 0, 0, 0)
      4. msleep(1)
      5. wait_bbp_ready (re-arm H2M + poll BBP[0])
    """
    from .firmware import mcu_request
    if not wait_bbp_rf_ready(t):
        raise IOError("BBP/RF still busy — chip wedged")
    t.write32(H2M_BBP_AGENT, 0)
    t.write32(H2M_MAILBOX_CSR, 0)
    t.write32(H2M_INT_SRC, 0)
    mcu_request(t, MCU_BOOT_SIGNAL, token=0, arg0=0, arg1=0)
    time.sleep(0.001)
    if not wait_bbp_ready(t):
        raise IOError("BBP[0] never came up — MCU_BOOT_SIGNAL may have failed")


# ----------------------------------------------------------------------
# rt2800_init_bbp_3572 — ~18 BBP writes for the RT3572 baseband, then
# disable_unused_dac_adc with the EEPROM path counts.
#
# [SRC] rt2800lib.c:6764-6799
# ----------------------------------------------------------------------
def init_bbp_3572(
    t: RT3572Transport, *, txpath: int = 2, rxpath: int = 2
) -> None:
    bbp_write(t, 31, 0x08)

    bbp_write(t, 65, 0x2c)
    bbp_write(t, 66, 0x38)

    bbp_write(t, 69, 0x12)
    bbp_write(t, 73, 0x10)

    bbp_write(t, 70, 0x0a)

    bbp_write(t, 79, 0x13)
    bbp_write(t, 80, 0x05)
    bbp_write(t, 81, 0x33)

    bbp_write(t, 82, 0x62)

    bbp_write(t, 83, 0x6a)

    bbp_write(t, 84, 0x99)

    bbp_write(t, 86, 0x00)

    bbp_write(t, 91, 0x04)

    bbp_write(t, 92, 0x00)

    bbp_write(t, 103, 0xC0)

    bbp_write(t, 105, 0x05)

    bbp_write(t, 106, 0x35)

    disable_unused_dac_adc(t, txpath=txpath, rxpath=rxpath)


def init_bbp(
    t: RT3572Transport,
    silicon_id: int,
    ev: EepromValues,
    *,
    txpath: int,
    rxpath: int,
) -> None:
    """rt2800_init_bbp (rt2800lib.c:7247-7309); RT3572 is the case this port runs."""
    if silicon_id == RT_RT3572:
        init_bbp_3572(t, txpath=txpath, rxpath=rxpath)

    for i in range(EEPROM_BBP_SIZE):
        eeprom = ev.word(EEPROM_OFFSET_BBP_START + i)

        if eeprom != 0xFFFF and eeprom != 0x0000:
            reg_id = (eeprom & EEPROM_BBP_REG_ID) >> 8
            value = eeprom & EEPROM_BBP_VALUE
            bbp_write(t, reg_id, value)
