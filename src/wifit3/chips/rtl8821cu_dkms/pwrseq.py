"""RTL8821CU HALMAC power-sequence runtime + the 8821c transition tables.

The HALMAC power state machine moves the chip through CARDDIS -> CARDEMU -> ACT for
power-on (``card_en_flow``) and the reverse for power-off (``card_dis_flow``). Each
transition is a table of ``halmac_wlan_pwr_cfg`` rows; ``pwr_seq_parser_88xx`` walks the
flow's tables and ``pwr_sub_seq_parser_88xx`` runs each row whose interface- and cut-mask
match this card. WRITE is a read-modify-write; POLLING reads until the masked value
matches; DELAY and READ touch no register; END terminates a table.

The four 8821c tables are transcribed 1:1 from the vendor source (SDIO/PCI rows kept
verbatim — the interface filter drops them for USB, but a verbatim copy is the safest
port). These differ from the 8822b tables (no 0xFF0A/0xFF0B/0x0012 LDO rows, different
PCI block, no cut-C 0x10A8 rows, the ACT table ends at 0x007C) — which is exactly why
this is a separate self-contained port, not a reuse.

Ported from:
  [SRC] hal/halmac/halmac_88xx/halmac_8821c/halmac_pwr_seq_8821c.c:20-349  (the tables/flows)
  [SRC] hal/halmac/halmac_pwr_seq_cmd.h:21-96                              (cmd/base/intf/cut enums + struct)
"""
from __future__ import annotations

import time

from .chipid import (HALMAC_CHIP_VER_A_CUT, HALMAC_CHIP_VER_B_CUT, HALMAC_CHIP_VER_C_CUT,
                     HALMAC_CHIP_VER_D_CUT, HALMAC_CHIP_VER_E_CUT, HALMAC_CHIP_VER_F_CUT,
                     HALMAC_CHIP_VER_TEST)

# command codes [SRC] halmac_pwr_seq_cmd.h:30-56
_CMD_READ = 0x00
_CMD_WRITE = 0x01
_CMD_POLLING = 0x02
_CMD_DELAY = 0x03
_CMD_END = 0x04

# base address block [SRC] :61-64 — the USB filter drops every SDIO row, so only
# ADDR_MAC ever executes here.
_ADDR_MAC = 0x00
_ADDR_USB = 0x01
_ADDR_PCIE = 0x02
_ADDR_SDIO = 0x03

# interface masks [SRC] :67-70
_S = 1 << 0          # SDIO
_U = 1 << 1          # USB
_P = 1 << 2          # PCI
_A = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3)   # ALL

# cut masks [SRC] :73-81 — every 8821c card_en/dis row is CUT_ALL.
HALMAC_PWR_CUT_TESTCHIP_MSK = 1 << 0
HALMAC_PWR_CUT_A_MSK = 1 << 1
HALMAC_PWR_CUT_B_MSK = 1 << 2
HALMAC_PWR_CUT_C_MSK = 1 << 3
HALMAC_PWR_CUT_D_MSK = 1 << 4
HALMAC_PWR_CUT_E_MSK = 1 << 5
HALMAC_PWR_CUT_F_MSK = 1 << 6
_CUT_ALL = 0xFF

# delay unit [SRC] :83-86
_DELAY_US = 0
_DELAY_MS = 1

INTF_USB = _U
POLLING_CNT = 20000  # HALMAC_PWR_POLLING_CNT [SRC] :21; replay matches on read #1

# mac_pwr_switch register map [SRC] halmac_reg2.h
REG_RPWM = 0xFE58               # bare 0xFE58 in source (LOCAL section >= 0xFE00 -> no 0x4E0 mirror)
REG_MCUFW_CTRL = 0x0080         # [SRC] halmac_reg2.h:497
REG_CR = 0x0100                 # [SRC] halmac_reg2.h:818
REG_SYS_STATUS1 = 0x00F4        # [SRC] halmac_reg2.h:815
REG_SW_MDIO = 0x10C0            # [SRC] halmac_reg2.h:6286
_MCUFW_FW_PRESENT = 0xC078      # [SRC] halmac_usb_8821c.c:47 — FW still resident marker
_CR_POWER_OFF = 0xEA            # [SRC] halmac_usb_8821c.c:54 — REG_CR sentinel for MAC-off


def _b(*bits: int) -> int:
    """BIT(a) | BIT(b) | ... — readability shim matching the source's BIT() rows."""
    m = 0
    for n in bits:
        m |= 1 << n
    return m


# Each row: (offset, cut_msk, intf_msk, base, cmd, msk, value)
# [SRC] halmac_pwr_seq_8821c.c:20-57 — transcribed verbatim.
_TRANS_CARDDIS_TO_CARDEMU = [
    (0x0086, _CUT_ALL, _S, _ADDR_SDIO, _CMD_WRITE, _b(0), 0),
    (0x0086, _CUT_ALL, _S, _ADDR_SDIO, _CMD_POLLING, _b(1), _b(1)),
    (0x004A, _CUT_ALL, _U, _ADDR_MAC, _CMD_WRITE, _b(0), 0),
    (0x0005, _CUT_ALL, _A, _ADDR_MAC, _CMD_WRITE, _b(3, 4, 7), 0),
    (0x0300, _CUT_ALL, _P, _ADDR_MAC, _CMD_WRITE, 0xFF, 0),
    (0x0301, _CUT_ALL, _P, _ADDR_MAC, _CMD_WRITE, 0xFF, 0),
    (0xFFFF, _CUT_ALL, _A, 0, _CMD_END, 0, 0),
]

# [SRC] halmac_pwr_seq_8821c.c:59-162 — transcribed verbatim.
_TRANS_CARDEMU_TO_ACT = [
    (0x0020, _CUT_ALL, _U | _S, _ADDR_MAC, _CMD_WRITE, _b(0), _b(0)),
    (0x0001, _CUT_ALL, _U | _S, _ADDR_MAC, _CMD_DELAY, 1, _DELAY_MS),
    (0x0000, _CUT_ALL, _U | _S, _ADDR_MAC, _CMD_WRITE, _b(5), 0),
    (0x0005, _CUT_ALL, _A, _ADDR_MAC, _CMD_WRITE, _b(4, 3, 2), 0),
    (0x0075, _CUT_ALL, _P, _ADDR_MAC, _CMD_WRITE, _b(0), _b(0)),
    (0x0006, _CUT_ALL, _A, _ADDR_MAC, _CMD_POLLING, _b(1), _b(1)),
    (0x0075, _CUT_ALL, _P, _ADDR_MAC, _CMD_WRITE, _b(0), 0),
    (0x0006, _CUT_ALL, _A, _ADDR_MAC, _CMD_WRITE, _b(0), _b(0)),
    (0x0005, _CUT_ALL, _A, _ADDR_MAC, _CMD_WRITE, _b(7), 0),
    (0x0005, _CUT_ALL, _A, _ADDR_MAC, _CMD_WRITE, _b(4, 3), 0),
    (0x10C3, _CUT_ALL, _U, _ADDR_MAC, _CMD_WRITE, _b(0), _b(0)),
    (0x0005, _CUT_ALL, _A, _ADDR_MAC, _CMD_WRITE, _b(0), _b(0)),
    (0x0005, _CUT_ALL, _A, _ADDR_MAC, _CMD_POLLING, _b(0), 0),
    (0x0020, _CUT_ALL, _A, _ADDR_MAC, _CMD_WRITE, _b(3), _b(3)),
    (0x0074, _CUT_ALL, _P, _ADDR_MAC, _CMD_WRITE, _b(5), _b(5)),
    (0x0022, _CUT_ALL, _P, _ADDR_MAC, _CMD_WRITE, _b(1), 0),
    (0x0062, _CUT_ALL, _P, _ADDR_MAC, _CMD_WRITE, _b(7, 6, 5), _b(7, 6, 5)),
    (0x0061, _CUT_ALL, _P, _ADDR_MAC, _CMD_WRITE, _b(7, 6, 5), 0),
    (0x007C, _CUT_ALL, _A, _ADDR_MAC, _CMD_WRITE, _b(1), 0),
    (0xFFFF, _CUT_ALL, _A, 0, _CMD_END, 0, 0),
]

# [SRC] halmac_pwr_seq_8821c.c:164-221 — transcribed verbatim.
_TRANS_ACT_TO_CARDEMU = [
    (0x0093, _CUT_ALL, _A, _ADDR_MAC, _CMD_WRITE, 0xFF, 0xC4),
    (0x001F, _CUT_ALL, _A, _ADDR_MAC, _CMD_WRITE, 0xFF, 0),
    (0x0049, _CUT_ALL, _A, _ADDR_MAC, _CMD_WRITE, _b(1), 0),
    (0x0006, _CUT_ALL, _A, _ADDR_MAC, _CMD_WRITE, _b(0), _b(0)),
    (0x0002, _CUT_ALL, _A, _ADDR_MAC, _CMD_WRITE, _b(1), 0),
    (0x10C3, _CUT_ALL, _U, _ADDR_MAC, _CMD_WRITE, _b(0), 0),
    (0x0005, _CUT_ALL, _A, _ADDR_MAC, _CMD_WRITE, _b(1), _b(1)),
    (0x0005, _CUT_ALL, _A, _ADDR_MAC, _CMD_POLLING, _b(1), 0),
    (0x0020, _CUT_ALL, _A, _ADDR_MAC, _CMD_WRITE, _b(3), 0),
    (0x0000, _CUT_ALL, _U | _S, _ADDR_MAC, _CMD_WRITE, _b(5), _b(5)),
    (0xFFFF, _CUT_ALL, _A, 0, _CMD_END, 0, 0),
]

# [SRC] halmac_pwr_seq_8821c.c:223-335 — transcribed verbatim.
_TRANS_CARDEMU_TO_CARDDIS = [
    (0x0007, _CUT_ALL, _U | _S, _ADDR_MAC, _CMD_WRITE, 0xFF, 0x20),
    (0x0067, _CUT_ALL, _A, _ADDR_MAC, _CMD_WRITE, _b(5), 0),
    (0x0005, _CUT_ALL, _P, _ADDR_MAC, _CMD_WRITE, _b(2), _b(2)),
    (0x004A, _CUT_ALL, _U, _ADDR_MAC, _CMD_WRITE, _b(0), 0),
    (0x0067, _CUT_ALL, _S, _ADDR_MAC, _CMD_WRITE, _b(5), 0),
    (0x0067, _CUT_ALL, _S, _ADDR_MAC, _CMD_WRITE, _b(4), 0),
    (0x004F, _CUT_ALL, _S, _ADDR_MAC, _CMD_WRITE, _b(0), 0),
    (0x0067, _CUT_ALL, _S, _ADDR_MAC, _CMD_WRITE, _b(1), 0),
    (0x0046, _CUT_ALL, _S, _ADDR_MAC, _CMD_WRITE, _b(6), _b(6)),
    (0x0067, _CUT_ALL, _S, _ADDR_MAC, _CMD_WRITE, _b(2), 0),
    (0x0046, _CUT_ALL, _S, _ADDR_MAC, _CMD_WRITE, _b(7), _b(7)),
    (0x0062, _CUT_ALL, _S, _ADDR_MAC, _CMD_WRITE, _b(4), _b(4)),
    (0x0081, _CUT_ALL, _A, _ADDR_MAC, _CMD_WRITE, _b(7, 6), 0),
    (0x0005, _CUT_ALL, _U | _S, _ADDR_MAC, _CMD_WRITE, _b(3, 4), _b(3)),
    (0x0086, _CUT_ALL, _S, _ADDR_SDIO, _CMD_WRITE, _b(0), _b(0)),
    (0x0086, _CUT_ALL, _S, _ADDR_SDIO, _CMD_POLLING, _b(1), 0),
    (0x0090, _CUT_ALL, _U | _P, _ADDR_MAC, _CMD_WRITE, _b(1), 0),
    (0x0044, _CUT_ALL, _S, _ADDR_SDIO, _CMD_WRITE, 0xFF, 0),
    (0x0040, _CUT_ALL, _S, _ADDR_SDIO, _CMD_WRITE, 0xFF, 0x90),
    (0x0041, _CUT_ALL, _S, _ADDR_SDIO, _CMD_WRITE, 0xFF, 0x00),
    (0x0042, _CUT_ALL, _S, _ADDR_SDIO, _CMD_WRITE, 0xFF, 0x04),
    (0xFFFF, _CUT_ALL, _A, 0, _CMD_END, 0, 0),
]

# Card enable / disable flows [SRC] halmac_pwr_seq_8821c.c:338-349.
CARD_EN_FLOW = [_TRANS_CARDDIS_TO_CARDEMU, _TRANS_CARDEMU_TO_ACT]
CARD_DIS_FLOW = [_TRANS_ACT_TO_CARDEMU, _TRANS_CARDEMU_TO_CARDDIS]


def _run_table(t, table, cut, intf) -> None:
    """pwr_sub_seq_parser_88xx [SRC] halmac_common_88xx.c:3051."""
    for offset, cut_msk, intf_msk, base, cmd, msk, value in table:
        if not ((intf_msk & intf) and (cut_msk & cut)):
            continue
        if cmd == _CMD_END:
            return
        if base == _ADDR_SDIO:
            # SDIO-local rows are filtered out for USB; reaching one means a bad port.
            raise NotImplementedError("RTL8821CU: SDIO-base pwr-seq row on a USB device")
        if cmd == _CMD_WRITE:
            v = t.read8(offset)
            v = (v & ~msk) | (value & msk)
            t.write8(offset, v & 0xFF)
        elif cmd == _CMD_POLLING:
            for _ in range(POLLING_CNT):
                if (t.read8(offset) & msk) == (value & msk):
                    break
            else:
                raise RuntimeError(f"RTL8821CU: pwr-seq polling 0x{offset:04x} timed out")
        elif cmd == _CMD_DELAY:
            # Real hardware settle, NOT a no-op. A pwr-seq DELAY emits no register op, so it is
            # invisible in the pcap and an earlier port stripped it to match the replay — but the
            # card-enable flow's 1 ms DELAY is the LDO power-rail settle after 0x20[0]=1. Skipping
            # it makes power-on a coin toss: identical register writes, ~random RX-dead, fresh plug
            # included, byte-gate still green. duration=offset, unit=value. [SRC] halmac_common_88xx.c:3078.
            time.sleep(offset * (1e-6 if value == _DELAY_US else 1e-3))
        elif cmd == _CMD_READ:
            pass            # READ: no-op (touches no register)
        else:
            raise ValueError(f"RTL8821CU: bad pwr-seq cmd {cmd}")


def run_pwr_seq(t, flow, chip_ver: int, intf: int = _U) -> None:
    """pwr_seq_parser_88xx [SRC] halmac_common_88xx.c:2980 — map chip_ver to its cut mask
    (:2989-3013), then walk a flow's tables."""
    if chip_ver == HALMAC_CHIP_VER_A_CUT:
        cut = HALMAC_PWR_CUT_A_MSK
    elif chip_ver == HALMAC_CHIP_VER_B_CUT:
        cut = HALMAC_PWR_CUT_B_MSK
    elif chip_ver == HALMAC_CHIP_VER_C_CUT:
        cut = HALMAC_PWR_CUT_C_MSK
    elif chip_ver == HALMAC_CHIP_VER_D_CUT:
        cut = HALMAC_PWR_CUT_D_MSK
    elif chip_ver == HALMAC_CHIP_VER_E_CUT:
        cut = HALMAC_PWR_CUT_E_MSK
    elif chip_ver == HALMAC_CHIP_VER_F_CUT:
        cut = HALMAC_PWR_CUT_F_MSK
    elif chip_ver == HALMAC_CHIP_VER_TEST:
        cut = HALMAC_PWR_CUT_TESTCHIP_MSK
    else:
        raise RuntimeError(f"RTL8821CU: pwr_seq_parser: chip info!! (chip_ver {chip_ver})")
    for table in flow:
        _run_table(t, table, cut, intf)


def mac_pwr_switch(t, chip_ver: int, power_on: bool = True) -> None:
    """mac_pwr_switch_usb_8821c: sample the current MAC power state, then run the
    card-enable (or -disable) flow only if a switch is actually needed.
    [SRC] halmac_usb_8821c.c:31 (USB path).

    The state read is REG_CR==0xEA, else REG_SYS_STATUS1+1 BIT0 (set => off). On a cold
    boot the chip is off, so the enable flow runs; its tail clears that status bit and
    re-reads SW_MDIO+3 (a vendor "read twice" quirk whose body is a no-op).
    """
    rpwm = t.read8(REG_RPWM)
    if t.read16(REG_MCUFW_CTRL) == _MCUFW_FW_PRESENT:
        t.write8(REG_RPWM, (rpwm ^ 0x80) & 0x80)        # leave 32K: toggle RPWM bit7

    if t.read8(REG_CR) == _CR_POWER_OFF:
        powered = False
    else:
        powered = (t.read8(REG_SYS_STATUS1 + 1) & (1 << 0)) == 0

    if power_on and powered:
        return                                          # HALMAC_RET_PWR_UNCHANGE
    if not power_on:
        run_pwr_seq(t, CARD_DIS_FLOW, chip_ver)
        return

    run_pwr_seq(t, CARD_EN_FLOW, chip_ver)
    t.write8(REG_SYS_STATUS1 + 1, t.read8(REG_SYS_STATUS1 + 1) & ~(1 << 0))
    t.read8(REG_SW_MDIO + 3)
