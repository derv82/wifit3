"""RTL8821A power sequences (include/Hal8821APwrSeq.h, flows as hal/rtl8812a/Hal8821APwrSeq.c) and
HalPwrSeqCmdParsing (hal/HalPwrSeqCmd.c)."""
from __future__ import annotations

import logging
import time

logger = logging.getLogger(__name__)

# Command codes [SRC] include/HalPwrSeqCmd.h:23-50
PWR_CMD_READ = 0x00
PWR_CMD_WRITE = 0x01
PWR_CMD_POLLING = 0x02
PWR_CMD_DELAY = 0x03
PWR_CMD_END = 0x04

# Base address selectors [SRC] :59-62
PWR_BASEADDR_MAC = 0x00
PWR_BASEADDR_SDIO = 0x03

# Interface / fab / cut masks [SRC] :67-90
PWR_INTF_SDIO_MSK = 0x01
PWR_INTF_USB_MSK = 0x02
PWR_INTF_PCI_MSK = 0x04
PWR_INTF_ALL_MSK = 0x0F
PWR_FAB_ALL_MSK = 0x0F
PWR_CUT_TESTCHIP_MSK = 0x01
PWR_CUT_A_MSK = 0x02
PWR_CUT_ALL_MSK = 0xFF

# Delay units [SRC] :93-96
PWRSEQ_DELAY_US = 0
PWRSEQ_DELAY_MS = 1

# maxPollingCnt [SRC] HalPwrSeqCmd.c:58
POLL_MAX = 5000

# Bit shorthands matching the header's BIT0.. literals.
_B = [1 << n for n in range(8)]
B0, B1, B2, B3, B4, B5, B6, B7 = _B

_MAC = PWR_BASEADDR_MAC
_SDIO = PWR_BASEADDR_SDIO
_ALL = PWR_INTF_ALL_MSK
_USB = PWR_INTF_USB_MSK
_USB_SDIO = PWR_INTF_USB_MSK | PWR_INTF_SDIO_MSK
_PCI = PWR_INTF_PCI_MSK
_SDIOI = PWR_INTF_SDIO_MSK
_CA = PWR_CUT_ALL_MSK
_FA = PWR_FAB_ALL_MSK

# [SRC] include/Hal8821APwrSeq.h:126-135
RTL8821A_TRANS_CARDDIS_TO_CARDEMU = [
    (0x0005, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, B3 | B7, 0),
    (0x0086, _CA, _FA, _SDIOI, _SDIO, PWR_CMD_WRITE, B0, 0),
    (0x0086, _CA, _FA, _SDIOI, _SDIO, PWR_CMD_POLLING, B1, B1),
    (0x004A, _CA, _FA, _USB, _MAC, PWR_CMD_WRITE, B0, 0),
    (0x0005, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, B3 | B4, 0),
    (0x0023, _CA, _FA, _SDIOI, _MAC, PWR_CMD_WRITE, B4, 0),
    (0x0301, _CA, _FA, _PCI, _MAC, PWR_CMD_WRITE, 0xFF, 0),
]

# [SRC] include/Hal8821APwrSeq.h:53-79
RTL8821A_TRANS_CARDEMU_TO_ACT = [
    (0x0020, _CA, _FA, _USB_SDIO, _MAC, PWR_CMD_WRITE, B0, B0),
    (0x0067, _CA, _FA, _USB_SDIO, _MAC, PWR_CMD_WRITE, B4, 0),
    (0x0001, _CA, _FA, _USB_SDIO, _MAC, PWR_CMD_DELAY, 1, PWRSEQ_DELAY_MS),
    (0x0000, _CA, _FA, _USB_SDIO, _MAC, PWR_CMD_WRITE, B5, 0),
    (0x0005, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, B4 | B3 | B2, 0),
    (0x0075, _CA, _FA, _PCI, _MAC, PWR_CMD_WRITE, B0, B0),
    (0x0006, _CA, _FA, _ALL, _MAC, PWR_CMD_POLLING, B1, B1),
    (0x0075, _CA, _FA, _PCI, _MAC, PWR_CMD_WRITE, B0, 0),
    (0x0006, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, B0, B0),
    (0x0005, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, B7, 0),
    (0x0005, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, B4 | B3, 0),
    (0x0005, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, B0, B0),
    (0x0005, _CA, _FA, _ALL, _MAC, PWR_CMD_POLLING, B0, 0),
    (0x004F, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, B0, B0),
    (0x0067, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, B5 | B4, B5 | B4),
    (0x0025, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, B6, 0),
    (0x0049, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, B1, B1),
    (0x0063, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, B1, B1),
    (0x0062, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, B1, 0),
    (0x0058, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, B0, B0),
    (0x005A, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, B1, B1),
    (0x007A, PWR_CUT_TESTCHIP_MSK, _FA, _ALL, _MAC, PWR_CMD_WRITE, 0xFF, 0x3A),
    (0x002E, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, 0xFF, 0x82),
    (0x0010, PWR_CUT_A_MSK, _FA, _ALL, _MAC, PWR_CMD_WRITE, B6, B6),
]

# [SRC] include/Hal8821APwrSeq.h:85-92
RTL8821A_TRANS_ACT_TO_CARDEMU = [
    (0x001F, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, 0xFF, 0),
    (0x004F, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, B0, 0),
    (0x0049, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, B1, 0),
    (0x0006, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, B0, B0),
    (0x0005, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, B1, B1),
    (0x0005, _CA, _FA, _ALL, _MAC, PWR_CMD_POLLING, B1, 0),
    (0x0000, _CA, _FA, _USB_SDIO, _MAC, PWR_CMD_WRITE, B5, B5),
    (0x0020, _CA, _FA, _USB_SDIO, _MAC, PWR_CMD_WRITE, B0, 0),
]

# [SRC] include/Hal8821APwrSeq.h:118-124
RTL8821A_TRANS_CARDEMU_TO_CARDDIS = [
    (0x0007, _CA, _FA, _SDIOI, _MAC, PWR_CMD_WRITE, 0xFF, 0x20),
    (0x0005, _CA, _FA, _USB_SDIO, _MAC, PWR_CMD_WRITE, B3 | B4, B3),
    (0x0005, _CA, _FA, _PCI, _MAC, PWR_CMD_WRITE, B2, B2),
    (0x004A, _CA, _FA, _USB, _MAC, PWR_CMD_WRITE, B0, 1),
    (0x0023, _CA, _FA, _SDIOI, _MAC, PWR_CMD_WRITE, B4, B4),
    (0x0086, _CA, _FA, _SDIOI, _SDIO, PWR_CMD_WRITE, B0, B0),
    (0x0086, _CA, _FA, _SDIOI, _SDIO, PWR_CMD_POLLING, B1, 0),
]

# [SRC] include/Hal8821APwrSeq.h:151-166
RTL8821A_TRANS_ACT_TO_LPS = [
    (0x0301, _CA, _FA, _PCI, _MAC, PWR_CMD_WRITE, 0xFF, 0xFF),
    (0x0522, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, 0xFF, 0xFF),
    (0x05F8, _CA, _FA, _ALL, _MAC, PWR_CMD_POLLING, 0xFF, 0),
    (0x05F9, _CA, _FA, _ALL, _MAC, PWR_CMD_POLLING, 0xFF, 0),
    (0x05FA, _CA, _FA, _ALL, _MAC, PWR_CMD_POLLING, 0xFF, 0),
    (0x05FB, _CA, _FA, _ALL, _MAC, PWR_CMD_POLLING, 0xFF, 0),
    (0x0002, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, B0, 0),
    (0x0002, _CA, _FA, _ALL, _MAC, PWR_CMD_DELAY, 0, PWRSEQ_DELAY_US),
    (0x0002, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, B1, 0),
    (0x0100, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, 0xFF, 0x03),
    (0x0101, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, B1, 0),
    (0x0093, _CA, _FA, _SDIOI, _MAC, PWR_CMD_WRITE, 0xFF, 0x00),
    (0x0553, _CA, _FA, _ALL, _MAC, PWR_CMD_WRITE, B5, B5),
]

# Flows [SRC] hal/rtl8812a/Hal8821APwrSeq.c:38-49
# TODO(8812au): the 8812 path runs Rtl8812_NIC_ENABLE_FLOW with PWR_CUT_ALL.
CARD_ENABLE_FLOW = RTL8821A_TRANS_CARDDIS_TO_CARDEMU + RTL8821A_TRANS_CARDEMU_TO_ACT
CARD_DISABLE_FLOW = RTL8821A_TRANS_ACT_TO_CARDEMU + RTL8821A_TRANS_CARDEMU_TO_CARDDIS
LPS_ENTER_FLOW = RTL8821A_TRANS_ACT_TO_LPS  # rtl8821A_enter_lps_flow, Hal8821APwrSeq.c:75-79


def hal_pwr_seq_cmd_parsing(t, cut, fab, intf, flow, delay=time.sleep) -> bool:
    """HalPwrSeqCmdParsing: False on a polling timeout (HalPwrSeqCmd.c:137-157). pollingCount spans the
    whole flow; the poll's udelay(10) is not ported."""
    polling_count = 0
    for offset, cut_msk, fab_msk, intf_msk, _base, cmd, msk, value in flow:
        if not (cut_msk & cut and fab_msk & fab and intf_msk & intf):
            continue
        if cmd == PWR_CMD_WRITE:
            cur = t.read8(offset)
            t.write8(offset, (cur & ~msk) | (value & msk))
        elif cmd == PWR_CMD_POLLING:
            while True:
                polling_bit = (t.read8(offset) & msk) == (value & msk)
                if polling_count > POLL_MAX:
                    logger.error("HalPwrSeqCmdParsing: Fail to polling Offset[0x%x]", offset)
                    return False
                polling_count += 1
                if polling_bit:
                    break
        elif cmd == PWR_CMD_DELAY:
            delay(offset * (1e-3 if value == PWRSEQ_DELAY_MS else 1e-6))
    return True
