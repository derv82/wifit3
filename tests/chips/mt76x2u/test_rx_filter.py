"""mt76x02u_mac_start, mt76x02_mac_reset_counters and mt76x02_configure_filter against the C."""
from unittest.mock import MagicMock

from wifit3.chips.mt76x2u import mac
from wifit3.chips.mt76x2u.constants import (
    FIF_CONTROL,
    FIF_FCSFAIL,
    FIF_OTHER_BSS,
    FIF_PLCPFAIL,
    FIF_PSPOLL,
    MT_MAC_SYS_CTRL,
    MT_RX_FILTR_CFG,
    MT_WPDMA_GLO_CFG,
)

_INITVAL = 0x00015F97   # mt76x2/init.c:135

# mt76x02_mac.c:15-26: RX_STAT_0..2, TX_STA_0..2, TX_AGG_CNT(0..15), 16x TX_STAT_FIFO
_RESET_COUNTERS_READS = (
    [0x1700, 0x1704, 0x1708, 0x170C, 0x1710, 0x1714]
    + [0x1720 + 4 * i for i in range(8)]
    + [0x174C + 4 * i for i in range(8)]
    + [0x1718] * 16
)


def _transport() -> tuple[MagicMock, list]:
    transport = MagicMock()
    ops: list = []

    def read32(reg: int) -> int:
        ops.append(("rd", reg))
        return 0

    transport.read32 = read32
    transport.write32 = lambda reg, val: ops.append(("wr", reg, val))
    return transport, ops


def test_reset_counters_reads_every_counter_in_c_order():
    transport, ops = _transport()
    mac.mt76x02_mac_reset_counters(transport)
    assert ops == [("rd", reg) for reg in _RESET_COUNTERS_READS]


async def test_mac_start_resets_counters_then_writes_rxfilter():
    transport, ops = _transport()
    assert await mac.mac_start(transport, _INITVAL) is True
    n = len(_RESET_COUNTERS_READS)
    assert ops[:n] == [("rd", reg) for reg in _RESET_COUNTERS_READS]
    assert ops[n:] == [
        ("wr", MT_MAC_SYS_CTRL, 0x4),
        ("rd", MT_WPDMA_GLO_CFG),
        ("wr", MT_RX_FILTR_CFG, _INITVAL),
        ("wr", MT_MAC_SYS_CTRL, 0xC),
        ("rd", MT_WPDMA_GLO_CFG),
    ]


def test_configure_filter_monitor_flags_keep_ack_bit():
    transport, ops = _transport()
    rxfilter = mac.mt76x02_configure_filter(
        transport, _INITVAL, FIF_CONTROL | FIF_PSPOLL | FIF_OTHER_BSS)
    # C: CFACK/CFEND/ACK/CTS/BA/CTRL_RSV cleared -> 0x1097; ACK (BIT(10)) kept set
    assert rxfilter == 0x1097 | (1 << 10)
    assert ops == [("wr", MT_RX_FILTR_CFG, rxfilter)]


def test_configure_filter_no_flags_sets_every_drop_bit():
    transport, _ops = _transport()
    rxfilter = mac.mt76x02_configure_filter(transport, _INITVAL, 0)
    # OTHER_BSS (BIT(3)) cleared; CRC_ERR, PHY_ERR, control group and PSPOLL (BIT(13)) set
    assert rxfilter == 0x17F97


def test_configure_filter_fcsfail_plcpfail_admit_errors():
    transport, _ops = _transport()
    rxfilter = mac.mt76x02_configure_filter(transport, _INITVAL, FIF_FCSFAIL | FIF_PLCPFAIL)
    assert rxfilter == 0x17F94
