"""RTL8822BU DKMS init_mac_cfg failure and FWEN paths the captures don't reach: no hardware."""
from unittest.mock import MagicMock

import pytest

from wifit3.chips.rtl8822bu_dkms import mac
from wifit3.chips.rtl8822bu_dkms.constants import (
    BIT_TCPOFLD_EN,
    REG_AUTO_LLT_V1,
    REG_CPU_DMEM_CON,
    REG_CR,
    REG_FIFOPAGE_INFO_1,
    REG_FIFOPAGE_INFO_2,
    REG_FIFOPAGE_INFO_3,
    REG_FIFOPAGE_INFO_4,
    REG_FIFOPAGE_INFO_5,
    REG_H2C_PKT_WRITEADDR,
    REG_RCR,
    REG_RX_DRVINFO_SZ,
    REG_TXDMA_PQ_MAP,
    REG_WMAC_FWPKT_CR,
)


def _transport(regs: dict[int, int]) -> MagicMock:
    t = MagicMock()
    t.read8.side_effect = lambda a: regs.get(a, 0)
    t.read16.side_effect = lambda a: regs.get(a, 0)
    t.read32.side_effect = lambda a: regs.get(a, 0)
    return t


def test_auto_llt_poll_fails_after_1000_reads():
    t = _transport({REG_AUTO_LLT_V1: 0x01})
    with pytest.raises(RuntimeError, match="INIT_LLT_FAIL"):
        mac.init_mac_cfg(t, 3)
    reads = [c.args[0] for c in t.read8.call_args_list]
    # BLK_DESC_NUM read-modify-write, the W8_SET read, then 1000 polls
    assert reads.count(REG_AUTO_LLT_V1) == 1002
    assert reads[-1000:] == [REG_AUTO_LLT_V1] * 1000
    assert t.write8.call_args_list[-1].args == (REG_AUTO_LLT_V1, 0x01)


def test_init_h2c_fails_when_the_ring_is_not_empty():
    t = _transport({REG_H2C_PKT_WRITEADDR: 0x10})
    with pytest.raises(RuntimeError, match="GET_H2C_SPACE_ERR"):
        mac.init_mac_cfg(t, 3)


def test_fwen_is_cleared_around_the_trx_enable_and_set_again():
    t = _transport({REG_WMAC_FWPKT_CR: 0x80})
    mac.init_mac_cfg(t, 3)
    writes = [c.args for c in t.write8.call_args_list]
    i = writes.index((REG_WMAC_FWPKT_CR, 0x00))
    assert writes[i + 1:i + 4] == [(REG_CR, 0), (REG_CR, 0xFF), (REG_WMAC_FWPKT_CR, 0x80)]


@pytest.mark.parametrize("bulkout_num, pq_map_value, pages", [
    # (hi, mg, bk, be, vi, vo) = (HQ, HQ, HQ, NQ, NQ, NQ); hq/lq/nq/exq 64/0/64/0, pub 1996 - 128 - 1
    (2, 0xFEA0, (64, 0, 64, 0, 1867)),
    # (HQ, EXQ, LQ, LQ, NQ, NQ); hq/lq/nq/exq 64/64/64/64, pub 1996 - 256 - 1
    (4, 0xC5A0, (64, 64, 64, 64, 1739)),
])
def test_queue_map_and_pages_follow_the_bulkout_count(bulkout_num, pq_map_value, pages):
    t = _transport({})
    mac.init_mac_cfg(t, bulkout_num)
    writes = {c.args[0]: c.args[1] for c in t.write16.call_args_list}
    assert writes[REG_TXDMA_PQ_MAP] == pq_map_value
    assert tuple(writes[r] for r in (REG_FIFOPAGE_INFO_1, REG_FIFOPAGE_INFO_2, REG_FIFOPAGE_INFO_3,
                                     REG_FIFOPAGE_INFO_4, REG_FIFOPAGE_INFO_5)) == pages


def test_an_unsupported_bulkout_count_fails_before_any_io():
    t = _transport({})
    with pytest.raises(RuntimeError, match="invalid intf"):
        mac.init_mac_cfg(t, 1)
    assert t.method_calls == []


def test_init_misc_leaves_rcr_unwritten_when_rcr_clear_and_rcr_add_change_nothing():
    t = _transport({REG_RCR: BIT_TCPOFLD_EN})
    mac.init_misc(t)
    assert [c.args for c in t.write32.call_args_list if c.args[0] == REG_RCR] == []


def test_monitor_rcr_without_app_physts_in_the_cache_configures_phy_status_first():
    t = _transport({})
    mac.enable_monitor(t)
    writes = [c.args for c in t.write8.call_args_list]
    assert writes[1] == (REG_RX_DRVINFO_SZ, 4)               # rtl8822b_rcr_config -> config_rx_info(PHY_STATUS)


def test_power_on_fails_when_the_chip_stays_on_through_the_off_on_recovery():
    """rtw_halmac_poweron (hal_halmac.c:2743-2779): PWR_UNCHANGE, power off, PWR_UNCHANGE again -> err -2, no
    init_system_cfg."""
    t = _transport({})
    with pytest.raises(RuntimeError, match="power state unchange"):
        mac.power_on(t, 3)
    assert [c.args[0] for c in t.read8.call_args_list].count(REG_CR) == 3
    assert (0x0093, 0xC4) in [c.args for c in t.write8.call_args_list]        # card_dis_flow ran
    assert [c.args for c in t.write32.call_args_list if c.args[0] == REG_CPU_DMEM_CON] == []
