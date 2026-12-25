"""MT76x0U MAC init and the mt76x02 MAC helpers: mt76x0/init.c, mt76x02_mac.c."""
from __future__ import annotations

import logging
import os
import time

from .constants import (
    MT76X02_CIPHER_NONE,
    MT_AUTO_RSP_CFG,
    MT_AUTO_RSP_EN,
    MT_BBP_AGC,
    MT_BCN_BYPASS_MASK,
    MT_BCN_OFFSET,
    MT_BEACON_TIME_CFG,
    MT_BEACON_TIME_CFG_BEACON_TX,
    MT_BEACON_TIME_CFG_SYNC_MODE,
    MT_BEACON_TIME_CFG_TBTT_EN,
    MT_BEACON_TIME_CFG_TIMER_EN,
    MT_CH_BUSY,
    MT_CH_CCA_RC_EN,
    MT_CH_IDLE,
    MT_CH_TIME_CFG,
    MT_CH_TIME_CFG_CH_TIMER_CLR,
    MT_CH_TIME_CFG_EIFS_AS_BUSY,
    MT_CH_TIME_CFG_NAV_AS_BUSY,
    MT_CH_TIME_CFG_RX_AS_BUSY,
    MT_CH_TIME_CFG_TIMER_EN,
    MT_CH_TIME_CFG_TX_AS_BUSY,
    MT_ED_CCA_TIMER,
    FIF_CONTROL,
    FIF_FCSFAIL,
    FIF_PLCPFAIL,
    FIF_PSPOLL,
    MT_EXT_CCA_CFG,
    MT_FCE_L2_STUFF,
    MT_FCE_L2_STUFF_WR_MPDU_LEN_EN,
    MT_MAC_ADDR_DW0,
    MT_MAC_ADDR_DW1,
    MT_MAC_ADDR_DW1_U2ME_MASK,
    MT_MAC_APC_BSSID_H,
    MT_MAC_APC_BSSID_H_ADDR_MASK,
    MT_MAC_APC_BSSID_L,
    MT_MAC_BSSID_DW0,
    MT_MAC_BSSID_DW1,
    MT_MAC_BSSID_DW1_MBEACON_N_MASK,
    MT_MAC_BSSID_DW1_MBEACON_N_SHIFT,
    MT_MAC_BSSID_DW1_MBSS_LOCAL_BIT,
    MT_MAC_BSSID_DW1_MBSS_MODE_SHIFT,
    MT_MAC_STATUS,
    MT_MAC_STATUS_RX,
    MT_MAC_STATUS_TX,
    MT_MAC_SYS_CTRL,
    MT_MAC_SYS_CTRL_ENABLE_RX,
    MT_MAC_SYS_CTRL_ENABLE_TX,
    MT_MAC_SYS_CTRL_RESET_BBP,
    MT_MAC_SYS_CTRL_RESET_CSR,
    MT_MCU_MEMMAP_WLAN,
    MT_RX_FILTR_CFG,
    MT_RX_FILTR_CFG_ACK,
    MT_RX_FILTR_CFG_BA,
    MT_RX_FILTR_CFG_CFACK,
    MT_RX_FILTR_CFG_CFEND,
    MT_RX_FILTR_CFG_CRC_ERR,
    MT_RX_FILTR_CFG_CTRL_RSV,
    MT_RX_FILTR_CFG_CTS,
    MT_RX_FILTR_CFG_OTHER_BSS,
    MT_RX_FILTR_CFG_PHY_ERR,
    MT_RX_FILTR_CFG_PSPOLL,
    MT_RX_STAT_0,
    MT_RX_STAT_1,
    MT_RX_STAT_2,
    MT_SKEY,
    MT_SKEY_MODE,
    MT_SKEY_MODE_MASK,
    MT_SKEY_MODE_SHIFT,
    MT_TX_AGG_CNT,
    MT_TX_CFACK_EN,
    MT_TX_LINK_CFG,
    MT_TX_PIN_CFG,
    MT_TX_PIN_CFG_RXANT,
    MT_TX_PIN_CFG_TXANT,
    MT_TX_PIN_RFTR_EN,
    MT_TX_PIN_TRSW_EN,
    MT_TX_STA_0,
    MT_TX_STA_1,
    MT_TX_STA_2,
    MT_TX_STAT_FIFO,
    MT_TXOP_CTRL_CFG,
    MT_TXOP_ED_CCA_EN,
    MT_TXOP_HLDR_ET,
    MT_TXOP_HLDR_TX40M_BLK_EN,
    MT_WCID_ADDR,
    MT_WCID_ATTR,
    MT_WCID_ATTR_BSS_IDX_EXT,
    MT_WCID_ATTR_BSS_IDX_SHIFT,
    MT_WMM_CTRL,
    MT_WPDMA_GLO_CFG,
    MT_WPDMA_GLO_CFG_RX_DMA_BUSY,
    MT_WPDMA_GLO_CFG_TX_DMA_BUSY,
    N_BCN_SLOTS,
)
from .initvals_init import COMMON_MAC_REG_TABLE, MT76X0_MAC_REG_TABLE
from .mcu import MCUChannel
from .transport import MT76x0UTransport

logger = logging.getLogger(__name__)


class MACInitError(RuntimeError):
    """A MAC init step failed (wait_for_wpdma timeout, table upload failure, ...)."""


def wait_for_wpdma(transport: MT76x0UTransport, timeout_us: int) -> bool:
    """mt76x02_wait_for_wpdma [SRC] mt76x02_dma.h:54-60: __mt76_poll re-reads, the udelay(10) not slept."""
    mask = MT_WPDMA_GLO_CFG_TX_DMA_BUSY | MT_WPDMA_GLO_CFG_RX_DMA_BUSY
    for _ in range(timeout_us // 10 + 1):   # [SRC] util.c:14-21
        val = transport.read32(MT_WPDMA_GLO_CFG)
        if (val & mask) == 0:
            return True
    logger.warning("wait_for_wpdma: timed out (WPDMA_GLO_CFG=0x%08x)", val)
    return False


def wait_for_txrx_idle(
    transport: MT76x0UTransport, timeout_ms: int = 100,
) -> bool:
    """mt76x02_wait_for_txrx_idle [SRC] mt76x02.h:252-258."""
    mask = MT_MAC_STATUS_TX | MT_MAC_STATUS_RX
    deadline = time.monotonic() + timeout_ms / 1000
    while time.monotonic() < deadline:
        val = transport.read32(MT_MAC_STATUS)
        if (val & mask) == 0:
            logger.debug("wait_for_txrx_idle: MAC_STATUS=0x%08x — TX|RX clear",
                         val)
            return True
        time.sleep(0.010)
    logger.warning("wait_for_txrx_idle: timed out after %d ms (last val=0x%08x)",
                   timeout_ms, val)
    return False


def init_mac_registers(
    transport: MT76x0UTransport, mcu: MCUChannel,
) -> None:
    """mt76x0_init_mac_registers [SRC] mt76x0/init.c:110-134."""
    logger.debug("init_mac_registers: uploading common_mac_reg_table (%d pairs)",
                len(COMMON_MAC_REG_TABLE))
    mcu.random_write(MT_MCU_MEMMAP_WLAN, COMMON_MAC_REG_TABLE)

    logger.debug("init_mac_registers: uploading mt76x0_mac_reg_table (%d pairs)",
                len(MT76X0_MAC_REG_TABLE))
    mcu.random_write(MT_MCU_MEMMAP_WLAN, MT76X0_MAC_REG_TABLE)

    transport.clear_bits(MT_MAC_SYS_CTRL,
                         MT_MAC_SYS_CTRL_RESET_CSR | MT_MAC_SYS_CTRL_RESET_BBP)
    transport.set_bits(MT_EXT_CCA_CFG, 0xf000)
    transport.clear_bits(MT_FCE_L2_STUFF, MT_FCE_L2_STUFF_WR_MPDU_LEN_EN)

    transport.rmw32(MT_WMM_CTRL, 0x3ff, 0x201)

    logger.debug("init_mac_registers: done (%d table writes + 4 explicit writes)",
                len(COMMON_MAC_REG_TABLE) + len(MT76X0_MAC_REG_TABLE))


def mac_set_bssid(
    transport: MT76x0UTransport, idx: int, addr: bytes,
) -> None:
    """mt76x02_mac_set_bssid [SRC] mt76x02_mac.c:1232-1238."""
    if len(addr) < 6:
        raise MACInitError(f"mac_set_bssid: addr must be 6 bytes, got {len(addr)}")
    idx &= 7
    lo = int.from_bytes(addr[:4], "little")
    hi = int.from_bytes(addr[4:6], "little") & MT_MAC_APC_BSSID_H_ADDR_MASK
    transport.write32(MT_MAC_APC_BSSID_L(idx), lo)
    transport.rmw32(MT_MAC_APC_BSSID_H(idx), MT_MAC_APC_BSSID_H_ADDR_MASK, hi)


def is_valid_ether_addr(addr: bytes) -> bool:
    """[SRC] include/linux/etherdevice.h: not multicast and not all zeros."""
    return not (addr[0] & 0x01) and any(addr)


def eth_random_addr() -> bytes:
    """[SRC] include/linux/etherdevice.h: random, unicast, locally administered."""
    addr = bytearray(os.urandom(6))
    addr[0] &= 0xFE
    addr[0] |= 0x02
    return bytes(addr)


def mac_setaddr(transport: MT76x0UTransport, mac: bytes) -> bytes:
    """`mt76x02_mac_setaddr` (mt76x02_mac.c:727-758); returns dev->mphy.macaddr, the address written."""
    if len(mac) != 6:
        raise MACInitError(f"mac_setaddr: mac must be 6 bytes, got {len(mac)}")

    macaddr = bytes(mac)
    if not is_valid_ether_addr(macaddr):
        macaddr = eth_random_addr()
        logger.info("Invalid MAC address, using random address %s", macaddr.hex(":"))
    mac_lo = int.from_bytes(macaddr[:4], "little")
    mac_hi = int.from_bytes(macaddr[4:6], "little")

    transport.write32(MT_MAC_ADDR_DW0, mac_lo)
    transport.write32(MT_MAC_ADDR_DW1, mac_hi | MT_MAC_ADDR_DW1_U2ME_MASK)

    transport.write32(MT_MAC_BSSID_DW0, mac_lo)
    bssid_dw1 = (
        mac_hi
        | (3 << MT_MAC_BSSID_DW1_MBSS_MODE_SHIFT)   # MBSS_MODE = 3
        | MT_MAC_BSSID_DW1_MBSS_LOCAL_BIT
    )
    transport.write32(MT_MAC_BSSID_DW1, bssid_dw1)

    transport.rmw32(MT_MAC_BSSID_DW1, MT_MAC_BSSID_DW1_MBEACON_N_MASK,
                    (7 << MT_MAC_BSSID_DW1_MBEACON_N_SHIFT) & MT_MAC_BSSID_DW1_MBEACON_N_MASK)

    null_addr = b"\x00" * 6
    for i in range(16):
        mac_set_bssid(transport, i, null_addr)
    return macaddr


def clear_shared_keys(transport: MT76x0UTransport) -> None:
    """mt76x0/init.c:198-200: mt76x02_mac_shared_key_setup(NULL) (mt76x02_mac.c:58-78) for 16 vifs x 4 keys."""
    logger.debug("clear_shared_keys: 16 vifs × 4 keys = 64 entries")
    zero32 = b"\x00" * 32
    for vif_idx in range(16):
        skey_mode_reg = MT_SKEY_MODE(vif_idx)
        for key_idx in range(4):
            shift = MT_SKEY_MODE_SHIFT(vif_idx, key_idx)
            val = transport.read32(skey_mode_reg)
            val &= ~(MT_SKEY_MODE_MASK << shift)
            val |= MT76X02_CIPHER_NONE << shift   # = 0
            transport.write32(skey_mode_reg, val)
            transport.mt76u_copy(MT_SKEY(vif_idx, key_idx), zero32)
    logger.debug("clear_shared_keys: done")


def clear_wcids(transport: MT76x0UTransport) -> None:
    """mt76x0/init.c:202-203: mt76x02_mac_wcid_setup(i, 0, NULL) (mt76x02_mac.c:148-166) for 256 wcids."""
    logger.debug("clear_wcids: 256 entries")
    for idx in range(256):
        attr = (
            ((0 & 7) << MT_WCID_ATTR_BSS_IDX_SHIFT)
            | (0 & MT_WCID_ATTR_BSS_IDX_EXT)
        )
        transport.write32(MT_WCID_ATTR(idx), attr)
        if idx < 128:
            transport.mt76u_copy(MT_WCID_ADDR(idx), bytes(8))   # struct mt76_wcid_addr
    logger.debug("clear_wcids: done")


def mt76x02_mac_reset_counters(transport: MT76x0UTransport) -> None:
    """[SRC] mt76x02_mac.c:11-29. wifit3 keeps no aggr_stats."""
    transport.read32(MT_RX_STAT_0)
    transport.read32(MT_RX_STAT_1)
    transport.read32(MT_RX_STAT_2)
    transport.read32(MT_TX_STA_0)
    transport.read32(MT_TX_STA_1)
    transport.read32(MT_TX_STA_2)

    for i in range(16):
        transport.read32(MT_TX_AGG_CNT(i))

    for _ in range(16):
        transport.read32(MT_TX_STAT_FIFO)


def mt76x02_configure_filter(transport: MT76x0UTransport, rxfilter: int, total_flags: int) -> int:
    """[SRC] mt76x02_util.c:204. Returns the new dev->mt76.rxfilter."""
    flags = 0

    def MT76_FILTER(flag: int, hw: int) -> None:
        nonlocal flags, rxfilter
        flags |= total_flags & flag
        rxfilter &= ~hw
        if not flags & flag:
            rxfilter |= hw

    rxfilter &= ~MT_RX_FILTR_CFG_OTHER_BSS

    MT76_FILTER(FIF_FCSFAIL, MT_RX_FILTR_CFG_CRC_ERR)
    MT76_FILTER(FIF_PLCPFAIL, MT_RX_FILTR_CFG_PHY_ERR)
    MT76_FILTER(FIF_CONTROL, MT_RX_FILTR_CFG_ACK
                | MT_RX_FILTR_CFG_CTS
                | MT_RX_FILTR_CFG_CFEND
                | MT_RX_FILTR_CFG_CFACK
                | MT_RX_FILTR_CFG_BA
                | MT_RX_FILTR_CFG_CTRL_RSV)
    MT76_FILTER(FIF_PSPOLL, MT_RX_FILTR_CFG_PSPOLL)
    rxfilter |= MT_RX_FILTR_CFG_ACK   # wifit3 drops ACKs until _enable_rx_acks clears this

    transport.write32(MT_RX_FILTR_CFG, rxfilter)
    return rxfilter


def mt76x02_set_beacon_offsets(transport: MT76x0UTransport) -> None:
    """[SRC] mt76x02_beacon.c:10-23, with mt76x02u's beacon_ops (mt76x02_usb_core.c:259-261)."""
    slot_size = (8192 // N_BCN_SLOTS) & ~63
    regs = [0, 0, 0, 0]
    for i in range(N_BCN_SLOTS):
        val = i * slot_size
        regs[i // 4] |= (val // 64) << (8 * (i % 4))

    for i in range(4):
        transport.write32(MT_BCN_OFFSET(i), regs[i])


def mt76x02_init_beacon_config(transport: MT76x0UTransport) -> None:
    """[SRC] mt76x02_beacon.c:205-213."""
    transport.clear_bits(MT_BEACON_TIME_CFG, MT_BEACON_TIME_CFG_TIMER_EN
                         | MT_BEACON_TIME_CFG_TBTT_EN
                         | MT_BEACON_TIME_CFG_BEACON_TX)
    transport.set_bits(MT_BEACON_TIME_CFG, MT_BEACON_TIME_CFG_SYNC_MODE)
    transport.write32(MT_BCN_BYPASS_MASK, 0xffff)
    mt76x02_set_beacon_offsets(transport)


def mt76x02_check_mac_err(transport: MT76x0UTransport) -> None:
    """[SRC] mt76x02_mac.c:1041-1072. beacon_mask is always 0: wifit3 enables no beacon slots."""
    val = transport.read32(0x10f4)
    if not val & (1 << 29) or not val & ((1 << 7) | (1 << 5)):
        return

    logger.error("MT7610U: MAC error detected")

    transport.write32(MT_MAC_SYS_CTRL, 0)
    if wait_for_txrx_idle(transport):
        transport.set_bits(MT_MAC_SYS_CTRL, MT_MAC_SYS_CTRL_RESET_CSR)
    else:
        logger.error("MT7610U: MAC stop failed")

    transport.write32(MT_MAC_SYS_CTRL, MT_MAC_SYS_CTRL_ENABLE_TX | MT_MAC_SYS_CTRL_ENABLE_RX)


def mt76x02_edcca_init(transport: MT76x0UTransport) -> None:
    """[SRC] mt76x02_mac.c:1100-1133, mt76x0 with ed_monitor off."""
    transport.set_bits(MT_TX_LINK_CFG, MT_TX_CFACK_EN)
    transport.clear_bits(MT_TXOP_CTRL_CFG, MT_TXOP_ED_CCA_EN)
    transport.write32(MT_BBP_AGC(2), 0x003a6464)
    transport.clear_bits(MT_TXOP_HLDR_ET, MT_TXOP_HLDR_TX40M_BLK_EN)

    # mt76x02_edcca_tx_enable(dev, true) [SRC] mt76x02_mac.c:1078-1087
    transport.set_bits(MT_MAC_SYS_CTRL, MT_MAC_SYS_CTRL_ENABLE_TX)
    transport.set_bits(MT_AUTO_RSP_CFG, MT_AUTO_RSP_EN)
    data = transport.read32(MT_TX_PIN_CFG)
    data |= MT_TX_PIN_CFG_TXANT | MT_TX_PIN_CFG_RXANT | MT_TX_PIN_RFTR_EN | MT_TX_PIN_TRSW_EN
    transport.write32(MT_TX_PIN_CFG, data)

    transport.read32(MT_ED_CCA_TIMER)


def mt76x02_mac_work(transport: MT76x0UTransport) -> None:
    """[SRC] mt76x02_mac.c:1184-1211. Survey and aggregation counters are read but unused; ed_monitor is off."""
    transport.read32(MT_CH_BUSY)   # mt76_update_survey -> mt76x02_update_channel [SRC] mt76x02_mac.c:1032
    for i in range(16):
        transport.read32(MT_TX_AGG_CNT(i))

    mt76x02_check_mac_err(transport)


def mt76x02_mac_cc_reset(transport: MT76x0UTransport) -> None:
    """[SRC] mt76x02_mac.c:1213-1229."""
    transport.write32(MT_CH_TIME_CFG,
                      MT_CH_TIME_CFG_TIMER_EN
                      | MT_CH_TIME_CFG_TX_AS_BUSY
                      | MT_CH_TIME_CFG_RX_AS_BUSY
                      | MT_CH_TIME_CFG_NAV_AS_BUSY
                      | MT_CH_TIME_CFG_EIFS_AS_BUSY
                      | MT_CH_CCA_RC_EN
                      | ((1 << 8) & MT_CH_TIME_CFG_CH_TIMER_CLR))   # FIELD_PREP(MT_CH_TIME_CFG_CH_TIMER_CLR, 1)

    transport.read32(MT_CH_BUSY)
    transport.read32(MT_CH_IDLE)
