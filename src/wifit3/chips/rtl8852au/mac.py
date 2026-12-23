"""MAC setup of the rtw89 driver (mac.c)."""
import errno
import logging
import time
from typing import Optional

from .chan import rtw89_set_entity_state
from .constants import (
    B_AX_APFN_ONMAC, B_AX_AUTO_WLPON, B_AX_BOOT_MODE, B_AX_R_DIS_PRST, B_AX_WLMAC_PWR_STE_MASK, MAC_AX_MAC_ON,
    MAC_AX_NOTIFY_PWR_MAJOR, MAC_AX_NOTIFY_TP_MAJOR, PWR_CMD_DELAY, PWR_CMD_END, PWR_CMD_POLL, PWR_CMD_WRITE,
    PWR_DELAY_US, PWR_INTF_MSK_USB, PWR_POLL_CNT, R_AX_GPIO_MUXCFG, R_AX_IC_PWR_STATE, R_AX_RSV_CTRL,
    R_AX_SYS_PW_CTRL, R_AX_SYS_STATUS1, RTW89_FLAG_CMAC0_FUNC, RTW89_FLAG_CMAC0_PWR, RTW89_FLAG_CMAC1_FUNC,
    RTW89_FLAG_CMAC1_PWR, RTW89_FLAG_DMAC_FUNC, RTW89_FLAG_FW_RDY, RTW89_FLAG_POWERON, RTW89_FLAG_PROBE_DONE,
    RTW89_PHY_0, RTW89_PHY_1,
)
from .efuse import rtw89_efuse_read_fw_secure_ax
from .iopoll import read_poll_timeout
from .state import rtw89_dev
from .tables import rtw89_pwr_cfg

logger = logging.getLogger(__name__)


def pwr_cmd_poll(rtwdev: rtw89_dev, cfg: rtw89_pwr_cfg) -> int:
    done, val = read_poll_timeout(lambda: rtwdev.read8(cfg.addr), lambda val: not ((val ^ cfg.val) & cfg.msk),
                                  1000, 1000 * PWR_POLL_CNT)
    if done:
        return 0
    logger.warning("[ERR] Polling timeout: addr: %X, val: %X, %X", cfg.addr, val, cfg.val)
    return -errno.EBUSY


def rtw89_mac_sub_pwr_seq(rtwdev: rtw89_dev, cv_msk: int, intf_msk: int, cfg: tuple[rtw89_pwr_cfg, ...]) -> int:
    for cur_cfg in cfg:
        if cur_cfg.cmd == PWR_CMD_END:
            break
        if not cur_cfg.intf_msk & intf_msk or not cur_cfg.cv_msk & cv_msk:
            continue
        if cur_cfg.cmd == PWR_CMD_WRITE:
            val = rtwdev.read8(cur_cfg.addr)
            val &= ~cur_cfg.msk
            val |= cur_cfg.val & cur_cfg.msk
            rtwdev.write8(cur_cfg.addr, val)
        elif cur_cfg.cmd == PWR_CMD_POLL:
            if pwr_cmd_poll(rtwdev, cur_cfg):
                return -errno.EBUSY
        elif cur_cfg.cmd == PWR_CMD_DELAY:
            if cur_cfg.val != PWR_DELAY_US:
                time.sleep(cur_cfg.addr / 1000)
        else:
            return -errno.EINVAL
    return 0


def rtw89_mac_pwr_seq(rtwdev: rtw89_dev, cfg_seq: tuple[Optional[tuple[rtw89_pwr_cfg, ...]], ...]) -> int:
    for cfg in cfg_seq:
        if cfg is None:
            break
        if rtw89_mac_sub_pwr_seq(rtwdev, 1 << rtwdev.hal.cv, PWR_INTF_MSK_USB, cfg):
            return -errno.EBUSY
    return 0


def rtw89_mac_power_switch_boot_mode(rtwdev: rtw89_dev) -> None:
    boot_mode = rtwdev.read32_mask(R_AX_GPIO_MUXCFG, B_AX_BOOT_MODE)
    if not boot_mode:
        return
    rtwdev.write32_clr(R_AX_SYS_PW_CTRL, B_AX_APFN_ONMAC)
    rtwdev.write32_clr(R_AX_SYS_STATUS1, B_AX_AUTO_WLPON)
    rtwdev.write32_clr(R_AX_GPIO_MUXCFG, B_AX_BOOT_MODE)
    rtwdev.write32_clr(R_AX_RSV_CTRL, B_AX_R_DIS_PRST)


def rtw89_mac_update_scoreboard(rtwdev: rtw89_dev, val: int) -> None:
    for n in rtwdev.chip.btc_sb.n:
        if n.cfg:
            rtwdev.write8(n.cfg + 3, val)


def rtw89_mac_reset_pwr_state_ax(rtwdev: rtw89_dev) -> int:
    val = rtwdev.read32_mask(R_AX_IC_PWR_STATE, B_AX_WLMAC_PWR_STE_MASK)
    if val == MAC_AX_MAC_ON:
        # The card can stay powered on after its USB mass-storage stage: rtw89_mac_pwr_on switches it off and on.
        if RTW89_FLAG_PROBE_DONE not in rtwdev.flags:
            return -errno.EAGAIN
        logger.error("MAC has already powered on")
        return -errno.EBUSY
    return 0


def rtw89_mac_power_switch(rtwdev: rtw89_dev, on: bool) -> int:
    rtw89_mac_power_switch_boot_mode(rtwdev)

    if on:
        ret = rtw89_mac_reset_pwr_state_ax(rtwdev)
        if ret:
            return ret
        cfg_seq = rtwdev.chip.pwr_on_seq
    else:
        cfg_seq = rtwdev.chip.pwr_off_seq
    ret = rtw89_mac_pwr_seq(rtwdev, cfg_seq)
    if ret:
        return ret

    if on:
        if RTW89_FLAG_PROBE_DONE not in rtwdev.flags:
            rtw89_efuse_read_fw_secure_ax(rtwdev)
        rtwdev.flags |= {RTW89_FLAG_POWERON, RTW89_FLAG_DMAC_FUNC, RTW89_FLAG_CMAC0_FUNC}
        rtw89_mac_update_scoreboard(rtwdev, MAC_AX_NOTIFY_TP_MAJOR)
    else:
        rtwdev.flags -= {RTW89_FLAG_POWERON, RTW89_FLAG_DMAC_FUNC, RTW89_FLAG_CMAC0_FUNC, RTW89_FLAG_CMAC1_FUNC,
                         RTW89_FLAG_CMAC0_PWR, RTW89_FLAG_CMAC1_PWR, RTW89_FLAG_FW_RDY}
        rtw89_mac_update_scoreboard(rtwdev, MAC_AX_NOTIFY_PWR_MAJOR)
        rtw89_set_entity_state(rtwdev, RTW89_PHY_0, False)
        rtw89_set_entity_state(rtwdev, RTW89_PHY_1, False)
    return 0


def rtw89_mac_pwr_on(rtwdev: rtw89_dev) -> int:
    ret = rtw89_mac_power_switch(rtwdev, True)
    if ret:
        rtw89_mac_power_switch(rtwdev, False)
        ret = rtw89_mac_power_switch(rtwdev, True)
    return ret
