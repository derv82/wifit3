"""RTL8822BU WLAN LED control."""
from __future__ import annotations

from .constants import BIT_WL_LED_GPIO8, REG_GPIO8_WL_EXT_WOL, REG_LED_CFG

HALMAC_WLLED_MODE_TRX = 0
HALMAC_WLLED_MODE_TX = 1
HALMAC_WLLED_MODE_RX = 2
HALMAC_WLLED_MODE_SW_CTRL = 3

LED_BLINK_FASTER_INTERVAL_ALPHA = 50     # ms, hal_com_led.h:58: SwLedControlMode9's LED_CTL_TX blink


def _pinmux_set_wl_led(t) -> None:
    value8 = t.read8(REG_GPIO8_WL_EXT_WOL)
    value8 &= ~0x03
    t.write8(REG_GPIO8_WL_EXT_WOL, value8)

    value8 = t.read8(REG_LED_CFG + 2)
    value8 |= BIT_WL_LED_GPIO8
    t.write8(REG_LED_CFG + 2, value8)


def pinmux_wl_led_mode(t, mode: int) -> None:
    """pinmux_wl_led_mode_88xx (halmac_gpio_88xx.c:29-64)."""
    value8 = t.read8(REG_LED_CFG + 2)
    value8 &= ~(1 << 6)
    value8 |= 1 << 3
    value8 &= ~0x07
    if mode == HALMAC_WLLED_MODE_TRX:
        value8 |= 2
    elif mode == HALMAC_WLLED_MODE_TX:
        value8 |= 4
    elif mode == HALMAC_WLLED_MODE_RX:
        value8 |= 6
    elif mode == HALMAC_WLLED_MODE_SW_CTRL:
        value8 |= 0
    else:
        raise ValueError(f"unsupported WLAN LED mode {mode}")
    t.write8(REG_LED_CFG + 2, value8)


def hal_init_misc(t) -> None:
    """hal_init_misc (rtl8822bu_halinit.c:179-190): init_hwled returns (LedStrategy SW_LED_MODE9,
    rtl8822bu_ops.c:227); bRegUseLed -> the enable arm of rtw_halmac_led_cfg(d, TRUE, 3) (hal_halmac.c:5105-5120)."""
    _pinmux_set_wl_led(t)
    pinmux_wl_led_mode(t, HALMAC_WLLED_MODE_SW_CTRL)    # _led_mode_drv2halmac(3)


def hal_deinit_misc(t) -> None:
    """hal_deinit_misc (rtl8822bu_halinit.c:214-225): init_hwled returns; bRegUseLed -> the disable arm of
    rtw_halmac_led_cfg(d, FALSE, 3) (hal_halmac.c:5121-5133). pinmux_free_func_8822b does no IO."""
    pinmux_wl_led_mode(t, HALMAC_WLLED_MODE_SW_CTRL)
    pinmux_wl_led_sw_ctrl(t, False)


def pinmux_wl_led_sw_ctrl(t, on: bool) -> None:
    """pinmux_wl_led_sw_ctrl_88xx (halmac_gpio_88xx.c:74-83), via rtw_halmac_led_switch (hal_halmac.c:5155-5165)."""
    value8 = t.read8(REG_LED_CFG + 2)
    if not on:
        value8 |= 1 << 3
    else:
        value8 &= ~(1 << 3)
    t.write8(REG_LED_CFG + 2, value8)


def swledon(t) -> None:
    """swledon, LED_PIN_LED0 (rtl8822bu_led.c:46-65)."""
    pinmux_wl_led_sw_ctrl(t, True)


def swledoff(t) -> None:
    """swledoff, LED_PIN_LED0 (rtl8822bu_led.c:72-91)."""
    pinmux_wl_led_sw_ctrl(t, False)
