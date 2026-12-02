"""RTL8821AU-DKMS WLAN LED: SwLed0 (LED_PIN_LED0), the LED SW_LED_MODE9 blinks on TX."""
from __future__ import annotations

from .constants import BIT

REG_MAC_PINMUX_CFG = 0x0043
REG_LEDCFG2 = 0x004E
REG_GPIO_PIN_CTRL_2 = 0x0060
BIT_GPIO8_OUTPUT = 1 << 8
BIT_GPIO8_OUTPUT_ENABLE = 1 << 16
BIT_GPIO8_MODE = 1 << 24
# enum _INTERFACE_SELECT_USB, hal_data.h:73-75
INTF_SEL2_MINICARD = 2
INTF_SEL3_USB_Solo = 3
INTF_SEL4_USB_Combo = 4
TX_BLINK_INTERVAL_S = 0.05


def turn_on(t, interface_sel: int) -> None:
    """SwLedOn_8821AU for LED_PIN_LED0 (rtl8812au_led.c:209-245)."""
    if interface_sel in (INTF_SEL2_MINICARD, INTF_SEL3_USB_Solo, INTF_SEL4_USB_Combo):
        t.read8(REG_LEDCFG2)  # rtl8812au_led.c:212, overwritten by the read at :219
        LedCfg = t.read8(REG_LEDCFG2)
        t.write8(REG_LEDCFG2, (LedCfg & 0xF0) | BIT(5) | BIT(6))
    else:
        LedCfg = t.read8(REG_LEDCFG2) & 0xC0
        gpio8_cfg = t.read32(REG_GPIO_PIN_CTRL_2)
        t.write8(REG_LEDCFG2, LedCfg)
        t.write32(REG_GPIO_PIN_CTRL_2,
                  (gpio8_cfg | BIT_GPIO8_OUTPUT_ENABLE) & ~BIT_GPIO8_OUTPUT & ~BIT_GPIO8_MODE)


def turn_off(t, interface_sel: int) -> None:
    """SwLedOff_8821AU for LED_PIN_LED0 (rtl8812au_led.c:275-322).

    bLedOpenDrain is always TRUE here (usb_halinit.c:2121)."""
    if interface_sel in (INTF_SEL2_MINICARD, INTF_SEL3_USB_Solo, INTF_SEL4_USB_Combo):
        LedCfg = t.read8(REG_LEDCFG2) & 0x90
        t.write8(REG_LEDCFG2, LedCfg | BIT(3))
        LedCfg = t.read8(REG_MAC_PINMUX_CFG) & 0xFE
        t.write8(REG_MAC_PINMUX_CFG, LedCfg)
    else:
        gpio8_cfg = t.read32(REG_GPIO_PIN_CTRL_2)
        t.write32(REG_GPIO_PIN_CTRL_2,
                  (gpio8_cfg | BIT_GPIO8_OUTPUT_ENABLE | BIT_GPIO8_OUTPUT) & ~BIT_GPIO8_MODE)
