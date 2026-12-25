"""The card's LED (led.c), one GPIO. No 8852A card has a board variant with its own LED layout (rtw8852au.c:35)."""
from .state import rtw89_dev
from .tables import rtw89_common_led_gpios, rtw89_led_gpio_entry


def rtw89_led_gpio_config(rtwdev: rtw89_dev, e: rtw89_led_gpio_entry) -> None:
    rtwdev.write32_mask(e.pinmux.addr, e.pinmux.mask, e.pinmux.data)
    rtwdev.write16_clr(e.mode.addr, e.mode.data)


def rtw89_led_gpio_set(rtwdev: rtw89_dev, e: rtw89_led_gpio_entry, brightness: bool) -> None:
    if not brightness:
        rtwdev.write16_clr(e.mode.addr, e.mode.data)
    else:
        rtwdev.write16_set(e.mode.addr, e.mode.data)
        rtwdev.write8_clr(e.out.addr, e.out.data)


def rtw89_led_set(rtwdev: rtw89_dev, brightness: bool) -> None:
    """RTL8852AUDriver calls it under its TX lock, not the C's wiphy mutex: only the LED uses these registers after
    rtw89_core_register."""
    if rtwdev.led_brightness_cache == brightness:
        return
    rtw89_led_gpio_set(rtwdev, rtw89_common_led_gpios[0], brightness)
    rtwdev.led_brightness_cache = brightness


def rtw89_led_init(rtwdev: rtw89_dev) -> None:
    """With rtw89_led_sc_init."""
    rtwdev.led_brightness_cache = False
    rtw89_led_gpio_config(rtwdev, rtw89_common_led_gpios[0])


def rtw89_led_deinit(rtwdev: rtw89_dev) -> None:
    """led_classdev_unregister, which switches the LED off."""
    rtw89_led_set(rtwdev, False)
