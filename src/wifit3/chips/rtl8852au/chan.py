"""Channel contexts of the rtw89 driver (chan.c, chan.h)."""
from .state import rtw89_dev


def rtw89_set_entity_state(rtwdev: rtw89_dev, phy_idx: int, active: bool) -> None:
    rtwdev.hal.entity_active[phy_idx] = active
