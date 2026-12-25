"""rtl8852au MAC setup before the firmware download: the failures the captures don't reach (mac.c:62-92,
2149-2176, 2274-2342)."""
import time

import pytest

from wifit3.errors import BringUpError

from .test_power_on import Card

DMAC_FUNC_EN, HCI_FC_CTRL, WDE_INI_STATUS, PLE_INI_STATUS = 0x8400, 0x8A00, 0x8D00, 0x9100
WDE_QTA0, PLE_QTA10 = 0x8C40, 0x9068
USB_WLAN0_1 = 0x1174
INI_RDY = 0x03


@pytest.fixture(autouse=True)
def _clock(monkeypatch):
    """A clock that moves 10 ms per look, so polls time out without waiting."""
    now = iter(range(10**9))
    monkeypatch.setattr(time, "perf_counter", lambda: next(now) / 100)
    monkeypatch.setattr(time, "sleep", lambda seconds: None)


def _card(wde=INI_RDY, ple=INI_RDY) -> Card:
    card = Card()
    card.regs |= {WDE_INI_STATUS: wde, PLE_INI_STATUS: ple}
    return card


@pytest.mark.parametrize("wde, ple", [(0, INI_RDY), (0x01, INI_RDY), (INI_RDY, 0x02)])
async def test_a_dle_that_never_gets_ready_fails_before_the_flow_control_setup(wde, ple):
    card = _card(wde, ple)
    with pytest.raises(BringUpError, match="ETIMEDOUT"):
        await card.driver._bringup()
    written = [addr for addr, _ in card.writes]
    assert PLE_QTA10 in written
    assert HCI_FC_CTRL not in written


@pytest.mark.parametrize("func_en", [0x00000000, 0x40000000, 0xEAEAEAEA, 0xDEADBEEF])
async def test_a_dmac_that_is_not_enabled_fails_before_the_dle_setup(func_en, monkeypatch):
    card = _card()
    ctrl_transfer = card.dev.ctrl_transfer.side_effect

    def stuck_dmac(reqtype, request, value, index, data, timeout):
        if reqtype == 0xC0 and value == DMAC_FUNC_EN:
            return func_en.to_bytes(4, "little")
        return ctrl_transfer(reqtype, request, value, index, data, timeout)

    card.dev.ctrl_transfer.side_effect = stuck_dmac
    with pytest.raises(BringUpError, match="EFAULT"):
        await card.driver._bringup()
    written = [addr for addr, _ in card.writes]
    assert WDE_QTA0 not in written
    assert USB_WLAN0_1 not in written
