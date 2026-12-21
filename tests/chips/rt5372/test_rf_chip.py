"""rt2800_probe_rt / rt2800_init_eeprom -ENODEV paths and the EEPROM-gated RFCSR59 table
(rt2800lib.c:12001-12024, 11203-11233, 3387-3474)."""
from __future__ import annotations

import pytest

from wifit3.chips.rt5372 import chan, mac
from wifit3.chips.rt5372 import constants as C
from wifit3.chips.rt5372.constants import RF5370, RF5372, RT5392, ChipInfo
from wifit3.chips.rt5372.eeprom import parse_eeprom, validate_eeprom
from wifit3.errors import BringUpError


def _eeprom(chip_id: int = 0, nic_conf0: int = 0, nic_conf1: int = 0) -> bytes:
    buf = bytearray(C.EEPROM_SIZE)
    buf[C.EEPROM_CHIP_ID * 2:C.EEPROM_CHIP_ID * 2 + 2] = chip_id.to_bytes(2, "little")
    buf[C.EEPROM_NIC_CONF0 * 2:C.EEPROM_NIC_CONF0 * 2 + 2] = nic_conf0.to_bytes(2, "little")
    buf[C.EEPROM_NIC_CONF1 * 2:C.EEPROM_NIC_CONF1 * 2 + 2] = nic_conf1.to_bytes(2, "little")
    return bytes(buf)


@pytest.mark.parametrize("rf", [RF5370, RF5372, C.RF5592, C.RF2820, C.RF7620])
def test_init_eeprom_takes_rf_from_chip_id(rf):
    assert parse_eeprom(_eeprom(chip_id=rf, nic_conf0=0x0922)).rf == rf


@pytest.mark.parametrize("rf", [0x0000, 0x000A, 0xFFFF, 0x1234])   # 0x000A = RF2853, not in the switch
def test_init_eeprom_unknown_rf_fails_probe(rf):
    with pytest.raises(BringUpError, match=f"Invalid RF chipset 0x{rf:04x} detected"):
        parse_eeprom(_eeprom(chip_id=rf))


@pytest.mark.parametrize("mac", [bytes(6), bytes([0x01, 0, 0, 0, 0, 0x01])])
def test_validate_eeprom_invalid_mac_gets_random_local_unicast(mac):
    buf = bytearray(_eeprom(chip_id=RF5372))
    buf[C.EEPROM_MAC_ADDR_0 * 2:C.EEPROM_MAC_ADDR_0 * 2 + 6] = mac
    new = parse_eeprom(bytes(validate_eeprom(bytes(buf)))).mac
    assert any(new) and new[0] & 0x01 == 0 and new[0] & 0x02 == 0x02   # eth_random_addr


# ---- config_channel_rf53xx RFCSR59 table (bt_coexist gate) ----------------
class _RecordingTransport:
    """Records rfcsr_write; every read returns 0 so freq_cal_mode1 is a no-op."""

    def __init__(self):
        self.rfcsr_writes: dict[int, int] = {}

    def rfcsr_read(self, reg):
        return 0

    def rfcsr_write(self, reg, val):
        self.rfcsr_writes[reg] = val

    def register_read(self, addr):
        return 0

    def register_write(self, addr, val):
        pass

    def mcu_request(self, *a, **k):
        pass


def _run_rf53xx(nic_conf1: int, channel: int) -> _RecordingTransport:
    t = _RecordingTransport()
    ev = parse_eeprom(_eeprom(chip_id=RF5372, nic_conf0=0x0022, nic_conf1=nic_conf1))
    chan.config_channel_rf53xx(t, ChipInfo(rt=RT5392, rev=0x0223), ev,
                               rf=(0, 0, 0), default_power1=0, default_power2=0,
                               channel=channel)
    return t


def test_rf53xx_non_bt_reference_writes_rf59_non_bt():
    """Reference bt_coexist=0 → RFCSR59 from RF59_NON_BT (byte-identical to before)."""
    for ch in (1, 7, 14):
        t = _run_rf53xx(nic_conf1=0x0000, channel=ch)
        assert t.rfcsr_writes[59] == C.RF59_NON_BT[ch - 1]


def test_rf53xx_bt_coexist_writes_rf59_bt_no_raise():
    """A BT-combo RT5392 card (NIC_CONF1 BT_COEXIST set) writes RFCSR59 from RF59_BT
    instead of raising — the fail-loud branch is now a ported, runtime-gated table."""
    for ch in (1, 8, 14):
        t = _run_rf53xx(nic_conf1=C.EEPROM_NIC_CONF1_BT_COEXIST, channel=ch)
        assert t.rfcsr_writes[59] == C.RF59_BT[ch - 1]


def test_probe_rt_fails_outside_rt_supported():
    with pytest.raises(BringUpError, match="Invalid RT chipset 0x0000, rev 0000 detected"):
        mac.probe_rt(_RecordingTransport())
