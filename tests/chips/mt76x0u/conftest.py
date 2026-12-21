import pytest

from wifit3.chips.mt76x0u.constants import MT76X0_EEPROM_SIZE
from wifit3.chips.mt76x0u.eeprom import EEPROMCache, EFUSEFullInfo


@pytest.fixture
def efuse_full() -> EFUSEFullInfo:
    """A connected MT7610U's EFUSE: dual-band, 1x1, a blank (all-zero) EEPROM image."""
    return EFUSEFullInfo(version=1, fae=0, mac_address="02:00:00:00:00:01",
                         mac_bytes=bytes.fromhex("020000000001"), has_2ghz=True, has_5ghz=True,
                         tx_path=1, rx_path=1, nic_conf_0=0, nic_conf_1=0, temp_offset=0,
                         freq_offset=0, cap_warnings=[], cache=EEPROMCache(bytes(MT76X0_EEPROM_SIZE)))
