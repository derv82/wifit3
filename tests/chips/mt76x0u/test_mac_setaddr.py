"""mt76x02_mac_setaddr (mt76x02_mac.c:727-758): an invalid EEPROM MAC is replaced by eth_random_addr."""
from types import SimpleNamespace

import pytest

from wifit3.chips.mt76x0u import driver as driver_mod
from wifit3.chips.mt76x0u.constants import MT_MAC_ADDR_DW0, MT_MAC_ADDR_DW1

from .test_init_hardware import FakeTransport, _driver


def _written_addr(t: FakeTransport) -> bytes:
    dw0 = [op[2] for op in t.ops if op[:2] == ("wr", MT_MAC_ADDR_DW0)][-1]
    dw1 = [op[2] for op in t.ops if op[:2] == ("wr", MT_MAC_ADDR_DW1)][-1]
    return dw0.to_bytes(4, "little") + (dw1 & 0xFFFF).to_bytes(2, "little")


def _clear_tables_with_eeprom_mac(monkeypatch, eeprom_mac: str):
    t = FakeTransport({})
    d = _driver(monkeypatch, t)
    efuse_full = SimpleNamespace(
        version=1, fae=0, mac_address=eeprom_mac, mac_bytes=bytes.fromhex(eeprom_mac.replace(":", "")),
        tx_path=1, rx_path=1, has_2ghz=True, has_5ghz=True, freq_offset=0, temp_offset=0,
        nic_conf_0=0, nic_conf_1=0)
    monkeypatch.setattr(driver_mod, "clear_shared_keys", lambda transport: None)
    monkeypatch.setattr(driver_mod, "clear_wcids", lambda transport: None)
    monkeypatch.setattr(driver_mod, "read_efuse_full", lambda *_a, **_kw: efuse_full)
    assert d._connect_clear_tables()
    return d, t


@pytest.mark.parametrize("eeprom_mac", ["00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01"])
def test_invalid_eeprom_mac_is_replaced_by_random_unicast_local_address(monkeypatch, eeprom_mac):
    d, t = _clear_tables_with_eeprom_mac(monkeypatch, eeprom_mac)
    reported = bytes.fromhex(d.mac_address.replace(":", ""))
    assert d.mac_address != eeprom_mac
    assert reported[0] & 0x01 == 0
    assert reported[0] & 0x02 == 0x02
    assert _written_addr(t) == reported


def test_valid_eeprom_mac_is_reported_and_written_unchanged(monkeypatch):
    d, t = _clear_tables_with_eeprom_mac(monkeypatch, "00:11:22:33:44:ff")
    assert d.mac_address == "00:11:22:33:44:ff"
    assert _written_addr(t) == bytes.fromhex("0011223344ff")


async def test_enter_active_monitor_returns_the_address_written(monkeypatch):
    t = FakeTransport({})
    d = _driver(monkeypatch, t)
    used = await d.enter_active_monitor(bytes.fromhex("010000000001"))
    assert used[0] & 0x03 == 0x02
    assert _written_addr(t) == used
