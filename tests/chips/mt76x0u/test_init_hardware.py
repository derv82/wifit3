"""mt76x0_init_hardware (mt76x0/init.c:171-212) and its mt76x02 / usb.c helpers."""
from unittest.mock import MagicMock

import usb.core

from wifit3.chips.mt76x0u import SUPPORTED_IDS
from wifit3.chips.mt76x0u import driver as driver_mod
from wifit3.chips.mt76x0u import mac
from wifit3.chips.mt76x0u.constants import (
    MT_MAC_STATUS,
    MT_RX_FILTR_CFG,
    MT_SKEY,
    MT_US_CYC_CFG,
    MT_WCID_ADDR,
    MT_WPDMA_GLO_CFG,
    MT_WPDMA_GLO_CFG_TX_DMA_BUSY,
)
from wifit3.chips.mt76x0u.driver import MT76x0UDriver
from wifit3.chips.mt76x0u.transport import MT76x0UTransport


class FakeTransport:
    def __init__(self, regs: dict[int, int], fail_read: int | None = None):
        self.regs = regs
        self.fail_read = fail_read
        self.ops: list[tuple] = []

    def read32(self, addr: int) -> int:
        self.ops.append(("rd", addr))
        if addr == self.fail_read:
            raise usb.core.USBError("pipe")
        return self.regs.get(addr, 0)

    def write32(self, addr: int, val: int) -> None:
        self.ops.append(("wr", addr, val))


def _driver(monkeypatch, t: FakeTransport) -> MT76x0UDriver:
    d = MT76x0UDriver(object(), SUPPORTED_IDS[0])
    d.transport = t
    d._uploader = MagicMock()
    d.mcu = MagicMock()
    monkeypatch.setattr(driver_mod, "init_mac_registers", lambda transport, mcu: None)
    monkeypatch.setattr(driver_mod, "init_bbp", lambda transport, mcu: 0)
    monkeypatch.setattr(driver_mod, "phy_init", lambda *args, **kwargs: None)
    return d


def _copy_transport(data_len: int) -> tuple[MagicMock, MT76x0UTransport]:
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = lambda **kw: (
        bytes(4) if kw["bmRequestType"] & 0x80 else len(kw["data_or_wLength"]))
    transport = MT76x0UTransport(dev)
    transport.data_len = data_len
    return dev, transport


def _ctrl_writes_at(dev: MagicMock, start: int, end: int) -> list[tuple]:
    return [(c.kwargs["wValue"], c.kwargs["wIndex"], bytes(c.kwargs["data_or_wLength"]))
            for c in dev.ctrl_transfer.call_args_list
            if c.kwargs["bmRequestType"] == 0x40 and start <= c.kwargs["wIndex"] < end]


def test_wait_for_wpdma_reads_101_times_for_1000_us_without_sleeping(monkeypatch):
    sleeps: list[float] = []
    monkeypatch.setattr(mac.time, "sleep", sleeps.append)
    t = FakeTransport({MT_WPDMA_GLO_CFG: MT_WPDMA_GLO_CFG_TX_DMA_BUSY})
    assert not mac.wait_for_wpdma(t, timeout_us=1000)
    assert t.ops.count(("rd", MT_WPDMA_GLO_CFG)) == 101
    assert sleeps == []


def test_init_hardware_reads_no_register_the_c_does_not_and_sends_no_random_read(monkeypatch):
    t = FakeTransport({})
    d = _driver(monkeypatch, t)
    assert d._connect_init_mac()
    assert [op for op in t.ops if op[0] == "rd"] == [
        ("rd", MT_WPDMA_GLO_CFG), ("rd", MT_MAC_STATUS), ("rd", MT_RX_FILTR_CFG),
    ]
    d.mcu.random_read.assert_not_called()


def test_phy_init_is_not_followed_by_readbacks(monkeypatch):
    t = FakeTransport({}, fail_read=MT_US_CYC_CFG)
    d = _driver(monkeypatch, t)
    assert not d._connect_init_phy()
    assert t.ops == [("rd", MT_US_CYC_CFG)]
    d.mcu.random_read.assert_not_called()


def test_mt76u_copy_sends_one_multi_write_per_data_len_batch():
    # usb.c:158-188: len rounded up to 4, MULTI_WRITE wValue 0 / wIndex offset + i per data_len batch
    dev, transport = _copy_transport(32)
    data = bytes(range(70))
    transport.mt76u_copy(0xAC00, data)
    padded = data + bytes(2)
    assert _ctrl_writes_at(dev, 0, 0x10000) == [
        (0, 0xAC00, padded[0:32]), (0, 0xAC20, padded[32:64]), (0, 0xAC40, padded[64:72]),
    ]


def test_shared_key_clear_is_one_32_byte_copy_per_key():
    dev, transport = _copy_transport(64)
    mac.clear_shared_keys(transport)
    assert _ctrl_writes_at(dev, MT_SKEY(0, 0), MT_SKEY(0, 1)) == [(0, MT_SKEY(0, 0), bytes(32))]


def test_wcid_addr_clear_is_one_8_byte_copy_per_wcid():
    dev, transport = _copy_transport(64)
    mac.clear_wcids(transport)
    assert _ctrl_writes_at(dev, MT_WCID_ADDR(0), MT_WCID_ADDR(1)) == [(0, MT_WCID_ADDR(0), bytes(8))]
