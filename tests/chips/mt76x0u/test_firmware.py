"""mt76x0u_probe + mt76x0u_init_hardware through mt76x0u_load_firmware (mt76x0/usb.c, usb_mcu.c)."""
import pytest

from wifit3.chips.mt76x0u import SUPPORTED_IDS
from wifit3.chips.mt76x0u import firmware
from wifit3.chips.mt76x0u import rx as rx_mod
from wifit3.chips.mt76x0u.constants import (
    MT_ASIC_VERSION,
    MT_CMB_CTRL,
    MT_CMB_CTRL_PLL_LD,
    MT_CMB_CTRL_XTAL_RDY,
    MT_EFUSE_CTRL,
    MT_EFUSE_CTRL_SEL,
    MT_FCE_PSE_CTRL,
    MT_MAC_CSR0,
    MT_MAC_SYS_CTRL,
    MT_MCU_COM_REG0,
    MT_TX_CPU_FROM_FCE_BASE_PTR,
    MT_WLAN_FUN_CTRL,
    MT_WLAN_FUN_CTRL_WLAN_CLK_EN,
    MT_WLAN_FUN_CTRL_WLAN_EN,
)
from wifit3.chips.mt76x0u.driver import FW_FILE_PRIMARY, MT76x0UDriver
from wifit3.chips.mt76x0u.firmware import FirmwareError, FirmwareUploader
from wifit3.errors import BringUpError


class FakeTransport:
    def __init__(self, regs: dict[int, int]):
        self.regs = {
            MT_MAC_CSR0: 0x76502000,
            MT_ASIC_VERSION: 0x76500044,
            MT_EFUSE_CTRL: MT_EFUSE_CTRL_SEL,
            MT_CMB_CTRL: MT_CMB_CTRL_XTAL_RDY | MT_CMB_CTRL_PLL_LD,
            **regs,
        }
        self.ops: list[tuple] = []
        self.out_ep = [0x08, 0x04, 0x05, 0x06, 0x07, 0x09]

    def read32(self, addr: int) -> int:
        self.ops.append(("rd", addr))
        return self.regs.get(addr, 0)

    def write32(self, addr: int, val: int) -> None:
        self.ops.append(("wr", addr, val))
        if addr == MT_WLAN_FUN_CTRL:
            self.regs[addr] = val

    def set_bits(self, addr: int, mask: int) -> int:
        val = self.read32(addr) | mask
        self.write32(addr, val)
        return val

    def single_wr(self, addr: int, val: int) -> None:
        self.ops.append(("single_wr", addr, val))

    def vendor_dev_mode(self, wvalue: int, data: bytes = b"") -> None:
        self.ops.append(("dev_mode", wvalue))

    def dispose(self) -> None:
        self.ops.append(("dispose",))

    def bulk_out(self, ep: int, data: bytes) -> int:
        self.ops.append(("bulk_out", ep))
        return len(data)


@pytest.fixture
def sleeps(monkeypatch) -> list[float]:
    calls: list[float] = []
    monkeypatch.setattr(firmware.time, "sleep", calls.append)
    return calls


class FakeRxDrainer:
    def __init__(self, transport: FakeTransport, cal, current_channel, **kwargs):
        self.transport = transport

    async def start(self) -> None:
        self.transport.ops.append(("rx_drainer_start",))

    async def stop(self) -> None:
        self.transport.ops.append(("rx_drainer_stop",))


def _driver(monkeypatch, t: FakeTransport) -> MT76x0UDriver:
    monkeypatch.setattr(rx_mod, "RxDrainer", FakeRxDrainer)
    d = MT76x0UDriver(object(), SUPPORTED_IDS[0])
    d.transport = t
    d._uploader = FirmwareUploader(t)
    monkeypatch.setattr(d, "_connect_init_mac", lambda: False)
    return d


async def _bringup_to_init_mac(d: MT76x0UDriver) -> None:
    with pytest.raises(BringUpError) as excinfo:
        await d._bringup(FW_FILE_PRIMARY)
    assert excinfo.value.stage == "mac"


async def test_probe_reads_asic_mac_and_efuse_after_the_chip_off_and_before_firmware(monkeypatch, sleeps):
    t = FakeTransport({MT_MCU_COM_REG0: 1})
    await _bringup_to_init_mac(_driver(monkeypatch, t))
    register_ops = [op for op in t.ops if op[0] in ("rd", "wr")]
    assert register_ops[:8] == [
        ("rd", MT_WLAN_FUN_CTRL), ("wr", MT_WLAN_FUN_CTRL, 0), ("wr", MT_WLAN_FUN_CTRL, 0),
        ("rd", MT_MAC_CSR0),
        ("rd", MT_ASIC_VERSION), ("rd", MT_MAC_CSR0), ("rd", MT_EFUSE_CTRL),
        ("rd", MT_WLAN_FUN_CTRL),
    ]


async def test_warm_chip_skips_the_firmware_upload(monkeypatch, sleeps):
    t = FakeTransport({MT_MCU_COM_REG0: 1,
                       MT_WLAN_FUN_CTRL: MT_WLAN_FUN_CTRL_WLAN_EN | MT_WLAN_FUN_CTRL_WLAN_CLK_EN})
    d = _driver(monkeypatch, t)
    await _bringup_to_init_mac(d)
    assert d.is_warm
    assert not [op for op in t.ops if op[0] in ("dev_mode", "bulk_out", "single_wr")]
    assert ("wr", MT_MAC_SYS_CTRL, 0x2c) not in t.ops
    assert t.ops.count(("rd", MT_MCU_COM_REG0)) == 1


async def test_a_non_mt76x0_asic_fails_the_probe_before_firmware(monkeypatch, sleeps):
    t = FakeTransport({MT_ASIC_VERSION: 0x76620000})
    with pytest.raises(BringUpError) as excinfo:
        await _driver(monkeypatch, t)._bringup(FW_FILE_PRIMARY)
    assert excinfo.value.stage == "asic-version"
    assert ("rd", MT_MCU_COM_REG0) not in t.ops


async def test_a_failed_bringup_turns_the_chip_off(monkeypatch, sleeps):
    t = FakeTransport({MT_MCU_COM_REG0: 1})
    await _bringup_to_init_mac(_driver(monkeypatch, t))
    assert not t.regs[MT_WLAN_FUN_CTRL] & MT_WLAN_FUN_CTRL_WLAN_EN


async def test_rx_drainer_starts_before_init_hardware_and_a_failed_bringup_stops_it_then_disposes(monkeypatch, sleeps):
    t = FakeTransport({MT_MCU_COM_REG0: 1})
    d = _driver(monkeypatch, t)
    await _bringup_to_init_mac(d)
    start = t.ops.index(("rx_drainer_start",))
    assert t.ops[start - 1] == ("rd", MT_EFUSE_CTRL)
    assert t.ops[start + 1] == ("rd", MT_WLAN_FUN_CTRL)
    assert t.ops[-2:] == [("rx_drainer_stop",), ("dispose",)]
    assert d._rx_drainer is None


def test_firmware_running_only_when_com_reg0_is_1():
    assert FirmwareUploader(FakeTransport({MT_MCU_COM_REG0: 1})).firmware_running()
    assert not FirmwareUploader(FakeTransport({MT_MCU_COM_REG0: 3})).firmware_running()


def test_pse_ctrl_written_once_before_upload_and_again_after_a_failed_one(sleeps):
    t = FakeTransport({MT_MCU_COM_REG0: 0})
    with pytest.raises(FirmwareError):
        FirmwareUploader(t).load_firmware(FW_FILE_PRIMARY)
    pse = [i for i, op in enumerate(t.ops) if op == ("wr", MT_FCE_PSE_CTRL, 1)]
    assert pse == [t.ops.index(("wr", MT_TX_CPU_FROM_FCE_BASE_PTR, 0x400230)) - 1, len(t.ops) - 1]


def test_wait_fw_ready_reads_com_reg0_101_times_10_ms_apart(sleeps):
    t = FakeTransport({MT_MCU_COM_REG0: 0})
    with pytest.raises(FirmwareError):
        FirmwareUploader(t).wait_fw_ready()
    assert t.ops.count(("rd", MT_MCU_COM_REG0)) == 101
    assert set(sleeps) == {0.010}


def test_set_wlan_state_polls_cmb_ctrl_201_times_without_sleeping(sleeps):
    t = FakeTransport({MT_CMB_CTRL: 0})
    FirmwareUploader(t).chip_onoff(enable=True, reset=False)
    assert t.ops.count(("rd", MT_CMB_CTRL)) == 201
    assert sleeps == []


def test_chip_onoff_reset_cycle_does_not_sleep(sleeps):
    t = FakeTransport({MT_WLAN_FUN_CTRL: MT_WLAN_FUN_CTRL_WLAN_EN})
    FirmwareUploader(t).chip_onoff(enable=True, reset=True)
    assert sleeps == []
