"""mt76x0u_probe + mt76x0u_init_hardware through mt76x0u_load_firmware (mt76x0/usb.c, usb_mcu.c)."""
import errno
import hashlib
import struct
from unittest.mock import MagicMock

import pytest
import usb.core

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
    MT_FCE_DMA_LEN,
    MT_FCE_PSE_CTRL,
    MT_MAC_CSR0,
    MT_MAC_SYS_CTRL,
    MT_MCU_COM_REG0,
    MT_TX_CPU_FROM_FCE_BASE_PTR,
    MT_WLAN_FUN_CTRL,
    MT_WLAN_FUN_CTRL_WLAN_CLK_EN,
    MT_WLAN_FUN_CTRL_WLAN_EN,
    MT7610E_FIRMWARE,
    MT7610U_FIRMWARE,
    MT_VEND_DEV_MODE,
)
from wifit3.chips.mt76x0u.driver import MT76x0UDriver
from wifit3.chips.mt76x0u.firmware import FirmwareError, FirmwareUploader
from wifit3.chips.mt76x0u.transport import MT76x0UTransport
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
        self.bulk_frames: list[tuple[bytes, int]] = []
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

    def mt76u_vendor_request(self, req, req_type, val, offset, buf):
        self.ops.append(("dev_mode", val))
        return len(buf)

    def dispose(self) -> None:
        self.ops.append(("dispose",))

    def bulk_out(self, ep: int, data: bytes, timeout_ms=None) -> int:
        self.ops.append(("bulk_out", ep))
        self.bulk_frames.append((data, timeout_ms))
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
        await d._bringup()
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
        await _driver(monkeypatch, t)._bringup()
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
        FirmwareUploader(t).load_firmware()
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


def _usb_transport(monkeypatch, ctrl_transfer) -> MT76x0UTransport:
    monkeypatch.setattr("wifit3.chips.mt76x0u.transport.time.sleep", lambda s: None)
    dev = MagicMock()
    dev.ctrl_transfer.side_effect = ctrl_transfer
    return MT76x0UTransport(dev)


def test_a_failed_fw_reset_does_not_raise(monkeypatch):
    """mt76x02_usb_mcu.c:207-212: the vendor request's return is ignored."""
    def ctrl_transfer(**kwargs):
        raise usb.core.USBError("pipe", errno=errno.EPIPE)

    t = _usb_transport(monkeypatch, ctrl_transfer)
    FirmwareUploader(t).fw_reset()
    assert t.dev.ctrl_transfer.call_count == 10


def test_ivb_returning_32_of_64_bytes_polls_com_reg0_instead_of_raising(monkeypatch, sleeps):
    """mt76x0/usb_mcu.c:47-53: only err < 0 fails; a short count goes on to mt76_poll_msec."""
    def ctrl_transfer(bmRequestType, bRequest, wValue, wIndex, data_or_wLength, timeout):
        if bRequest == MT_VEND_DEV_MODE:
            return 32
        return struct.pack("<I", 1)

    t = _usb_transport(monkeypatch, ctrl_transfer)
    uploader = FirmwareUploader(t)
    uploader.trigger_ivb(bytes(64))
    assert uploader.wait_fw_ready() == 1


def test_ivb_request_that_fails_every_retry_is_a_firmware_error(monkeypatch):
    def ctrl_transfer(**kwargs):
        raise usb.core.USBError("pipe", errno=errno.EPIPE)

    with pytest.raises(FirmwareError):
        FirmwareUploader(_usb_transport(monkeypatch, ctrl_transfer)).trigger_ivb(bytes(64))


def test_chunk_msg_len_is_unpadded_and_the_bulk_is_4_plus_roundup_len_plus_4_with_1000_ms_timeout(sleeps):
    """mt76x02_usb_mcu.c:223-239: MSG_LEN = len; DMA_LEN and data_len use roundup(len, 4)."""
    t = FakeTransport({})
    FirmwareUploader(t)._upload_section(b"\x11" * 6, 0x40, "ILM", 0.0, 1.0)
    frame, timeout_ms = t.bulk_frames[0]
    assert len(frame) == 4 + 8 + 4
    assert struct.unpack_from("<I", frame)[0] & 0xFFFF == 6
    assert frame[4:14] == b"\x11" * 6 + bytes(4)
    assert ("single_wr", MT_FCE_DMA_LEN, 8 << 16) in t.ops
    assert timeout_ms == 1000


def test_shipped_firmware_is_the_linux_firmware_files_under_the_c_names():
    """mt76x0/mt76x0.h:23, :26; sha256 of linux-firmware mediatek/mt7610{e,u}.bin."""
    expected = {
        MT7610E_FIRMWARE: "538d08c08f8fb5aa05cacf34e49aeb307e8b2dc094407fc655fbf3580c893953",
        MT7610U_FIRMWARE: "5a4268e9021bb587426ba624b425f1e660bfc82cd63b36ad3ce6fb9ce6751760",
    }
    for name, sha256 in expected.items():
        fw = (firmware.ASSETS_DIR / name).read_bytes()
        assert hashlib.sha256(fw).hexdigest() == sha256
        FirmwareUploader.parse_fw_header(fw)
    assert firmware.mt76x0_get_firmware() == (firmware.ASSETS_DIR / MT7610E_FIRMWARE).read_bytes()


def test_get_firmware_falls_back_to_mt7610u_when_mt7610e_is_missing(monkeypatch, tmp_path):
    """mt76x0/usb_mcu.c:75-80."""
    (tmp_path / MT7610U_FIRMWARE).write_bytes(b"mt7610u")
    monkeypatch.setattr(firmware, "ASSETS_DIR", tmp_path)
    assert firmware.mt76x0_get_firmware() == b"mt7610u"


def test_firmware_version_patch_level_is_fw_ver_and_0xf():
    """mt76x0/usb_mcu.c:117-121: (val >> 12) & 0xf, (val >> 8) & 0xf, val & 0xf."""
    fw = struct.pack("<IIHH4s16s", 0x44, 0, 0, 0x0123, bytes(4), bytes(16)) + bytes(0x44)
    assert FirmwareUploader.parse_fw_header(fw)["fw_ver_str"] == "0.1.03"
