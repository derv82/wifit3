"""Hardware-free regression for the RTL8822BU (DKMS) firmware blob + header parse.

The shipped blob is the morrownr ``array_mp_8822b_fw_nic`` (v30.20, 161240 B); the
full byte-for-byte download verification lives in the pcap gate
(``scripts/chips/rtl8822bu_dkms/verify_pcap.py``) once the iDDMA download is wired.
"""
import math
from unittest.mock import MagicMock, call

from wifit3.chips.rtl8822bu_dkms import firmware
import pytest

from wifit3.chips.rtl8822bu_dkms.chipid import ChipVersion
from wifit3.chips.rtl8822bu_dkms.transport import HalmacH2cInfo

from wifit3.chips.rtl8822bu_dkms.constants import (
    C2H_DBG,
    REG_C2HEVT_MSG_NORMAL,
    REG_FW_DBG7,
    REG_H2C_PKT_READADDR,
    REG_H2C_PKT_WRITEADDR,
    REG_HMEBOX0,
    REG_HMEBOX_E0,
    REG_HMETFR,
    REG_MCUFW_CTRL,
    REG_SYS_FUNC_EN,
    REG_TXPKT_EMPTY,
    RF_1T1R,
    RF_TYPE_1T1R,
)


def _hal_state(t: MagicMock) -> None:
    t.h2c_info = HalmacH2cInfo(buf_fs=1024, buf_size=1024)
    t.version_id = ChipVersion(CUTVersion=3, RFType=RF_TYPE_1T1R)
    t.rf_type = RF_1T1R
    t.trx_path_bmp = 0
    t.PackageType = 0


def test_blob_loads_with_expected_size():
    blob = firmware.load_firmware_blob()
    assert len(blob) == 161240
    # WLAN_FW signature word (chip id) and version 30.20.
    assert blob[0] | (blob[1] << 8) == 0x8822
    assert (blob[4], blob[6]) == (30, 20)


def test_header_parse_matches_blob():
    h = firmware.parse_fw_header(firmware.load_firmware_blob())
    # sizes include the 8-byte per-segment checksum; no emem on this NIC FW.
    assert (h.dmem_size, h.imem_size, h.emem_size) == (11216, 149960, 0)
    # addresses have the BIT(31) flag masked off (raw 0x80200000 / 0x80000000).
    assert (h.dmem_addr, h.imem_addr) == (0x00200000, 0x00000000)
    # header (64) + dmem + imem + emem accounts for every byte.
    assert 64 + h.dmem_size + h.imem_size + h.emem_size == 161240


def test_mac_hidden_rpt_poll_gives_up_after_800_ms_of_10_ms_sleeps(monkeypatch):
    sleeps = []
    monkeypatch.setattr(firmware.time, "sleep", sleeps.append)
    monkeypatch.setattr(firmware.time, "monotonic", lambda: math.fsum(sleeps))
    t = MagicMock()
    t.read8.return_value = 0

    firmware.read_mac_hidden_rpt(t)

    assert t.read8.call_args_list == [call(REG_C2HEVT_MSG_NORMAL)] * 80
    assert sleeps == [0.010] * 80
    assert t.write8.call_args_list == [call(REG_C2HEVT_MSG_NORMAL, C2H_DBG)]


def test_txfifo_not_empty_waits_2_s_of_2_ms_sleeps_then_dumps_11_regs(monkeypatch):
    sleeps = []
    monkeypatch.setattr(firmware.time, "sleep", sleeps.append)
    monkeypatch.setattr(firmware.time, "monotonic", lambda: math.fsum(sleeps))
    t = MagicMock()
    t.surprise_removed = False
    t.read8.return_value = 0

    with pytest.raises(RuntimeError):
        firmware.download(t, firmware.load_firmware_blob())

    assert t.read8.call_args_list == [call(REG_TXPKT_EMPTY)] * 1002
    assert sleeps == [0.002] * 1001
    assert t.read32.call_args_list == [call(r) for r in (
        0x210, 0x230, 0x234, 0x238, 0x23C, 0x240, 0x418, 0x10FC, 0x10F8, 0x11F4, 0x11F8)]
    assert t.write8.call_args_list == []


def test_fw_ready_timeout_polls_5001_times_then_dlfw_fail_and_debug_dump(monkeypatch):
    sleeps = []
    monkeypatch.setattr(firmware.time, "sleep", sleeps.append)
    t = MagicMock()
    t.surprise_removed = False
    t.read8.return_value = 0xFF
    t.read16.return_value = 0x0050
    t.read32.return_value = 0

    with pytest.raises(RuntimeError, match="0xC078"):
        firmware.download(t, firmware.load_firmware_blob())

    mcufw_reads = [c for c in t.read16.call_args_list if c == call(REG_MCUFW_CTRL)]
    assert len(mcufw_reads) == 1 + 1 + 5001 + 2      # start_dlfw, end-flow chksum, poll, debug x2
    assert call(REG_FW_DBG7) in t.read32.call_args_list
    writes = t.write8.call_args_list
    i = writes.index(call(REG_MCUFW_CTRL, 0xFE))
    assert writes[i + 1] == call(REG_SYS_FUNC_EN + 1, 0xFF)
    assert writes[i + 2:] == [call(0x3A, 0x28), call(0xF6, 0x1)]
    assert sleeps == [10]


def test_hmebox_busy_reads_101_times_1_ms_apart_then_raises(monkeypatch):
    sleeps = []
    monkeypatch.setattr(firmware.time, "sleep", sleeps.append)
    t = MagicMock()
    t.surprise_removed = False
    t.LastHMEBoxNum = 0
    _hal_state(t)
    t.read8.return_value = 0x01
    t.read16.return_value = 0
    t.read32.return_value = 0x0000FF01

    with pytest.raises(RuntimeError):
        firmware.send_general_info(t, 0, 0, 0, 0)

    hmetfr_reads = [c for c in t.read8.call_args_list if c == call(REG_HMETFR)]
    assert len(hmetfr_reads) == 101 + 1
    assert sleeps == [0.001] * 101


def test_reg_h2c_rotates_the_hmebox_mod_4():
    t = MagicMock()
    t.surprise_removed = False
    t.LastHMEBoxNum = 3
    _hal_state(t)
    t.read8.return_value = 0x00
    t.read16.return_value = 0
    t.read32.return_value = 0x0000FF01

    firmware.send_general_info(t, 0, 0, 0, 0)
    firmware.send_general_info(t, 0, 0, 0, 0)

    assert [c.args[0] for c in t.write32.call_args_list] == [
        REG_HMEBOX_E0 + 12, REG_HMEBOX0 + 12, REG_HMEBOX_E0, REG_HMEBOX0]
    assert t.LastHMEBoxNum == 1


def test_full_h2c_ring_rereads_free_space_100_times_then_fails():
    t = MagicMock()
    t.surprise_removed = False
    _hal_state(t)
    t.h2c_info.buf_fs = 32
    t.read32.return_value = 0                                 # hw_wptr == fw_rptr: buf_fs stays buf_size
    t.h2c_info.buf_size = 32

    with pytest.raises(RuntimeError, match="H2C_SPACE_FULL"):
        firmware.send_general_info(t, 0, 0, 0, 0)

    assert t.read32.call_args_list == [call(REG_H2C_PKT_WRITEADDR), call(REG_H2C_PKT_READADDR)] * 100
    assert t.bulk_out.call_args_list == [] and t.usb_write_port.call_args_list == []

