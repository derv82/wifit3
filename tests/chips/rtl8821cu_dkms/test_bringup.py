"""Probe failures (chip id, cut, EFUSE), the USB EFUSE mask, the hal_read_mac_hidden_rpt timeout, the
rtl8821c_power_off card-disable failure, the FW download failure paths, and the bulk-OUT count and
link-speed tables, through connect()."""
import logging

import pytest

from tests.chips.rtl8821cu_dkms.test_no_bt_smoke import _drive, _efuse_phys_map, _FakeTransport, _pack_block
from wifit3.chips.rtl8821cu_dkms import efuse, firmware, tx
from wifit3.chips.rtl8821cu_dkms.driver import Rtl8821cuDkmsDriver
from wifit3.chips.rtl8821cu_dkms.transport import RTW_USB_SPEED_1_1, RTW_USB_SPEED_3, rtw_halmac_usb_get_bulkout_id
from wifit3.errors import BringUpError


def _driver(t: _FakeTransport) -> Rtl8821cuDkmsDriver:
    driver = Rtl8821cuDkmsDriver(object())
    driver.transport = t
    return driver


def test_mac_hidden_rpt_timeout_acks_powers_off_then_fails(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr("time.sleep", lambda s: clock.__setitem__(0, clock[0] + s))
    monkeypatch.setattr("time.monotonic", lambda: clock[0])
    t = _FakeTransport(_efuse_phys_map())
    t._READS = {**t._READS, 0x01A0: 0x00}       # C2HEVT never reaches C2H_MAC_HIDDEN_RPT

    with pytest.raises(RuntimeError, match=r"Fail! \(80, 800ms\), fwdl:1, id:0x00"):
        _drive(_driver(t).connect())

    # hal_com.c:1599-1611: C2H_DBG, then rtw_hal_power_off's card_dis_flow (0x93=0xC4 first row).
    defeature = t.writes.index(("W8", 0x01A0, 0xFD))
    tail = t.writes[defeature:]
    c2h_dbg = tail.index(("W8", 0x01A0, 0x00))
    assert ("W8", 0x0093, 0xC4) in tail[c2h_dbg:]


def test_card_dis_polling_timeout_logs_and_bringup_continues(monkeypatch, caplog):
    monkeypatch.setattr("time.sleep", lambda *a, **k: None)
    t = _FakeTransport(_efuse_phys_map())
    t._READS = {**t._READS, 0x0005: 0x02}       # ACT_TO_CARDEMU polls 0x05[1] == 0: never clears

    with caplog.at_level(logging.ERROR):
        assert _drive(_driver(t).connect()) is True
    assert "Power OFF Fail!!" in caplog.text


@pytest.mark.parametrize("reads, stage", [
    ({0x00FC: 0x0A}, "chip-id"),    # halmac_api.c:525-541: SYS_CFG2 other than CHIP_ID_HW_DEF_8821C
    ({0x00F1: 0x60}, "chip-ver"),   # halmac_common_88xx.c:3203-3204: chip_ver 6 is past F-cut
])
def test_chip_id_or_cut_fails_probe_before_any_write(reads, stage):
    t = _FakeTransport(_efuse_phys_map())
    t._READS = {**t._READS, **reads}

    with pytest.raises(BringUpError) as err:
        _drive(_driver(t).connect())
    assert err.value.stage == stage
    assert t.writes == []


def test_autoload_fail_skips_efuse_dump_and_fails_probe():
    t = _FakeTransport(_efuse_phys_map())
    t._READS = {**t._READS, 0x000A: 0x00}       # AUTOLOAD_SUS clear: rtl8821c_ops.c:475 autoload fail

    with pytest.raises(BringUpError, match="Empty EFUSE with unknown REF type!!"):
        _drive(_driver(t).connect())
    # rtw_efuse.c:3213: no bank switch / 0x30 dump; the 0xFF map fails Hal_ReadRFEType (:404-409).
    assert t.writes == []


def test_unfused_rfe_byte_fails_probe_before_power_on():
    id_only = _pack_block(0, {0: (0x29, 0x81)})                 # valid map, 0xCA stays 0xFF
    t = _FakeTransport(id_only + b"\xff" * (efuse.EFUSE_SIZE_8821C - len(id_only)))

    with pytest.raises(BringUpError, match="Empty EFUSE with unknown REF type!!"):
        _drive(_driver(t).connect())
    assert ("W8", 0x01A0, 0xFD) not in t.writes                 # hal_read_mac_hidden_rpt never ran


def test_usb_efuse_mask_blanks_masked_logical_bytes(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda *a, **k: None)
    block = _pack_block(3, {1: (0x11, 0x22), 2: (0x33, 0x44)})   # logical 0x1A-0x1D
    t = _FakeTransport(block + _efuse_phys_map()[:-len(block)])
    driver = _driver(t)

    assert _drive(driver.connect()) is True
    # Array_MP_8821C_MUSB[1] = 0xF3: bit 0x02 (0x1A-0x1B) set keeps them, bit 0x04 (0x1C-0x1D) clear masks.
    assert driver.info.log_map[0x1A:0x1E] == bytes((0x11, 0x22, 0xFF, 0xFF))


@pytest.mark.parametrize("reads", [
    {0x1208: 1 << 27},      # check_fw_chksum_88xx: DDMA_CH0CTRL CHKSUM_STS set
    {0x0205: 0x00},         # dl_rsvd_page_88xx: FIFOPAGE_CTRL_2+1 bcn-valid never set
    {0x0080: 0x0050},       # dlfw_end_flow_88xx: checksums OK, 0x80 never reaches 0xC078
])
def test_fw_download_failure_runs_dlfw_fail_and_powers_off(monkeypatch, reads):
    monkeypatch.setattr("time.sleep", lambda *a, **k: None)
    t = _FakeTransport(_efuse_phys_map())
    t._READS = {**t._READS, **reads}

    with pytest.raises(RuntimeError, match=r"Fail! \(0, \d+ms\), fwdl:0, id:0xfd"):
        _drive(_driver(t).connect())

    tail = t.writes[t.writes.index(("W8", 0x01A0, 0xFD)):]
    # halmac_fw_88xx.c:216-229 DLFW_FAIL: FWDL_EN clear, CPU enable, LTE 0x38 restored.
    lte = tail.index(("W32", 0x1700, 0xC00F0038))
    mcufw = t._READS[0x0080] & 0xFF
    assert tail[lte - 3:lte + 1] == [("W8", 0x0080, mcufw & ~1), ("W8", 0x0003, 0x04),
                                     ("W32", 0x1704, 0x00000000), ("W32", 0x1700, 0xC00F0038)]
    # hal_com.c:1581-1582: no poll and no C2H_DBG; rtw_hal_power_off's card_dis_flow still runs.
    assert ("W8", 0x01A0, 0x00) not in tail
    assert ("W8", 0x0093, 0xC4) in tail[lte:]


def test_txfifo_not_empty_retries_for_2s_then_fw_dl_fails(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr("time.sleep", lambda s: clock.__setitem__(0, clock[0] + s))
    monkeypatch.setattr("time.monotonic", lambda: clock[0])
    t = _FakeTransport(_efuse_phys_map())
    t._READS = {**t._READS, 0x041A: 0x00}       # TXPKT_EMPTY never 0xFF

    with pytest.raises(RuntimeError, match="fwdl:0") as err:
        _drive(_driver(t).connect())
    assert "Fail to wait txfifo empty!" in str(err.value.__cause__)
    assert clock[0] > 2.0                       # hal_halmac.c:3371 rtw_halmac_txfifo_wait_empty(d, 2000)
    assert ("W32", 0x1700, 0x800F0038) not in t.writes      # download_firmware_88xx never ran


def test_h2cq_compare_retries_100_dumps_then_fails(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda *a, **k: None)
    t = _FakeTransport(_efuse_phys_map())
    t._READS = {**t._READS, 0x8A00: 0x0000}     # h2cq_ele never {0x01, 0xFF}

    with pytest.raises(RuntimeError, match="fwdl:0") as err:
        _drive(_driver(t).connect())
    assert "h2cq compare!!" in str(err.value.__cause__)
    # halmac_fw_88xx.c:1086-1101: 100 dump_fifo_88xx calls, each selecting TX-FIFO page 0x78F.
    assert t.writes.count(("W16", 0x0140, 0x078F)) == 100


def test_fwen_set_clears_polls_fwff_then_restores(monkeypatch, caplog):
    monkeypatch.setattr("time.sleep", lambda *a, **k: None)
    t = _FakeTransport(_efuse_phys_map())
    t._READS = {**t._READS, 0x0601: 0x80, 0x029C: 0x0001}   # BIT_FWEN set, FWFF_CTRL != FWFF_PKT_INFO

    with caplog.at_level(logging.ERROR):
        assert _drive(_driver(t).connect()) is True
    # halmac_init_8821c.c:440-454: FWEN cleared, fwff poll fails (logged, init goes on), CR, FWEN restored.
    assert "polling fwff empty fail" in caplog.text and "fwff is not empty" in caplog.text
    clear = t.writes.index(("W8", 0x0601, 0x00))
    assert t.writes[clear:clear + 6] == [("W8", 0x0601, 0x00), ("W8", 0x0100, 0x00), ("W16", 0x029C, 0x0000),
                                         ("W8", 0x0100, 0xFF), ("W8", 0x0601, 0x80), ("W32", 0x1330, 1 << 31)]


def test_h2c_free_space_not_8_pages_fails_init(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda *a, **k: None)
    t = _FakeTransport(_efuse_phys_map())
    t._READS = {**t._READS, 0x10D4: 0x10}       # H2C_PKT_WRITEADDR 16 B past H2C_PKT_READADDR

    # halmac_init_8821c.c:858-864: buf_fs 1024 - 16 != h2cq_size 1024 -> HALMAC_RET_GET_H2C_SPACE_ERR;
    # the probe's rtw_halmac_dlfw -> init_mac_flow (hal_halmac.c:3993) fails the FW download.
    with pytest.raises(RuntimeError, match="fwdl:0") as err:
        _drive(_driver(t).connect())
    assert "get h2c free space error!" in str(err.value.__cause__)
    assert ("W8", 0x0100, 0xFF) in t.writes
    assert ("W32", 0x1330, 1 << 31) in t.writes


@pytest.mark.parametrize("RtOutPipe, txdma_pq_map, fifopage_info, mgnt_bulkout_id", [
    # HALMAC_RQPN_2BULKOUT_8821C / HALMAC_PG_NUM_2BULKOUT_8821C (halmac_init_8821c.c:184-186, 288): MG -> HQ
    ([0x05, 0x06], 0xFEA0, [16, 0, 16, 0, 460 - 16 - 0 - 16 - 0 - 1], 0),
    # HALMAC_RQPN_4BULKOUT_8821C / HALMAC_PG_NUM_4BULKOUT_8821C (halmac_init_8821c.c:230-232, 310): MG -> EXQ
    ([0x05, 0x06, 0x08, 0x09], 0xC5A0, [16, 16, 16, 14, 460 - 16 - 16 - 16 - 14 - 1], 3),
])
def test_bulkout_count_selects_the_rqpn_and_page_tables(monkeypatch, RtOutPipe, txdma_pq_map, fifopage_info,
                                                       mgnt_bulkout_id):
    monkeypatch.setattr("time.sleep", lambda *a, **k: None)
    t = _FakeTransport(_efuse_phys_map())
    t.RtOutPipe = RtOutPipe

    assert _drive(_driver(t).connect()) is True
    assert ("W16", 0x010C, txdma_pq_map) in t.writes
    # REG_FIFOPAGE_INFO_1..5 = hq, lq, nq, exq, pubq (acq 460 - the table's pages - gap)
    info = [op[2] for op in t.writes if op[0] == "W16" and op[1] in (0x0230, 0x0234, 0x0238, 0x023C, 0x0240)]
    assert info[-5:] == fifopage_info
    mgnt = tx.build_mgnt_txdesc(t, bytes(24), qsel=0x12)
    assert rtw_halmac_usb_get_bulkout_id(t, mgnt) == mgnt_bulkout_id


@pytest.mark.parametrize("usb_speed, UsbBulkOutSize", [(RTW_USB_SPEED_1_1, 64), (RTW_USB_SPEED_3, 1024)])
def test_link_speed_selects_the_bulk_out_size(monkeypatch, usb_speed, UsbBulkOutSize):
    monkeypatch.setattr("time.sleep", lambda *a, **k: None)
    t = _FakeTransport(_efuse_phys_map())
    t.usb_speed = usb_speed

    assert _drive(_driver(t).connect()) is True
    assert t.UsbBulkOutSize == UsbBulkOutSize
    # rtl8821cu_halmac.c:144-158: desc + chunk a multiple of UsbBulkOutSize -> PACKET_OFFSET_SZ pad
    assert len(firmware._build_txdesc_pkt(t, bytes(UsbBulkOutSize - 48))) == UsbBulkOutSize + 8
    # rtl8821cu_xmit.c:59-66,95-103,470-476: update_txdesc keeps the pad and sets PKT_OFFSET 1
    mgnt = tx.build_mgnt_txdesc(t, bytes(UsbBulkOutSize - 48), qsel=0x12)
    assert len(mgnt) == UsbBulkOutSize + 8
    assert (int.from_bytes(mgnt[0x04:0x08], "little") >> 24) & 0x1F == 1
    assert len(tx.build_mgnt_txdesc(t, bytes(UsbBulkOutSize - 47), qsel=0x12)) == UsbBulkOutSize + 1
