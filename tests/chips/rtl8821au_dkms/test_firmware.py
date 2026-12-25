import pytest

from wifit3.chips.rtl8821au_dkms import constants as C
from wifit3.chips.rtl8821au_dkms import firmware
from wifit3.chips.rtl8821au_dkms.efuse import HAL_VERSION
from wifit3.chips.rtl8821au_dkms.pwrseq import PWR_CUT_A_MSK, PWR_CUT_TESTCHIP_MSK

_NORMAL = HAL_VERSION(C.NORMAL_CHIP, C.CHIP_VENDOR_TSMC, 0)


def test_download_firmware_rewrites_the_image_after_a_failed_page_write(mocker):
    t = mocker.Mock()
    t.read8.return_value = 0
    t.read32.return_value = C.FWDL_ChkSum_rpt | C.WINTINI_RDY
    t.writeN.side_effect = [False, True]
    fw_blob = bytes(C.FW_HEADER_SIZE + 196)
    assert firmware.download_firmware(t, fw_blob, delay=lambda s: None) is True
    assert t.writeN.call_count == 2

def test_download_firmware_logs_each_step(mocker, caplog):
    t = mocker.Mock()
    t.read8.return_value = 0
    t.read32.return_value = C.FWDL_ChkSum_rpt | C.WINTINI_RDY
    t.writeN.side_effect = [False, True]
    with caplog.at_level("INFO"):
        firmware.download_firmware(t, bytes(C.FW_HEADER_SIZE + 196), delay=lambda s: None)
    assert caplog.messages[0] == "_BlockWrite_8812 phase 1 i:0"
    assert caplog.messages[1].startswith("polling_fwdl_chksum: Checksum report OK! (1, ")
    assert caplog.messages[2].startswith("_FWFreeToGo8812: Polling FW ready OK! (1, ")
    assert caplog.messages[3].startswith("FWDL success. write_fw:2, ")


class _Wire:
    """Records (op, width, addr, value); each read pops `reads[addr]`, the last value repeats."""

    def __init__(self, reads):
        self.reads = reads
        self.ops = []

    def _read(self, width, a):
        values = self.reads.get(a, [0])
        v = values.pop(0) if len(values) > 1 else values[0]
        self.ops.append(("R", width, a, v))
        return v

    def read8(self, a):
        return self._read(8, a)

    def read32(self, a):
        return self._read(32, a)

    def write8(self, a, v):
        self.ops.append(("W", 8, a, v))

    def write16(self, a, v):
        self.ops.append(("W", 16, a, v))

    def write32(self, a, v):
        self.ops.append(("W", 32, a, v))


def test_bring_up_reads_sys_clkr_and_cr_then_skips_hw_reset_when_fw_stopped(monkeypatch):
    monkeypatch.setattr(firmware, "power_on", lambda t, version_id, delay: None)
    monkeypatch.setattr(firmware, "init_llt", lambda t: None)
    monkeypatch.setattr(firmware, "init_drop_incorrect_bulkout", lambda t: None)
    monkeypatch.setattr(firmware, "download_firmware", lambda t, fw, delay: True)
    t = _Wire({C.REG_MCUFWDL: [0x46]})
    assert firmware.bring_up(t, b"", _NORMAL) is True
    assert t.ops == [("R", 8, C.REG_SYS_CLKR + 1, 0), ("R", 8, C.REG_CR, 0),
                     ("R", 8, C.REG_MCUFWDL, 0x46)]


def test_hw_reset_runs_when_fw_running():
    t = _Wire({
        C.REG_MCUFWDL: [0xC6],
        C.REG_RSV_CTRL: [0x0E, 0x0C],
        C.REG_RSV_CTRL + 1: [0x83, 0x82],
        C.REG_SYS_FUNC_EN + 1: [0xD5, 0x41, 0x51],
        C.rFPGA0_XCD_RFPara: [0x01000100],
        C.REG_SYS_FUNC_EN: [0xE3],
        C.REG_APS_FSMCO + 1: [0x01, 0x03, 0x02, 0x00],
    })
    firmware.rtl8812au_hw_reset(t)
    assert t.ops == [
        ("R", 8, C.REG_MCUFWDL, 0xC6),
        # _8051Reset8812, 8821 branch
        ("R", 8, C.REG_RSV_CTRL, 0x0E), ("W", 8, C.REG_RSV_CTRL, 0x0C),
        ("R", 8, C.REG_RSV_CTRL + 1, 0x83), ("W", 8, C.REG_RSV_CTRL + 1, 0x82),
        ("R", 8, C.REG_SYS_FUNC_EN + 1, 0xD5), ("W", 8, C.REG_SYS_FUNC_EN + 1, 0xD1),
        ("R", 8, C.REG_RSV_CTRL, 0x0C), ("W", 8, C.REG_RSV_CTRL, 0x0C),
        ("R", 8, C.REG_RSV_CTRL + 1, 0x82), ("W", 8, C.REG_RSV_CTRL + 1, 0x83),
        ("W", 8, C.REG_SYS_FUNC_EN + 1, 0xD5),
        ("W", 8, C.REG_MCUFWDL, 0x00),
        ("R", 32, C.rFPGA0_XCD_RFPara, 0x01000100), ("W", 32, C.rFPGA0_XCD_RFPara, 0x01000140),
        ("R", 8, C.REG_SYS_FUNC_EN, 0xE3), ("W", 8, C.REG_SYS_FUNC_EN, 0xE0),
        ("W", 8, C.REG_RF_CTRL, 0x00),
        ("W", 16, C.REG_CR, 0x0000),
        ("R", 8, C.REG_APS_FSMCO + 1, 0x01), ("W", 8, C.REG_APS_FSMCO + 1, 0x03),
        ("R", 8, C.REG_APS_FSMCO + 1, 0x03), ("R", 8, C.REG_APS_FSMCO + 1, 0x02),
        ("R", 8, C.REG_APS_FSMCO + 1, 0x00), ("W", 8, C.REG_APS_FSMCO + 1, 0x01),
        ("R", 8, C.REG_SYS_FUNC_EN + 1, 0x41), ("W", 8, C.REG_SYS_FUNC_EN + 1, 0x41),
        ("R", 8, C.REG_SYS_FUNC_EN + 1, 0x51), ("W", 8, C.REG_SYS_FUNC_EN + 1, 0xD1),
    ]


def test_rtl8812au_hal_deinit_bt_exist_skips_gpio_muxcfg_and_restores_fsmco_bit15(mocker):
    t = mocker.Mock()
    t.read8.return_value = 0
    t.read16.return_value = 0x8012
    firmware.rtl8812au_hal_deinit(t, bBtExist=True, bFWReady=False)
    assert mocker.call.read16(C.REG_GPIO_MUXCFG) not in t.method_calls
    assert t.method_calls[:2] == [mocker.call.write32(0x00B4, 0xFFFFFFFF), mocker.call.write32(0x00BC, 0xFFFFFFFF)]
    assert mocker.call.read8(C.REG_RSV_CTRL) not in t.method_calls     # no _8051Reset8812 without bFWReady
    assert t.method_calls[-2:] == [mocker.call.read16(C.REG_APS_FSMCO), mocker.call.write16(C.REG_APS_FSMCO, 0x8012)]


def test_hal_poweroff_8812au_finishes_after_a_polling_timeout(mocker):
    t = mocker.Mock()
    t.read8.side_effect = lambda a: 0xFF if a == 0x05F8 else 0x80    # TX never drains; RAM_DL_SEL set
    t.read16.return_value = 0
    firmware.hal_poweroff_8812au(t, bFWReady=True)
    assert mocker.call.write8(C.REG_RSV_CTRL + 1, 0x80) in t.method_calls   # _8051Reset8812
    assert mocker.call.write8(C.REG_MCUFWDL, 0x00) in t.method_calls
    assert t.method_calls[-1] == mocker.call.write8(0x004A, 0x81)            # CARD_DISABLE flow ran


def test_power_on_raises_on_a_polling_timeout(mocker):
    mocker.patch.object(firmware, "hal_pwr_seq_cmd_parsing", return_value=False)
    with pytest.raises(IOError, match="run power on flow fail"):
        firmware.power_on(mocker.Mock(), _NORMAL)


@pytest.mark.parametrize("ChipType, cut", [(C.NORMAL_CHIP, PWR_CUT_A_MSK), (C.TEST_CHIP, PWR_CUT_TESTCHIP_MSK)])
def test_power_on_test_chip_mask(mocker, ChipType, cut):
    parsing = mocker.patch.object(firmware, "hal_pwr_seq_cmd_parsing", return_value=True)
    t = mocker.Mock()
    t.read8.return_value = 0
    t.read16.return_value = 0
    firmware.power_on(t, HAL_VERSION(ChipType, C.CHIP_VENDOR_TSMC, 0))
    assert parsing.call_args.args[1] == cut
