"""rt2800_probe_rt / rt2800_init_eeprom -ENODEV paths (rt2800lib.c:12002-12024, 11182-11233), the rf3xxx
tune and the SW antenna-diversity port. No hardware: a recording fake dev captures the control writes."""
from __future__ import annotations

import pytest

from wifit3.chips.rt3070 import chan, mac, constants as C
from wifit3.chips.rt3070.driver import RT3070Driver
from wifit3.chips.rt3070.eeprom import parse_eeprom, validate_eeprom
from wifit3.chips.rt3070.state import DrvData
from wifit3.chips.rt3070.transport import RT3070Transport
from wifit3.errors import BringUpError


class RecordingDev:
    """Fake usb.core.Device: reads return zeros (regbusy 'not busy'), writes are recorded as
    (register-address, 32-bit LE value)."""

    def __init__(self):
        self.writes: list[tuple[int, int]] = []

    def ctrl_transfer(self, rt, req, val, idx, data_or_len, timeout=None):
        if rt & 0x80:                                        # IN / read
            n = data_or_len if isinstance(data_or_len, int) else len(data_or_len)
            return b"\x00" * n
        data = bytes(data_or_len)
        if data:                                             # skip DEVICE_MODE (no data phase)
            self.writes.append((idx, int.from_bytes(data, "little")))
        return len(data)

    def value_at(self, addr: int) -> int | None:
        for a, v in self.writes:
            if a == addr:
                return v
        return None


def _eeprom(*, nic0: int = 0x0511, nic1: int = 0x0000, chip_id: int = 0x0000) -> bytes:
    """512-byte EEPROM image with the words the resolver / config path read. Default nic0 =
    RF3020 (0x05), 1T1R — the reference layout."""
    buf = bytearray(512)
    buf[0:2] = chip_id.to_bytes(2, "little")                              # EEPROM_CHIP_ID (word0)
    buf[C.EEPROM_NIC_CONF0 * 2:C.EEPROM_NIC_CONF0 * 2 + 2] = nic0.to_bytes(2, "little")
    buf[C.EEPROM_NIC_CONF1 * 2:C.EEPROM_NIC_CONF1 * 2 + 2] = nic1.to_bytes(2, "little")
    return bytes(buf)


# --- probe_rt / init_eeprom ------------------------------------------------

def test_probe_rt_fails_outside_rt_supported():
    with pytest.raises(BringUpError, match="Invalid RT chipset 0x0000, rev 0000 detected"):
        mac.probe_rt(RT3070Transport(RecordingDev()))


def test_init_eeprom_takes_rf_from_nic_conf0_not_chip_id():
    assert parse_eeprom(_eeprom(nic0=0x0511, chip_id=0x3070), 0).rf == C.RF3020


@pytest.mark.parametrize("nic0", [0x0011, 0x0A11, 0x0E11])   # RF_TYPE 0, 0xA (RF2853), 0xE: not in the switch
def test_init_eeprom_unknown_rf_fails_probe(nic0):
    rf = (nic0 >> 8) & 0xF
    with pytest.raises(BringUpError, match=f"Invalid RF chipset 0x{rf:04x} detected"):
        parse_eeprom(_eeprom(nic0=nic0), 0)



# --- validate_eeprom --------------------------------------------------------

@pytest.mark.parametrize("mac", [bytes(6), bytes([0x01, 0, 0, 0, 0, 0x01])])
def test_validate_eeprom_invalid_mac_gets_random_local_unicast(mac):
    buf = bytearray(C.EEPROM_SIZE)
    buf[C.EEPROM_MAC_ADDR_0 * 2:C.EEPROM_MAC_ADDR_0 * 2 + 6] = mac
    out, _ = validate_eeprom(bytes(buf))
    new = out[C.EEPROM_MAC_ADDR_0 * 2:C.EEPROM_MAC_ADDR_0 * 2 + 6]
    assert any(new) and new[0] & 0x01 == 0 and new[0] & 0x02 == 0x02   # eth_random_addr


def test_validate_eeprom_nic_conf0_ffff_sets_fields_on_ffff():
    """rt2800lib.c:11049-11054: RXPATH 2, TXPATH 1, RF_TYPE RF2820 set on 0xffff."""
    buf = bytearray(_eeprom(nic0=0xFFFF))
    buf[C.EEPROM_MAC_ADDR_0 * 2] = 0x02
    out, _ = validate_eeprom(bytes(buf))
    nic0 = out[C.EEPROM_NIC_CONF0 * 2] | (out[C.EEPROM_NIC_CONF0 * 2 + 1] << 8)
    assert nic0 == 0xF112


def test_validate_eeprom_txmixer_gain_24g_before_rssi_bg2_clamp():
    buf = bytearray(C.EEPROM_SIZE)
    buf[C.EEPROM_MAC_ADDR_0 * 2] = 0x02
    buf[C.EEPROM_TXMIXER_GAIN_BG * 2] = 0x0B            # OFFSET2 11 > 10: clamped to 0 after the read
    out, txmixer_gain_24g = validate_eeprom(bytes(buf))
    assert txmixer_gain_24g == 0x0B & C.EEPROM_TXMIXER_GAIN_BG_VAL
    assert out[C.EEPROM_RSSI_BG2 * 2] == 0


# --- config_channel ---------------------------------------------------------

def _run_config_channel(nic0: int) -> RecordingDev:
    dev = RecordingDev()
    t = RT3070Transport(dev)
    ev = parse_eeprom(_eeprom(nic0=nic0), 0)
    chip = C.ChipInfo(rt=C.RT3070, rev=C.REV_RT3070F)
    drv = DrvData(calibration_bw20=8, calibration_bw40=139, bbp25=128, bbp26=0)
    chan.config_channel(t, chip, ev, drv, channel=1, lna_gain=0)
    return dev


def _rfcsr_regnums_written(dev: RecordingDev) -> set[int]:
    nums = set()
    for addr, val in dev.writes:
        if addr == C.RF_CSR_CFG and (val & C.RF_CSR_CFG_WRITE):
            nums.add(C.get_field(val, C.RF_CSR_CFG_REGNUM))
    return nums


def test_config_channel_reference_runs_rf3xxx():
    """RF3020 reference: config_channel programs the rf3xxx RFCSRs (2,3,6,12,13,...)."""
    nums = _rfcsr_regnums_written(_run_config_channel(0x0511))
    assert {2, 3, 6, 12, 13}.issubset(nums)


def test_config_channel_rf3052_runs_rf3xxx():
    """RF3052 (0x09) passes init_eeprom; config_channel_rf3052 is not ported, so it runs rf3xxx."""
    nums = _rfcsr_regnums_written(_run_config_channel(0x0911))
    assert {2, 3, 6, 12, 13}.issubset(nums)


@pytest.mark.parametrize("nic0", [0x0500, 0x0544])   # RF3020, tx/rx chains 0 and 4
def test_config_channel_chain_count_outside_1_to_3_sets_no_pa_lna(nic0):
    """TX_PIN_CFG's PA/LNA switches have no default [SRC rt2800lib.c:4363-4406]."""
    tx_pin = _run_config_channel(nic0).value_at(C.TX_PIN_CFG)
    assert tx_pin == C.TX_PIN_CFG_RFTR_EN | C.TX_PIN_CFG_TRSW_EN


# --- SW antenna diversity (config_ant) --------------------------------------

def _run_config_ant(ant_div: int, rx_chain: int = 1) -> RecordingDev:
    dev = RecordingDev()
    t = RT3070Transport(dev)
    nic0 = 0x0500 | (rx_chain & 0xF) | ((rx_chain & 0xF) << 4)   # RF3020 + tx/rx chains
    nic1 = (ant_div << 11) & C.EEPROM_NIC_CONF1_ANT_DIVERSITY
    ev = parse_eeprom(_eeprom(nic0=nic0, nic1=nic1), 0)
    chip = C.ChipInfo(rt=C.RT3070, rev=C.REV_RT3070F)
    chan.config_ant(t, chip, ev)
    return dev


@pytest.mark.parametrize("chains", [0, 4])
def test_config_ant_chain_count_outside_1_to_3_leaves_bbp1_bbp3(chains):
    """rt2800_config_ant's switches have no default [SRC rt2800lib.c:2338-2386]."""
    dev = _run_config_ant(ant_div=0, rx_chain=chains)
    bbp_writes = [(C.get_field(v, C.BBP_CSR_CFG_REGNUM), C.get_field(v, C.BBP_CSR_CFG_VALUE))
                  for a, v in dev.writes
                  if a == C.BBP_CSR_CFG and not C.get_field(v, C.BBP_CSR_CFG_READ_CONTROL)]
    assert bbp_writes == [(3, 0), (1, 0)]


def _ant_select_ran(dev: RecordingDev) -> bool:
    host = dev.value_at(C.HOST_CMD_CSR)
    return host is not None and C.get_field(host, C.HOST_CMD_CSR_HOST_COMMAND) == C.MCU_ANT_SELECT


def test_ant_diversity_zero_skips_set_ant_diversity():
    """The reference (ANT_DIVERSITY=0) never fires MCU_ANT_SELECT or the GPIO3 write."""
    dev = _run_config_ant(ant_div=0)
    assert not _ant_select_ran(dev)
    assert dev.value_at(C.GPIO_CTRL) is None


def test_ant_diversity_antenna_a_sets_eesk1_gpio0():
    """ANT_DIVERSITY 1/2 → default_ant.rx = ANTENNA_A → eesk pin 1, GPIO3 val 0."""
    dev = _run_config_ant(ant_div=1)
    assert _ant_select_ran(dev)
    mbox = dev.value_at(C.H2M_MAILBOX_CSR)
    assert C.get_field(mbox, C.H2M_MAILBOX_CSR_ARG0) == 1        # eesk_pin
    gpio = dev.value_at(C.GPIO_CTRL)
    assert C.get_field(gpio, C.GPIO_CTRL_VAL3) == 0 and C.get_field(gpio, C.GPIO_CTRL_DIR3) == 0


def test_ant_diversity_antenna_b_sets_eesk0_gpio1():
    """ANT_DIVERSITY 3 → default_ant.rx = ANTENNA_B → eesk pin 0, GPIO3 val 1."""
    dev = _run_config_ant(ant_div=3)
    assert _ant_select_ran(dev)
    mbox = dev.value_at(C.H2M_MAILBOX_CSR)
    assert C.get_field(mbox, C.H2M_MAILBOX_CSR_ARG0) == 0        # eesk_pin
    gpio = dev.value_at(C.GPIO_CTRL)
    assert C.get_field(gpio, C.GPIO_CTRL_VAL3) == 1


# --- reset_tuner (set_vgc) ----------------------------------------------------

@pytest.mark.parametrize("lna_bg, bbp66", [(0x72, []), (0x00, [0x1C, 0x1C])])
def test_set_channel_reset_tuner_skips_a_default_vgc_of_0(lna_bg, bbp66):
    """set_vgc writes BBP66 only when the u8 VGC differs from the zeroed qual->vgc_level
    [SRC rt2800lib.c:5737, 5762, rt2x00link.c:268]."""
    buf = bytearray(_eeprom())
    buf[C.EEPROM_LNA * 2] = lna_bg
    ev = parse_eeprom(bytes(buf), 0)
    dev = RecordingDev()
    t = RT3070Transport(dev)
    chip = C.ChipInfo(rt=C.RT3070, rev=C.REV_RT3070F)
    drv = DrvData(calibration_bw20=8, calibration_bw40=139, bbp25=128, bbp26=0)
    chan.set_channel(t, chip, ev, drv, 1)
    writes = [C.get_field(v, C.BBP_CSR_CFG_VALUE) for a, v in dev.writes
              if a == C.BBP_CSR_CFG and not C.get_field(v, C.BBP_CSR_CFG_READ_CONTROL)
              and C.get_field(v, C.BBP_CSR_CFG_REGNUM) == 66]
    assert writes == bbp66


def test_set_channel_with_power_limit_caps_tx_power_at_0xc_only():
    """No regulatory domain: rt2800_compensate_txpower's reg_limit is 0 under CAPABILITY_POWER_LIMIT
    too, so each TX_PWR_CFG nibble is min(txpower + delta, 0xc) [SRC rt2800lib.c:4795-4796]."""
    buf = bytearray(_eeprom())
    buf[C.EEPROM_EIRP_MAX_TX_POWER * 2] = 0x20                            # below EIRP_MAX_TX_POWER_LIMIT
    for i in range(C.EEPROM_TXPOWER_BYRATE_SIZE + 1):
        buf[(C.EEPROM_TXPOWER_BYRATE + i) * 2:(C.EEPROM_TXPOWER_BYRATE + i) * 2 + 2] = b"__"
    ev = parse_eeprom(bytes(buf), 0)
    assert ev.power_limit
    dev = RecordingDev()
    chip = C.ChipInfo(rt=C.RT3070, rev=C.REV_RT3070F)
    drv = DrvData(calibration_bw20=8, calibration_bw40=139, bbp25=128, bbp26=0)
    chan.set_channel(RT3070Transport(dev), chip, ev, drv, 6)
    tx_pwr_cfg = (C.TX_PWR_CFG_0, C.TX_PWR_CFG_1, C.TX_PWR_CFG_2, C.TX_PWR_CFG_3, C.TX_PWR_CFG_4)
    assert [(a, v) for a, v in dev.writes if a in tx_pwr_cfg] == [(a, 0x5C5C5C5C) for a in tx_pwr_cfg]


async def test_set_channel_identical_channel_is_a_no_op():
    """ieee80211_set_monitor_channel returns on an identical chandef [SRC mac80211 cfg.c:1068-1070]."""
    dev = RecordingDev()
    d = RT3070Driver(RT3070Transport(dev))
    d._chip = C.ChipInfo(rt=C.RT3070, rev=C.REV_RT3070F)
    d._eeprom = parse_eeprom(_eeprom(), 0)
    d._drv = DrvData(calibration_bw20=8, calibration_bw40=139, bbp25=128, bbp26=0)
    await d.set_channel(6)
    writes = len(dev.writes)
    await d.set_channel(6)
    assert len(dev.writes) == writes
