"""Generalization tests for the rt5370 (RT5390) driver: prove it decodes + tunes for
ANY 148f:5370 EEPROM burn (RF chip, chain count, BT-coex), not just the captured
reference (RF5370, 1T1R, non-BT, rev-F). The cold-boot wire byte-identity is the job of
scripts/chips/rt5370/verify_pcap.py; these cover the runtime-EEPROM branches it can't (its
capture only ever shows the one card)."""
from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from wifit3.chips.rt5370 import chan, mac
from wifit3.chips.rt5370 import constants as C
from wifit3.chips.rt5370.constants import ChipInfo, get_field
from wifit3.chips.rt5370.driver import RT5370Driver
from wifit3.chips.rt5370.eeprom import parse_eeprom, validate_eeprom
from wifit3.errors import BringUpError, SetChannelError

# rev of the reference card + a pre-F stand-in for the pre-rev arms.
REV_F = ChipInfo(rt=C.RT5390, rev=C.REV_RT5390F)
REV_PRE_F = ChipInfo(rt=C.RT5390, rev=0x0500)


def _eeprom(*, chip_id=0x5370, nic_conf0=0xFF11, nic_conf1=0x0000, lna=0x0000):
    """A minimal burned EEPROM image with the words the tune/resolve read.
    Defaults reproduce the reference: RF5370, 1T1R (NIC_CONF0 low byte 0x11),
    non-BT (NIC_CONF1=0)."""
    buf = bytearray(C.EEPROM_SIZE)

    def w(word_idx, val):
        buf[word_idx * 2] = val & 0xFF
        buf[word_idx * 2 + 1] = (val >> 8) & 0xFF

    w(C.EEPROM_CHIP_ID, chip_id)
    w(C.EEPROM_NIC_CONF0, nic_conf0)
    w(C.EEPROM_NIC_CONF1, nic_conf1)
    w(C.EEPROM_LNA, lna)
    return parse_eeprom(bytes(buf), 0)


class RecordingTransport:
    """Records rfcsr/bbp/register writes; serves reads from a dict (default 0)."""

    def __init__(self, initial=None):
        self.regs = dict(initial or {})
        self.rfcsr = {}
        self.bbp = {}
        self.rfcsr_writes: list[tuple[int, int]] = []
        self.bbp_writes: list[tuple[int, int]] = []
        self.reg_writes: list[tuple[int, int]] = []

    def rfcsr_read(self, n):
        return self.rfcsr.get(n, 0)

    def rfcsr_write(self, n, v):
        self.rfcsr[n] = v & 0xFF
        self.rfcsr_writes.append((n, v & 0xFF))

    def bbp_read(self, n):
        return self.bbp.get(n, 0)

    def bbp_write(self, n, v):
        self.bbp[n] = v & 0xFF
        self.bbp_writes.append((n, v & 0xFF))

    def register_read(self, addr):
        return self.regs.get(addr, 0)

    def register_write(self, addr, v):
        self.regs[addr] = v & 0xFFFFFFFF
        self.reg_writes.append((addr, v & 0xFFFFFFFF))

    def mcu_request(self, *a, **k):
        pass


# ---------------------------------------------------------------------------
# rt2800_probe_rt / rt2800_init_eeprom -ENODEV [SRC rt2800lib.c:12001-12024, 11203-11233]
# ---------------------------------------------------------------------------

def test_probe_rt_reads_rt5390():
    t = RecordingTransport({C.MAC_CSR0: 0x53900502})
    assert mac.probe_rt(t) == ChipInfo(rt=C.RT5390, rev=C.REV_RT5390F)


@pytest.mark.parametrize("rt", [0x5392, 0x3572, 0x1234])
def test_probe_rt_fails_outside_rt_supported(rt):
    t = RecordingTransport({C.MAC_CSR0: (rt << 16) | 0x0222})
    with pytest.raises(BringUpError, match=f"Invalid RT chipset 0x{rt:04x}, rev 0222 detected"):
        mac.probe_rt(t)


@pytest.mark.parametrize("rf", [C.RF5370, C.RF5372, C.RF5592, C.RF2820, C.RF7620])
def test_init_eeprom_takes_rf_from_chip_id(rf):
    assert _eeprom(chip_id=rf).rf == rf


@pytest.mark.parametrize("rf", [0x0000, 0x000A, 0xFFFF, 0xABCD])   # 0x000A = RF2853, not in the switch
def test_init_eeprom_unknown_rf_fails_probe(rf):
    with pytest.raises(BringUpError, match=f"Invalid RF chipset 0x{rf:04x} detected"):
        _eeprom(chip_id=rf)


@pytest.mark.parametrize("mac", [bytes(6), bytes([0x01, 0, 0, 0, 0, 0x01])])
def test_validate_eeprom_invalid_mac_gets_random_local_unicast(mac):
    buf = bytearray(C.EEPROM_SIZE)
    buf[C.EEPROM_MAC_ADDR_0 * 2:C.EEPROM_MAC_ADDR_0 * 2 + 6] = mac
    out, _ = validate_eeprom(bytes(buf))
    new = out[C.EEPROM_MAC_ADDR_0 * 2:C.EEPROM_MAC_ADDR_0 * 2 + 6]
    assert any(new) and new[0] & 0x01 == 0 and new[0] & 0x02 == 0x02   # eth_random_addr


def test_validate_eeprom_txmixer_gain_24g_before_rssi_bg2_clamp():
    buf = bytearray(C.EEPROM_SIZE)
    buf[C.EEPROM_MAC_ADDR_0 * 2] = 0x02
    buf[C.EEPROM_TXMIXER_GAIN_BG * 2] = 0x0B            # OFFSET2 11 > 10: clamped to 0 after the read
    out, txmixer_gain_24g = validate_eeprom(bytes(buf))
    assert txmixer_gain_24g == 0x0B & C.EEPROM_TXMIXER_GAIN_BG_VAL
    assert out[C.EEPROM_RSSI_BG2 * 2] == 0


# ---------------------------------------------------------------------------
# chain count comes from NIC_CONF0, not silicon [SRC rt2800lib.c:11240-11243]
# ---------------------------------------------------------------------------

def test_chain_count_decodes_1t1r_and_2t2r():
    ref = _eeprom(nic_conf0=0xFF11)
    assert (ref.tx_chain_num, ref.rx_chain_num) == (1, 1)
    two = _eeprom(nic_conf0=0xFF22)
    assert (two.tx_chain_num, two.rx_chain_num) == (2, 2)


def test_config_ant_2t2r_selects_second_chain():
    """config_ant is chain-gated off the EEPROM: 2T2R → BBP1 TX_ANTENNA=2, BBP3
    RX_ANTENNA=1 (vs the reference 1T1R's 0/0) [SRC rt2800lib.c:2322-2398]."""
    t = RecordingTransport()
    chan.config_ant(t, REV_F, _eeprom(nic_conf0=0xFF22))
    assert get_field(t.bbp[1], C.BBP1_TX_ANTENNA) == 2
    assert get_field(t.bbp[3], C.BBP3_RX_ANTENNA) == 1

    t2 = RecordingTransport()
    chan.config_ant(t2, REV_F, _eeprom(nic_conf0=0xFF11))   # reference 1T1R
    assert get_field(t2.bbp[1], C.BBP1_TX_ANTENNA) == 0
    assert get_field(t2.bbp[3], C.BBP3_RX_ANTENNA) == 0


@pytest.mark.parametrize("nic_conf0", [0xFF00, 0xFF44])
def test_config_ant_chain_count_outside_1_to_3_leaves_bbp1_bbp3(nic_conf0):
    """rt2800_config_ant's switches have no default [SRC rt2800lib.c:2338-2386]."""
    t = RecordingTransport()
    t.bbp[1] = 0xFF
    t.bbp[3] = 0xFF
    chan.config_ant(t, REV_F, _eeprom(nic_conf0=nic_conf0))
    assert t.bbp_writes == [(3, 0xFF), (1, 0xFF)]


@pytest.mark.parametrize("nic_conf0", [0xFF00, 0xFF44])
def test_config_channel_chain_count_outside_1_to_3_sets_no_pa_lna(nic_conf0):
    """TX_PIN_CFG's PA/LNA switches have no default [SRC rt2800lib.c:4363-4406]."""
    t = RecordingTransport()
    chan.config_channel(t, REV_F, _eeprom(nic_conf0=nic_conf0), 6, 8)
    tx_pin = dict(t.reg_writes)[C.TX_PIN_CFG]
    assert tx_pin == C.TX_PIN_CFG_RFTR_EN | C.TX_PIN_CFG_TRSW_EN


@pytest.mark.parametrize("lna_bg, bbp66", [(0x08, [0x1C + 2 * 0x08] * 2), (0x72, [])])
def test_set_channel_reset_tuner_writes_bbp66_only_for_a_non_zero_default_vgc(lna_bg, bbp66):
    """qual->vgc_level is zeroed before rt2800_set_vgc compares the u8 default VGC
    [SRC rt2x00link.c:269, rt2800lib.c:5725, 5762]."""
    t = RecordingTransport()
    chan.set_channel(t, REV_F, _eeprom(lna=lna_bg), 6)
    assert [v for n, v in t.bbp_writes if n == 66] == bbp66


async def test_set_channel_identical_channel_is_a_no_op():
    """ieee80211_set_monitor_channel returns on an identical chandef [SRC mac80211 cfg.c:1068-1070]."""
    t = RecordingTransport()
    d = RT5370Driver(t)
    d._chip, d._eeprom = REV_F, _eeprom()
    await d.set_channel(6)
    writes = len(t.reg_writes) + len(t.bbp_writes) + len(t.rfcsr_writes)
    await d.set_channel(6)
    assert len(t.reg_writes) + len(t.bbp_writes) + len(t.rfcsr_writes) == writes


# ---------------------------------------------------------------------------
# config_channel_rf53xx BT-coex arm — ported, not fail-loud [SRC rt2800lib.c:3431-3482]
# ---------------------------------------------------------------------------

def _tune_rf53xx(t, chip, ev, channel):
    chan.config_channel_rf53xx(t, chip, ev, C.RF_VALS_3X_2G[channel], 0, channel)


def _r55_r59(writes):
    """Last RFCSR55 / RFCSR59 values written (None if absent)."""
    r55 = next((v for n, v in reversed(writes) if n == 55), None)
    r59 = next((v for n, v in reversed(writes) if n == 59), None)
    return r55, r59


def test_config_channel_rf53xx_non_bt_rev_f_reference_arm():
    """Reference: non-BT + rev-F → RFCSR55 + RFCSR59 from the _rev tables."""
    t = RecordingTransport()
    _tune_rf53xx(t, REV_F, _eeprom(nic_conf1=0x0000), 6)
    assert _r55_r59(t.rfcsr_writes) == (C.RF55_NON_BT_REV[5], C.RF59_NON_BT_REV[5])


def test_config_channel_rf53xx_bt_coex_rev_f_writes_bt_tables_not_raise():
    """A bt_coexist EEPROM used to raise NotImplementedError; now it tunes with the
    BT _rev tables (rev-F → RFCSR55 + RFCSR59)."""
    t = RecordingTransport()
    ev = _eeprom(nic_conf1=C.EEPROM_NIC_CONF1_BT_COEXIST)
    assert ev.bt_coexist is True
    for ch in range(1, 15):
        t.rfcsr_writes.clear()
        _tune_rf53xx(t, REV_F, ev, ch)
        assert _r55_r59(t.rfcsr_writes) == (C.RF55_BT_REV[ch - 1], C.RF59_BT_REV[ch - 1])


def test_config_channel_rf53xx_bt_coex_pre_f_writes_only_rfcsr59():
    """pre-REV_RT5390F BT arm writes only RFCSR59 (no RFCSR55)."""
    t = RecordingTransport()
    ev = _eeprom(nic_conf1=C.EEPROM_NIC_CONF1_BT_COEXIST)
    _tune_rf53xx(t, REV_PRE_F, ev, 3)
    r55, r59 = _r55_r59(t.rfcsr_writes)
    assert r55 is None and r59 == C.RF59_BT[2]


def test_config_channel_rf53xx_bt_coex_forces_pa_pe_g0():
    """A BT-combo card forces TX_PIN_CFG PA_PE_G0_EN on; on 2.4 GHz this equals the
    non-BT value (is_g=1) so full config_channel stays byte-identical for the reference."""
    bt = RecordingTransport()
    chan.config_channel(bt, REV_F, _eeprom(nic_conf1=C.EEPROM_NIC_CONF1_BT_COEXIST), 6, 8)
    non_bt = RecordingTransport()
    chan.config_channel(non_bt, REV_F, _eeprom(nic_conf1=0x0000), 6, 8)
    bt_pin = dict(bt.reg_writes)[C.TX_PIN_CFG]
    non_bt_pin = dict(non_bt.reg_writes)[C.TX_PIN_CFG]
    assert get_field(bt_pin, C.TX_PIN_CFG_PA_PE_G0_EN) == 1
    assert bt_pin == non_bt_pin        # identical on 2.4 GHz



async def test_set_channel_before_connect_raises_set_channel_error():
    d = RT5370Driver(MagicMock())
    with pytest.raises(SetChannelError, match="rt5370: driver is not connected"):
        await d.set_channel(6)
