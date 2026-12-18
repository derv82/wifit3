"""C branches the recorded card (RT2872 rev 0202, RF2750, 1T2R, EEPROM without TSSI or power
limit) never takes, each checked against rt2800lib.c. A recording fake device stands in for USB."""
from __future__ import annotations

import struct
from unittest.mock import MagicMock

import pytest

from wifit3.chips.rt2870 import bbp, chan, eeprom, link_tuner, mac, rx, tx
from wifit3.chips.rt2870 import constants as C
from wifit3.chips.rt2870.driver import RT2870Driver
from wifit3.chips.rt2870.transport import RT2870Transport
from wifit3.errors import BringUpError, SetChannelError

RT2872 = C.ChipInfo(C.RT2872, 0x0202)


class RecordingDev:
    """Reads answer ``reads.get(addr, 0)`` (0 = not busy); writes are recorded (addr, u32 LE)."""

    def __init__(self, reads: dict[int, int] | None = None):
        self.reads = reads or {}
        self.writes: list[tuple[int, int]] = []

    def ctrl_transfer(self, rt, req, val, idx, data_or_len, timeout=None):
        if rt & 0x80:
            n = data_or_len if isinstance(data_or_len, int) else len(data_or_len)
            return self.reads.get(idx, 0).to_bytes(4, "little")[:n].ljust(n, b"\0")
        data = bytes(data_or_len)
        if data:
            self.writes.append((idx, int.from_bytes(data[:4], "little")))
        return len(data)

    def rf_words(self) -> list[int]:
        return [v & C.RF_CSR_CFG0_REG_VALUE_BW for a, v in self.writes if a == C.RF_CSR_CFG0]

    def bbp_writes(self) -> list[tuple[int, int]]:
        return [(C.get_field(v, C.BBP_CSR_CFG_REGNUM), C.get_field(v, C.BBP_CSR_CFG_VALUE))
                for a, v in self.writes
                if a == C.BBP_CSR_CFG and not C.get_field(v, C.BBP_CSR_CFG_READ_CONTROL)]


def _image(words: dict[int, int] | None = None, bytes_at: dict[int, bytes] | None = None) -> bytearray:
    buf = bytearray(b"\xff" * C.EEPROM_SIZE)
    for idx, val in {C.EEPROM_NIC_CONF0: 0x0412, C.EEPROM_NIC_CONF1: 0x0020, C.EEPROM_FREQ: 0x011D,
                     C.EEPROM_LNA: 0x0105, C.EEPROM_RSSI_BG: 0, C.EEPROM_RSSI_BG2: 0x0400,
                     C.EEPROM_RSSI_A: 0, C.EEPROM_RSSI_A2: 0x0300, **(words or {})}.items():
        struct.pack_into("<H", buf, idx * 2, val)
    for idx, raw in (bytes_at or {}).items():
        buf[idx * 2:idx * 2 + len(raw)] = raw
    return buf


def _ev(words=None, bytes_at=None, chip=RT2872) -> eeprom.EepromValues:
    buf, txmixer_gain_24g, txmixer_gain_5g = eeprom.validate_eeprom(_image(words, bytes_at), chip)
    return eeprom.init_eeprom(buf, chip, txmixer_gain_24g, txmixer_gain_5g)


# --- probe / EEPROM -----------------------------------------------------------------------------

def test_probe_rt_rejects_silicon_without_ported_arms():
    dev = RecordingDev({C.MAC_CSR0: 0x30700201})
    with pytest.raises(BringUpError, match="Invalid RT chipset 0x3070, rev 0201 detected"):
        mac.probe_rt(RT2870Transport(dev))


def test_validate_caps_rt28x0_rxpath_at_2():
    """rt2800lib.c:11056-11064: max 2 RX streams on RT2860/RT2872."""
    out, _, _ = eeprom.validate_eeprom(_image({C.EEPROM_NIC_CONF0: 0x0433}), RT2872)
    assert C.get_field(struct.unpack_from("<H", out, C.EEPROM_NIC_CONF0 * 2)[0],
                       C.EEPROM_NIC_CONF0_RXPATH) == 2


def test_validate_blank_nic_conf0_keeps_the_other_bits_set():
    """rt2800lib.c:11049-11055 sets three fields on the 0xffff word; the rest stay 1."""
    out, _, _ = eeprom.validate_eeprom(_image({C.EEPROM_NIC_CONF0: 0xFFFF}), RT2872)
    word = struct.unpack_from("<H", out, C.EEPROM_NIC_CONF0 * 2)[0]
    assert C.get_field(word, C.EEPROM_NIC_CONF0_RF_TYPE) == C.RF2820
    assert C.get_field(word, C.EEPROM_NIC_CONF0_RXPATH) == 2
    assert C.get_field(word, C.EEPROM_NIC_CONF0_TXPATH) == 1
    assert word & 0xF000 == 0xF000


@pytest.mark.parametrize("mac", [bytes(6), bytes([0x01, 0, 0, 0, 0, 0x01])])
def test_validate_eeprom_invalid_mac_gets_random_local_unicast(mac):
    """rt2x00lib_set_mac_address (rt2x00dev.c:999-1002)."""
    out, _, _ = eeprom.validate_eeprom(_image(bytes_at={C.EEPROM_MAC_ADDR_0: mac}), RT2872)
    new = out[C.EEPROM_MAC_ADDR_0 * 2:C.EEPROM_MAC_ADDR_0 * 2 + 6]
    assert any(new) and new[0] & 0x01 == 0 and new[0] & 0x02 == 0x02   # eth_random_addr


def test_validate_eeprom_reads_txmixer_gains_before_the_rssi_clamps():
    """TXMIXER_GAIN_BG/A share the RSSI_BG2/A2 words and are read before their OFFSET2 clamps
    (rt2800lib.c:11119-11133)."""
    out, txmixer_gain_24g, txmixer_gain_5g = eeprom.validate_eeprom(
        _image({C.EEPROM_RSSI_BG2: 0x040B, C.EEPROM_RSSI_A2: 0x030D}), RT2872)
    assert (txmixer_gain_24g, txmixer_gain_5g) == (0x0B & C.EEPROM_TXMIXER_GAIN_BG_VAL,
                                                   0x0D & C.EEPROM_TXMIXER_GAIN_A_VAL)
    assert out[C.EEPROM_RSSI_BG2 * 2] == 0 and out[C.EEPROM_RSSI_A2 * 2] == 0


def test_init_eeprom_rejects_an_unknown_rf():
    with pytest.raises(BringUpError, match="Invalid RF chipset 0x0000 detected"):
        _ev({C.EEPROM_NIC_CONF0: 0x0012})


def test_read_eeprom_takes_efuse_on_an_autorun_nic():
    """rt2800usb.c:582-592: AutoRun ⇒ EFUSE, without reading EFUSE_CTRL_PRESENT first."""
    t = MagicMock()
    t.autorun_detect.return_value = 1
    t.register_read_lock.return_value = 0
    eeprom.read_eeprom(t)
    t.eeprom_read.assert_not_called()


def test_rf2820_card_gets_only_2ghz_channels():
    assert chan.supported_channels(C.RF2820) == list(range(1, 15))
    assert 165 in chan.supported_channels(C.RF2750)


async def test_set_channel_refuses_5ghz_on_a_2ghz_only_card():
    d = RT2870Driver(MagicMock())
    d._card_channels = frozenset(chan.supported_channels(C.RF2720))
    with pytest.raises(SetChannelError):
        await d.set_channel(36)


async def test_set_channel_refuses_144_before_any_write():
    d = RT2870Driver(MagicMock())
    with pytest.raises(SetChannelError):
        await d.set_channel(144)
    d.transport.dev.ctrl_transfer.assert_not_called()


async def test_set_channel_identical_channel_is_a_no_op():
    """ieee80211_set_monitor_channel returns on an identical chandef [SRC mac80211 cfg.c:1068-1070]."""
    dev = RecordingDev()
    d = RT2870Driver(RT2870Transport(dev))
    d._chip = RT2872
    d._eeprom = _ev()
    await d.set_channel(36)
    writes = len(dev.writes)
    await d.set_channel(36)
    assert len(dev.writes) == writes
    assert d.transport.lna_gain == 1                # EEPROM_LNA A0 for channel 36 (rt2800lib.c:2401-2438)


# --- BBP init -----------------------------------------------------------------------------------

def test_init_bbp_28xx_rt2860c_and_d_arms():
    for rev, want in ((C.REV_RT2860C, {69: 0x16, 73: 0x12, 84: 0x99}),
                      (C.REV_RT2860D, {69: 0x12, 73: 0x10, 84: 0x19})):
        dev = RecordingDev()
        bbp.init_bbp_28xx(RT2870Transport(dev), C.ChipInfo(C.RT2860, rev))
        writes = dict(dev.bbp_writes())
        assert {k: writes[k] for k in want} == want


def test_init_bbp_applies_the_eeprom_overlay():
    ev = _ev(bytes_at={C.EEPROM_BBP_START: struct.pack("<H", (0x42 << 8) | 0x55)})
    dev = RecordingDev()
    bbp.init_bbp(RT2870Transport(dev), RT2872, ev)
    assert dev.bbp_writes()[-1] == (0x42, 0x55)


# --- channel tune -------------------------------------------------------------------------------

def test_rf2xxx_5ghz_negative_power_clears_the_boost_and_adds_7():
    """rt2800lib.c:2499-2522: TX power below 0 ⇒ +7 with the 7 dBm boost flag clear."""
    ev = _ev()
    dev = RecordingDev()
    info = chan.ChannelInfo(-3, 4)
    chan.config_channel_rf2xxx(RT2870Transport(dev), ev, 36, C.rf_vals[36], info)
    rf3, rf4 = dev.rf_words()[2], dev.rf_words()[3]
    assert C.get_field(rf3, C.RF3_TXPOWER_A_7DBM_BOOST) == 0
    assert C.get_field(rf3, C.RF3_TXPOWER_A) == 4
    assert C.get_field(rf4, C.RF4_TXPOWER_A_7DBM_BOOST) == 1
    assert C.get_field(rf4, C.RF4_TXPOWER_A) == 4


def test_rf2xxx_antenna_bits_for_1t1r_and_2t2r():
    for nic0, tx1, rx1, rx2 in ((0x0411, 1, 1, 1), (0x0422, 0, 0, 1)):
        dev = RecordingDev()
        chan.config_channel_rf2xxx(RT2870Transport(dev), _ev({C.EEPROM_NIC_CONF0: nic0}), 1,
                                   C.rf_vals[1], chan.ChannelInfo(5, 0))
        rf2 = dev.rf_words()[1]
        assert (C.get_field(rf2, C.RF2_ANTENNA_TX1), C.get_field(rf2, C.RF2_ANTENNA_RX1),
                C.get_field(rf2, C.RF2_ANTENNA_RX2)) == (tx1, rx1, rx2)


def test_rf2xxx_writes_the_three_pass_sequence_with_bit2_toggled():
    dev = RecordingDev()
    chan.config_channel_rf2xxx(RT2870Transport(dev), _ev(), 6, C.rf_vals[6], chan.ChannelInfo(8, 0))
    rf3s = dev.rf_words()[2::4]
    assert [w & 4 for w in rf3s] == [0, 4, 0]


def test_txpower_to_dev_clamps_per_band():
    assert chan.txpower_to_dev(1, 40) == C.MAX_G_TXPOWER
    assert chan.txpower_to_dev(1, -2) == C.MIN_G_TXPOWER
    assert chan.txpower_to_dev(36, -20) == C.MIN_A_TXPOWER
    assert chan.txpower_to_dev(36, 20) == C.MAX_A_TXPOWER


def test_channel_info_indexes_the_5ghz_arrays_by_rf_vals_row():
    a1 = bytes(range(1, 47))
    ev = _ev(bytes_at={C.EEPROM_TXPOWER_A1: a1})
    assert chan.channel_info(ev, 36).default_power1 == 1
    assert chan.channel_info(ev, 38).default_power1 == 2
    assert chan.channel_info(ev, 165).default_power1 == a1[list(C.rf_vals).index(165) - 14]


def test_config_lna_gain_sub_band_arms():
    ev = _ev({C.EEPROM_LNA: 0x0705, C.EEPROM_RSSI_BG2: 0x0900, C.EEPROM_RSSI_A2: 0x0B00})
    assert [chan.config_lna_gain(ev, ch) for ch in (6, 36, 64, 100, 128, 149)] == [5, 7, 7, 9, 9, 11]


def test_config_channel_5ghz_bbp_and_external_lna_arms():
    for nic1, bbp75 in ((0x0000, 0x50), (0x0008, 0x46)):
        dev = RecordingDev()
        chan.config_channel(RT2870Transport(dev), RT2872, _ev({C.EEPROM_NIC_CONF1: nic1}), 36, 1)
        writes = dev.bbp_writes()
        assert (82, 0xF2) in writes and (75, bbp75) in writes


def test_config_channel_2ghz_external_lna_writes_bbp82_twice():
    dev = RecordingDev()
    chan.config_channel(RT2870Transport(dev), RT2872, _ev({C.EEPROM_NIC_CONF1: 0x0004}), 1, 5)
    assert dev.bbp_writes().count((82, 0x62)) == 2


def test_config_channel_tx_pin_for_2t_bt_coexist():
    dev = RecordingDev()
    ev = _ev({C.EEPROM_NIC_CONF0: 0x0422, C.EEPROM_NIC_CONF1: 0x4000})
    chan.config_channel(RT2870Transport(dev), RT2872, ev, 36, 1)
    pin = next(v for a, v in dev.writes if a == C.TX_PIN_CFG)
    assert C.get_field(pin, C.TX_PIN_CFG_PA_PE_A1_EN) == 1
    assert C.get_field(pin, C.TX_PIN_CFG_PA_PE_G0_EN) == 1      # BT coexist forces G0 on 5 GHz


@pytest.mark.parametrize("nic0", [0x0400, 0x0444])   # RF2750, tx/rx chains 0 and 4 (unvalidated image)
def test_config_channel_chain_count_outside_1_to_3_sets_no_pa_lna(nic0):
    """TX_PIN_CFG's PA/LNA switches have no default [SRC rt2800lib.c:4362-4406]."""
    dev = RecordingDev()
    ev = eeprom.init_eeprom(_image({C.EEPROM_NIC_CONF0: nic0}), RT2872, 0, 0)
    chan.config_channel(RT2870Transport(dev), RT2872, ev, 6, 5)
    pin = next(v for a, v in dev.writes if a == C.TX_PIN_CFG)
    assert pin == C.TX_PIN_CFG_RFTR_EN | C.TX_PIN_CFG_TRSW_EN


def test_config_ant_chain_count_outside_1_to_3_leaves_bbp1_bbp3():
    """rt2800_config_ant's switches have no default [SRC rt2800lib.c:2338-2386]."""
    dev = RecordingDev()
    chan.config_ant(RT2870Transport(dev), eeprom.init_eeprom(_image({C.EEPROM_NIC_CONF0: 0x0444}), RT2872, 0, 0))
    assert dev.bbp_writes() == [(3, 0), (1, 0)]


def test_config_channel_rt2860c_tail():
    dev = RecordingDev()
    chan.config_channel(RT2870Transport(dev), C.ChipInfo(C.RT2860, C.REV_RT2860C), _ev(), 6, 5)
    assert dev.bbp_writes()[-3:] == [(69, 0x16), (70, 0x08), (73, 0x11)]


def test_config_ant_2t_3r():
    """3R is reachable only from an unvalidated image: validate_eeprom caps RT28x0 at 2R."""
    dev = RecordingDev()
    chan.config_ant(RT2870Transport(dev), eeprom.init_eeprom(_image({C.EEPROM_NIC_CONF0: 0x0423}), RT2872, 0, 0))
    writes = dict(dev.bbp_writes())
    assert C.get_field(writes[1], C.BBP1_TX_ANTENNA) == 2
    assert C.get_field(writes[3], C.BBP3_RX_ANTENNA) == 2


def test_rf3xxx_card_raises_instead_of_mistuning():
    with pytest.raises(NotImplementedError):
        chan.config_channel(RT2870Transport(RecordingDev()), RT2872,
                            _ev({C.EEPROM_NIC_CONF0: 0x0512}), 1, 5)


# --- TX power -----------------------------------------------------------------------------------

def test_power_change_runs_config_txpower_twice():
    """rt2800lib.c:5686-5698: CONF_CHANGE_CHANNEL|CONF_CHANGE_POWER both call config_txpower."""
    conf = chan.ConfState(curr_band_2ghz=True, tx_power=20)
    for power, writes in ((20, 1), (23, 2)):
        dev = RecordingDev()
        chan.set_channel(RT2870Transport(dev), RT2872, _ev(), conf, 36, power, power)
        assert [a for a, _ in dev.writes].count(C.TX_PWR_CFG_0) == writes


def test_set_channel_restarts_rx_when_the_tune_raises(monkeypatch):
    """rt2x00mac_config always turns RX back on."""
    calls = []
    monkeypatch.setattr(mac, "stop_queue_rx", lambda _t: calls.append("stop"))
    monkeypatch.setattr(mac, "start_queue_rx", lambda _t: calls.append("start"))
    monkeypatch.setattr(chan, "update_survey", lambda _t: (_ for _ in ()).throw(IOError("x")))
    with pytest.raises(IOError):
        chan.set_channel(MagicMock(), RT2872, _ev(), chan.ConfState(), 6, 20, 20)
    assert calls == ["stop", "start"]


def test_gain_calibration_uses_the_previous_band():
    """rt2x00config.c:252 updates curr_band after config: the TSSI bounds are the old band's."""
    ev = _ev({C.EEPROM_NIC_CONF1: 0x0002,
              C.EEPROM_TSSI_BOUND_BG3: 0x0088, C.EEPROM_TSSI_BOUND_BG5: 0x0200,
              C.EEPROM_TSSI_BOUND_A3: 0xFFFF, C.EEPROM_TSSI_BOUND_A5: 0xFFFF})
    seen = []
    orig = chan.get_gain_calibration_delta
    chan.get_gain_calibration_delta = lambda t, e, band: seen.append(band) or orig(t, e, band)
    try:
        chan.set_channel(RT2870Transport(RecordingDev()), RT2872, ev,
                         chan.ConfState(curr_band_2ghz=True, tx_power=20), 36, 20, 20)
    finally:
        chan.get_gain_calibration_delta = orig
    assert seen == [True]


def test_gain_calibration_delta_steps_from_bbp49():
    """rt2800lib.c:4650-4680, 5 GHz bounds: TSSI above bound[1] ⇒ (1 - 4) * step."""
    ev = _ev({C.EEPROM_NIC_CONF1: 0x0002, C.EEPROM_TSSI_BOUND_A1: 0xD0F0,
              C.EEPROM_TSSI_BOUND_A2: 0xA0B5, C.EEPROM_TSSI_BOUND_A3: 0x4588,
              C.EEPROM_TSSI_BOUND_A4: 0x1525, C.EEPROM_TSSI_BOUND_A5: 0x0200})
    dev = RecordingDev({C.BBP_CSR_CFG: 0xE0})
    assert chan.get_gain_calibration_delta(RT2870Transport(dev), ev, False) == -6


def test_set_channel_with_power_limit_caps_tx_power_at_0xc_only():
    """No regulatory domain: rt2800_compensate_txpower's reg_limit is 0 under CAPABILITY_POWER_LIMIT
    too, so each TX_PWR_CFG nibble is min(txpower + delta, 0xc) [SRC rt2800lib.c:4795-4796]."""
    words = {C.EEPROM_EIRP_MAX_TX_POWER: 0x1010}
    words.update({C.EEPROM_TXPOWER_BYRATE + i: 0x5F5F for i in range(C.EEPROM_TXPOWER_BYRATE_SIZE + 1)})
    ev = _ev(words)
    assert ev.power_limit
    dev = RecordingDev()
    chan.set_channel(RT2870Transport(dev), RT2872, ev, chan.ConfState(), 6, 20, 20)
    tx_pwr_cfg = (C.TX_PWR_CFG_0, C.TX_PWR_CFG_1, C.TX_PWR_CFG_2, C.TX_PWR_CFG_3, C.TX_PWR_CFG_4)
    assert [(a, v) for a, v in dev.writes if a in tx_pwr_cfg] == [(a, 0x5C5C5C5C) for a in tx_pwr_cfg]


def test_txpower_reg_delta():
    assert chan.get_txpower_reg_delta(_ev(), 17, 20) == -3
    assert chan.get_txpower_reg_delta(_ev(), 23, 20) == 0


def test_bbp1_power_ctrl_steps():
    ev = _ev()
    for delta, ctrl in ((-12, 2), (-6, 1), (0, 0)):
        dev = RecordingDev()
        chan.config_txpower(RT2870Transport(dev), RT2872, ev, True, True, 20 + delta, 20)
        r1 = next(v for r, v in dev.bbp_writes() if r == 1)
        assert C.get_field(r1, C.BBP1_TX_POWER_CTRL) == ctrl


# --- link tuner, RX, TX -------------------------------------------------------------------------

def test_default_vgc_per_band():
    assert link_tuner.get_default_vgc(5, True) == 0x33
    assert link_tuner.get_default_vgc(3, False) == 0x32 + 5


def test_reset_tuner_writes_bbp66_unless_the_default_vgc_is_0():
    """rt2800_set_vgc against the memset vgc_level 0 (rt2800lib.c:5759-5784, rt2x00link.c:268); u8 vgc."""
    dev = RecordingDev()
    link_tuner.reset_tuner(RT2870Transport(dev), 5, True)
    link_tuner.reset_tuner(RT2870Transport(dev), 0x100 - 0x2E, True)
    assert dev.bbp_writes() == [(66, 0x33)]


def test_agc_to_rssi_uses_the_band_offsets():
    ev = _ev({C.EEPROM_RSSI_BG: 0x0000, C.EEPROM_RSSI_A: 0x0303})
    w2 = 0x00000020
    assert rx.rt2800_agc_to_rssi(w2, ev, 0, True) == -12 - 0 - 0x20
    assert rx.rt2800_agc_to_rssi(w2, ev, 0, False) == -12 - 3 - 0x20


def test_tx_rate_follows_the_band():
    w0 = struct.unpack_from("<I", tx.rt2800_write_tx_data(24, False, True, C.QID_AC_VO, 0, tx.phymode_for(36)), 0)[0]
    assert C.get_field(w0, C.TXWI_W0_PHYMODE) == C.RATE_MODE_OFDM
    assert tx.phymode_for(14) == C.RATE_MODE_CCK


def test_write_mac_address_is_one_8_byte_multiwrite():
    dev = MagicMock()
    mac.write_mac_address(RT2870Transport(dev), bytes.fromhex("020000000001"))
    (rt, req, val, idx, data, _), = [c.args for c in dev.ctrl_transfer.call_args_list]
    assert idx == C.MAC_ADDR_DW0 and bytes(data) == bytes.fromhex("02000000" "0001ff00")


async def test_exit_active_monitor_clears_the_self_mac():
    """rt2800_config_intf with a zero conf->mac: zero address, UNICAST_TO_ME_MASK left 0."""
    dev = MagicMock()
    d = RT2870Driver(RT2870Transport(dev))
    await d.enter_active_monitor(bytes.fromhex("020000000001"))
    await d.exit_active_monitor()
    (_, _, _, idx, data, _) = dev.ctrl_transfer.call_args_list[-1].args
    assert idx == C.MAC_ADDR_DW0 and bytes(data) == bytes(8)


async def test_set_channel_before_connect_raises_set_channel_error():
    d = RT2870Driver(MagicMock())
    with pytest.raises(SetChannelError, match="rt2870: driver is not connected"):
        await d.set_channel(6)
