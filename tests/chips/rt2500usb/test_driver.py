"""Unit tests for rt2500usb (Ralink RT2570) — no hardware.

A dict-backed FakeTransport exercises the register-access helpers so we
can assert init/BBP/RF/monitor-filter sequencing and RX/EEPROM decoding
without touching USB.

Fixtures are SYNTHETIC (fake MAC/BSSID/SSID) on purpose — we never bake a
real device's identifiers into the repo. The on-wire values these mirror
are verified separately against driver_captures/captures_rt2500usb in
RT2500USB.md.
"""
from __future__ import annotations

import errno
import logging
import struct
import threading
from types import SimpleNamespace
from unittest.mock import MagicMock, call

import pytest
import usb.core

from wifit3.chips.rt2500usb.bbp import eeprom_bbp_overrides, eeprom_read, reset_tuner
from wifit3.chips.rt2500usb.chan import (
    RF_VALS_2522,
    RF_VALS_2523,
    RF_VALS_2524,
    RF_VALS_2525,
    RF_VALS_2525E,
    RF_VALS_5222,
    TXPOWER_TO_DEV,
    antenna_defaults,
    config_ant,
    config_channel,
    config_txpower,
    rf_write,
)
from wifit3.chips.rt2500usb import monitor
from wifit3.chips.rt2500usb.constants import (
    ANTENNA_A,
    ANTENNA_HW_DIVERSITY,
    EEPROM_SIZE,
    FIF_ALLMULTI,
    FIF_CONTROL,
    FIF_OTHER_BSS,
    FIF_PSPOLL,
    IFS_BACKOFF,
    IFS_SIFS,
    PHY_CSR5,
    PHY_CSR5_CCK_FLIP,
    PHY_CSR7,
    MAC_CSR0,
    MAC_CSR1,
    MAC_CSR1_HOST_READY,
    MAC_CSR2,
    MAC_CSR19,
    MAC_CSR9,
    MAC_CSR17,
    MAC_CSR17_BBP_CURR_STATE,
    MAC_CSR17_RF_CURR_STATE,
    MAX_TXPOWER,
    PHY_CSR9,
    PHY_CSR10,
    RF2522,
    RF2525E,
    RF3_TXPOWER,
    REGISTER_TIMEOUT,
    RF5222,
    RT2570_VERSION_C,
    STATE_AWAKE,
    TXRX_CSR1,
    TXRX_CSR1_AUTO_SEQUENCE,
    TXRX_CSR2,
    TXRX_CSR2_DISABLE_RX,
    TXRX_CSR2_DROP_CRC,
    TXRX_CSR2_DROP_PHYSICAL,
    TXRX_CSR2_DROP_VERSION_ERROR,
    TXRX_CSR21,
    TXD_W0_ACK,
    TXD_W0_DATABYTE_COUNT,
    TXD_W0_IFS,
    TXD_W0_MORE_FRAG,
    TXD_W0_NEW_SEQ,
    TXD_W0_OFDM,
    TXD_W0_RETRY_LIMIT,
    TXD_W1_AIFS,
    TXD_W1_CWMAX,
    TXD_W1_CWMIN,
    TXD_W2_PLCP_LENGTH_HIGH,
    TXD_W2_PLCP_LENGTH_LOW,
    TXD_W2_PLCP_SERVICE,
    TXD_W2_PLCP_SIGNAL,
    USB_DEVICE_MODE,
    USB_MODE_TEST,
    USB_MULTI_WRITE,
    USB_SINGLE_WRITE,
    USB_VENDOR_REQUEST_OUT,
    RXDONE_SIGNAL_BITRATE,
    RXDONE_SIGNAL_PLCP,
    rt2x00_supported_rates,
)
from wifit3.chips.rt2500usb import SUPPORTED_IDS
from wifit3.chips.rt2500usb.driver import RT2500USBDriver, validate_eeprom
from wifit3.chips.rt2500usb.mac import (
    config_filter,
    init_registers,
    set_state,
)
from wifit3.chips.rt2500usb import driver as rt2500usb_driver
from wifit3.chips.rt2500usb import mac as rt2500usb_mac
from wifit3.chips.rt2500usb.rx import parse_rx_urb, rt2x00lib_rxdone_read_signal
from wifit3.chips.rt2500usb.transport import get_field16, set_field16
from wifit3.chips.rt2500usb.tx import _tx_data_len, build_tx_desc, build_tx_urb
from wifit3.errors import BringUpError


class FakeTransport:
    """16-bit register space backed by a dict, recording every write.

    ``regbusy_read`` never reports busy and MAC_CSR17 reads back with both
    current-state fields = AWAKE, so ``set_state(AWAKE)`` settles on the
    first poll.
    """

    def __init__(self, eeprom: bytes = b""):
        self.regs: dict[int, int] = {}
        self.writes: list = []
        self._eeprom = eeprom
        self.device_present = True
        self.rx_queue_started = False
        self.csr_mutex = threading.Lock()
        self.rf = [0, 0, 0, 0]

    def register_read_lock(self, addr: int) -> int:
        return self.read16(addr)

    def register_write_lock(self, addr: int, val: int) -> None:
        self.write16(addr, val)

    def read16(self, addr: int) -> int:
        if addr == MAC_CSR17:
            v = self.regs.get(addr, 0)
            v = set_field16(v, MAC_CSR17_BBP_CURR_STATE, STATE_AWAKE)
            v = set_field16(v, MAC_CSR17_RF_CURR_STATE, STATE_AWAKE)
            return v
        return self.regs.get(addr, 0)

    def write16(self, addr: int, val: int) -> None:
        self.regs[addr] = val & 0xFFFF
        self.writes.append((addr, val & 0xFFFF))

    def write16_mask(self, addr: int, mask: int, value: int) -> None:
        self.write16(addr, set_field16(self.read16(addr), mask, value) & 0xFFFF)

    def regbusy_read(self, addr: int, busy_mask: int):
        return True, self.read16(addr)

    def vendor_request_sw(self, request: int, offset: int, value: int) -> None:
        self.writes.append(("sw", request, offset, value))

    def read_eeprom(self, length: int = EEPROM_SIZE) -> bytes:
        return self._eeprom


def _synthetic_eeprom() -> bytes:
    """110-byte EEPROM with a fake MAC, RF2525E antenna word, rssi off 119."""
    ee = bytearray(b"\xff" * EEPROM_SIZE)
    # MAC at word 0x0002 (byte offset 4) — locally-administered fake.
    ee[4:10] = bytes([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])
    # ANTENNA word 0x000b (byte 0x16) = 0x2815 → RF_TYPE=5 (RF2525E), tx/rx=A.
    ee[0x16], ee[0x17] = 0x15, 0x28
    # CALIBRATE_OFFSET word 0x0036 (byte 0x6c) = 0x7977 → RSSI offset 0x77=119.
    ee[0x6c], ee[0x6d] = 0x77, 0x79
    # One BBP override word at 0x000e (byte 0x1c) = 0x1130 → BBP[17]=0x30.
    ee[0x1c], ee[0x1d] = 0x30, 0x11
    return bytes(ee)


def _synthetic_beacon() -> bytes:
    """A minimal, well-formed beacon with fake addresses."""
    fc = b"\x80\x00"
    dur = b"\x00\x00"
    da = b"\xff" * 6
    sa = bytes([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])
    bssid = sa
    seq = b"\x00\x00"
    body = (
        b"\x00" * 8            # timestamp
        + b"\x64\x00"          # beacon interval
        + b"\x11\x00"          # capability
        + b"\x00\x04test"      # SSID IE
        + b"\x01\x04\x82\x84\x8b\x96"  # supported rates IE
    )
    return fc + dur + da + sa + bssid + seq + body


# ----------------------------------------------------------------------
# Field helpers
# ----------------------------------------------------------------------
def test_field_helpers_roundtrip():
    reg = set_field16(0, 0x7F00, 17)
    reg = set_field16(reg, 0x8000, 1)
    assert reg == 0x9100
    assert get_field16(reg, 0x7F00) == 17
    assert get_field16(reg, 0x8000) == 1


# ----------------------------------------------------------------------
# EEPROM parse
# ----------------------------------------------------------------------
def test_parse_eeprom_synthetic():
    drv = RT2500USBDriver(dev=None)
    drv._parse_eeprom(_synthetic_eeprom())
    assert drv.mac_address == "02:11:22:33:44:55"
    assert drv.rf_type == RF2525E
    assert (drv._ant_tx, drv._ant_rx) == (ANTENNA_A, ANTENNA_A)
    assert drv._rssi_offset == 119


def test_antenna_defaults_sw_to_hw():
    # tx/rx fields both 0 (SW_DIVERSITY) → promoted to HW_DIVERSITY (3).
    assert antenna_defaults(0x0000) == (3, 3)
    # 0x2815 → tx=A, rx=A.
    assert antenna_defaults(0x2815) == (ANTENNA_A, ANTENNA_A)


def test_eeprom_bbp_overrides():
    overrides = eeprom_bbp_overrides(_synthetic_eeprom())
    assert (17, 0x30) in overrides


def _bbp_writes(t: "FakeTransport") -> dict[int, int]:
    """Decode the BBP register writes recorded on a FakeTransport — each
    bbp_write lands as a PHY_CSR7 write packing REG_ID<<8 | VALUE."""
    out: dict[int, int] = {}
    for addr, val in t.writes:
        if addr == PHY_CSR7:
            out[(val >> 8) & 0x7F] = val & 0xFF
    return out


def test_reset_tuner_calibrated_eeprom():
    # BBPTUNE words carry the calibrated bytes (this unit's real values):
    # R24=0x80, R25=0x50, R61=0x63, VGCUPPER=0x3b. reset_tuner seeds BBP
    # R24/R25/R61/R17 with them.
    ee = bytearray(_synthetic_eeprom())
    ee[0x31 * 2:0x31 * 2 + 2] = b"\x80\x68"   # BBPTUNE_R24 = 0x6880
    ee[0x32 * 2:0x32 * 2 + 2] = b"\x50\x38"   # BBPTUNE_R25 = 0x3850
    ee[0x33 * 2:0x33 * 2 + 2] = b"\x63\x73"   # BBPTUNE_R61 = 0x7363
    ee[0x34 * 2:0x34 * 2 + 2] = b"\x3b\xff"   # BBPTUNE_VGC = 0xff3b
    t = FakeTransport()
    reset_tuner(t, bytes(ee))
    assert _bbp_writes(t) == {24: 0x80, 25: 0x50, 61: 0x63, 17: 0x3B}


def test_reset_tuner_blank_eeprom_defaults():
    # 0xffff BBPTUNE words get validate_eeprom's defaults (rt2500usb.c:1379-1420).
    t = FakeTransport(_synthetic_eeprom())    # synthetic EEPROM leaves 0x31-0x34 = 0xffff
    eeprom = validate_eeprom(t)
    t.writes.clear()
    reset_tuner(t, eeprom)
    assert _bbp_writes(t) == {24: 0x40, 25: 0x40, 61: 0x60, 17: 0x40}


def test_validate_eeprom_blank_words_get_the_c_defaults():
    # FakeTransport reads BBP R17 as 0x00, so VGCLOWER = u8(0 - 6) = 0xfa.
    t = FakeTransport(bytes(b"\xff" * EEPROM_SIZE))
    eeprom = validate_eeprom(t)
    assert eeprom_read(eeprom, 0x000B) == 0x0002     # ANTENNA: NUM 2, SW diversity, RF2522
    assert eeprom_read(eeprom, 0x000C) == 0xFFF0     # NIC
    assert eeprom_read(eeprom, 0x0036) == 0xFF78     # CALIBRATE_OFFSET: RSSI 120
    assert eeprom_read(eeprom, 0x0030) == 0xFF2D     # BBPTUNE: THRESHOLD 45
    assert eeprom_read(eeprom, 0x0034) == 0xFA40     # BBPTUNE_VGC
    assert eeprom_read(eeprom, 0x0035) == 0x4148     # BBPTUNE_R17
    assert eeprom_read(eeprom, 0x0031) == 0x8040     # BBPTUNE_R24
    assert eeprom_read(eeprom, 0x0032) == 0x5040     # BBPTUNE_R25
    assert eeprom_read(eeprom, 0x0033) == 0x6D60     # BBPTUNE_R61

    drv = RT2500USBDriver(dev=None)
    drv._parse_eeprom(eeprom)
    assert drv.rf_type == RF2522
    assert (drv._ant_tx, drv._ant_rx) == (ANTENNA_HW_DIVERSITY, ANTENNA_HW_DIVERSITY)
    assert drv._rssi_offset == 120


def test_validate_eeprom_invalid_mac_gets_a_random_local_unicast_mac():
    for mac in (bytes(6), bytes([0x01, 0x11, 0x22, 0x33, 0x44, 0x55])):
        ee = bytearray(_synthetic_eeprom())
        ee[4:10] = mac
        eeprom = validate_eeprom(FakeTransport(bytes(ee)))
        assert eeprom[4] & 0x01 == 0                  # eth_random_addr: unicast
        assert eeprom[4] & 0x02 == 0x02               # locally administered


def _calibrated_eeprom() -> bytes:
    """Synthetic EEPROM with this unit's real BBP-tune words (R17 VGC = 0x3b)."""
    ee = bytearray(_synthetic_eeprom())
    ee[0x31 * 2:0x31 * 2 + 2] = b"\x80\x68"   # BBPTUNE_R24 = 0x6880
    ee[0x32 * 2:0x32 * 2 + 2] = b"\x50\x38"   # BBPTUNE_R25 = 0x3850
    ee[0x33 * 2:0x33 * 2 + 2] = b"\x63\x73"   # BBPTUNE_R61 = 0x7363
    ee[0x34 * 2:0x34 * 2 + 2] = b"\x3b\xff"   # BBPTUNE_VGC = 0xff3b
    return bytes(ee)


# ----------------------------------------------------------------------
# Monitor entry + per-hop tune (rt2x00 operational sequence)
# ----------------------------------------------------------------------
def test_tune_hop_reseeds_agc():
    # Every channel hop must re-seed BBP R17 (the VGC) via reset_tuner — the
    # kernel AGC behaviour. Regression guard: if a refactor drops
    # reset_tuner from the hop, this fails (not just the pcap gate).
    t = FakeTransport()
    t.device_enabled_radio = True
    monitor.tune_hop(t, RF2525E, 1, _calibrated_eeprom(), ANTENNA_A, ANTENNA_A)
    assert _bbp_writes(t)[17] == 0x3B


def test_tune_hop_restarts_rx_when_the_tune_raises(monkeypatch):
    """rt2x00mac_config always turns RX back on (rt2x00mac.c:349)."""
    import pytest
    import usb.core
    from wifit3.chips.rt2500usb import chan as chan_mod
    from wifit3.chips.rt2500usb.constants import TXRX_CSR2_DISABLE_RX

    def failing_config_ant(*_a, **_kw):
        raise usb.core.USBError("timeout")

    monkeypatch.setattr(chan_mod, "config_ant", failing_config_ant)
    t = FakeTransport()
    t.device_enabled_radio = True
    t.rx_queue_started = True
    with pytest.raises(usb.core.USBError):
        monitor.tune_hop(t, RF2525E, 1, _calibrated_eeprom(), ANTENNA_A, ANTENNA_A)
    assert not t.regs[TXRX_CSR2] & TXRX_CSR2_DISABLE_RX


def test_enable_monitor_filter():
    t = FakeTransport()
    t.device_enabled_radio = True
    monitor.enable_monitor(t, RF2525E, _calibrated_eeprom(), ANTENNA_A, ANTENNA_A)
    assert t.regs[TXRX_CSR2] == 0x46      # drop CRC/PLCP/version; accept ToDS, RX on


# ----------------------------------------------------------------------
# RX decode (RXD trails the frame)
# ----------------------------------------------------------------------
def test_parse_rx_urb_beacon():
    frame = _synthetic_beacon()
    fcs_pad = b"\x00\x00\x00\x00"         # hardware appends a 4-byte FCS;
                                          # parser strips it before yielding.
    on_air = frame + fcs_pad
    size = len(on_air)                    # DATABYTE_COUNT is the on-air len
    word0 = (size << 16)
    word1 = 0x50                          # RSSI raw 0x50 = 80
    rxd = struct.pack("<4I", word0, word1, 0, 0)
    urb = on_air + b"\x00" + rxd          # 1 alignment-pad byte before RXD

    rx = parse_rx_urb(urb, rssi_offset=120)
    assert rx is not None
    assert rx.mpdu == frame               # FCS stripped, MPDU body intact
    assert rx.rssi_dbm == 80 - 120        # -40 dBm
    assert rx.has_fcs_error is False
    assert rx.ofdm is False


def test_parse_rx_urb_crc_error_flagged():
    frame = _synthetic_beacon()
    word0 = (len(frame) << 16) | 0x20     # RXD_W0_CRC_ERROR
    rxd = struct.pack("<4I", word0, 0x40, 0, 0)
    rx = parse_rx_urb(frame + rxd)
    assert rx is not None and rx.has_fcs_error is True


def test_parse_rx_urb_too_short():
    assert parse_rx_urb(b"\x00" * 8) is None


@pytest.mark.parametrize("size", [0, 2433])
def test_parse_rx_urb_drops_wrong_frame_size(size, caplog):
    # rt2x00dev.c:776-781
    rxd = struct.pack("<4I", size << 16, 0x40, 0, 0)
    assert parse_rx_urb(bytes(2436) + rxd) is None
    assert [r.getMessage() for r in caplog.records] == [f"Wrong frame size {size} max 2432"]


@pytest.mark.parametrize("size", [1, 4])
def test_parse_rx_urb_drops_frame_no_longer_than_fcs(size):
    # mac80211 rx.c:893-899
    rxd = struct.pack("<4I", size << 16, 0x40, 0, 0)
    assert parse_rx_urb(bytes(size) + rxd) is None


@pytest.mark.parametrize("signal, type, bitrates, rate_idx", [
    (110, RXDONE_SIGNAL_BITRATE, rt2x00_supported_rates, 3),
    (0x0b, RXDONE_SIGNAL_PLCP, rt2x00_supported_rates, 4),
    (0x0b, RXDONE_SIGNAL_PLCP, rt2x00_supported_rates[4:], 0),
    (0x0c, RXDONE_SIGNAL_PLCP, rt2x00_supported_rates[4:], 7),
])
def test_rxdone_read_signal_finds_rate_idx(signal, type, bitrates, rate_idx, caplog):
    # rt2x00dev.c:707-720
    assert rt2x00lib_rxdone_read_signal(signal, type, bitrates) == rate_idx
    assert caplog.records == []


def test_rxdone_read_signal_warns_on_unrecognized_signal(caplog):
    # rt2x00dev.c:731-734
    assert rt2x00lib_rxdone_read_signal(0x01, RXDONE_SIGNAL_PLCP, rt2x00_supported_rates[4:]) == 0
    assert [r.getMessage() for r in caplog.records] == [
        "Frame received with unrecognized signal, mode=0x0000, signal=0x0001, type=1"]


def test_parse_rx_urb_reads_signal_before_fcs_len_drop(caplog):
    # rt2x00dev.c:811 runs before mac80211's FCS_LEN drop (rx.c:893-899)
    rxd = struct.pack("<4I", 4 << 16, 0x0000, 0, 0)
    assert parse_rx_urb(bytes(4) + rxd) is None
    assert [r.getMessage() for r in caplog.records] == [
        "Frame received with unrecognized signal, mode=0x0000, signal=0x0000, type=2"]


def test_read_rx_burst_reads_data_size_plus_desc_size():
    # rt2x00queue.c:37, rt2500usb.c:1856-1857
    dev = MagicMock()
    dev.read.return_value = b"\x01"
    rt2500usb_driver.read_rx_burst(dev, 0x81)
    assert dev.read.call_args.args[:2] == (0x81, 2448)


# ----------------------------------------------------------------------
# Monitor filter
# ----------------------------------------------------------------------
def test_config_filter_monitor_value():
    t = FakeTransport()
    config_filter(t, FIF_ALLMULTI | FIF_CONTROL | FIF_PSPOLL | FIF_OTHER_BSS, monitoring=True)
    # Accept real frames (accept bits clear); drop the CRC/PLCP/version error
    # classes the RX loop discards anyway.
    assert t.regs[TXRX_CSR2] == (
        TXRX_CSR2_DROP_CRC | TXRX_CSR2_DROP_PHYSICAL | TXRX_CSR2_DROP_VERSION_ERROR
    )
    assert t.regs[TXRX_CSR2] == 0x0046


# ----------------------------------------------------------------------
# init_registers
# ----------------------------------------------------------------------
def test_init_registers_sequence():
    t = FakeTransport()
    init_registers(t, revision=0x0005)    # rev nibble 5 ≥ VERSION_C

    # Prologue: USB test-mode + the magic single-write 0x0308 ← 0xf0.
    assert ("sw", USB_DEVICE_MODE, 0x0001, USB_MODE_TEST) in t.writes
    assert ("sw", USB_SINGLE_WRITE, 0x0308, 0x00F0) in t.writes
    # Fixed writes.
    assert (TXRX_CSR21, 0xE78F) in t.writes
    assert (MAC_CSR9, 0xFF1D) in t.writes
    # Final state: HOST_READY latched, AUTO_SEQUENCE set.
    assert t.regs[MAC_CSR1] & MAC_CSR1_HOST_READY
    assert t.regs[TXRX_CSR1] & TXRX_CSR1_AUTO_SEQUENCE


def test_set_state_settles():
    t = FakeTransport()
    # Should not raise (FakeTransport reports AWAKE current-state).
    set_state(t, STATE_AWAKE)


# ----------------------------------------------------------------------
# RF / channel encoding
# ----------------------------------------------------------------------
def test_rf_write_encoding():
    t = FakeTransport()
    rf_write(t, 2, 0x000008AA)
    assert (PHY_CSR9, 0x08AA) in t.writes
    # PHY_CSR10 = RF_BUSY(0x8000) | NUMBER_OF_BITS=20(0x1400) | high byte 0.
    assert (PHY_CSR10, 0x9400) in t.writes


def test_config_channel_2525e_halfband_first():
    t = FakeTransport()
    config_channel(t, RF2525E, 1, txpower=MAX_TXPOWER)
    # The first RF write must be the half-band RF[2] = 0x000008aa.
    first_phy9 = next(v for (a, v) in t.writes if a == PHY_CSR9)
    assert first_phy9 == 0x08AA


def test_txpower_to_dev_casts_to_u8_before_the_clamp():
    assert TXPOWER_TO_DEV(-1) == MAX_TXPOWER
    assert TXPOWER_TO_DEV(256 + 20) == 20


def test_config_txpower_reads_rf3_from_the_rf_shadow():
    t = FakeTransport()
    config_channel(t, RF2525E, 6, txpower=MAX_TXPOWER)
    t.writes.clear()
    config_txpower(t, 20)
    rf3 = set_field16(RF_VALS_2525E[6][2], RF3_TXPOWER, 20)
    assert _rf_write_values(t) == [rf3]
    assert t.rf[3 - 1] == rf3


def test_config_ant_runs_for_rf2525e():
    t = FakeTransport()
    # Should issue BBP (PHY_CSR7) writes + PHY_CSR5/6 writes without error.
    config_ant(t, RF2525E, ANTENNA_A, ANTENNA_A)
    assert t.writes  # at least some writes happened


# ----------------------------------------------------------------------
# RF-chip generalization: every EEPROM RF variant, not just the reference
# ----------------------------------------------------------------------
def _rf_write_values(t: "FakeTransport") -> list[int]:
    """Reconstruct each rf_write's full 20-bit value from the PHY_CSR9 (low 16)
    + PHY_CSR10 (high byte) write pair the serial RF programming emits."""
    vals: list[int] = []
    low: int | None = None
    for addr, val in t.writes:
        if isinstance(addr, str):
            continue
        if addr == PHY_CSR9:
            low = val & 0xFFFF
        elif addr == PHY_CSR10 and low is not None:
            vals.append(low | ((val & 0xFF) << 16))
            low = None
    return vals


def _expected_rf(table, channel, txpower):
    rf1, rf2, rf3, rf4 = table[channel]
    rf3 = set_field16(rf3, RF3_TXPOWER, txpower)
    return [rf1, rf2, rf3] + ([rf4] if rf4 else [])


def test_rf_tables_cover_all_six_chips():
    for table in (RF_VALS_2522, RF_VALS_2523, RF_VALS_2524,
                  RF_VALS_2525, RF_VALS_2525E):
        assert set(table) == set(range(1, 15))
    # rt2500usb.c:1616-1660, in the C's order (the C keys 56 as 66)
    assert list(RF_VALS_5222) == list(range(1, 15)) + [
        36, 40, 44, 48, 52, 56, 60, 64,
        100, 104, 108, 112, 116, 120, 124, 128, 132, 136,
        140, 149, 153, 157, 161]


def test_rf_vals_match_kernel_literals():
    # Transcription guard vs rt2500usb.c rf_vals_* arrays (spot channels).
    assert RF_VALS_2522[1] == (0x00002050, 0x000c1fda, 0x00000101, 0x00000000)
    assert RF_VALS_2523[1] == (0x00022010, 0x00000c9e, 0x000e0111, 0x00000a1b)
    assert RF_VALS_2524[14] == (0x00032020, 0x00000d1a, 0x00000101, 0x00000a03)
    assert RF_VALS_5222[14] == (0x00022020, 0x000011ae, 0x00000101, 0x00000a1b)


def test_config_channel_rf2522_plain_no_halfband_no_rf4():
    # RF2522: plain rf1/rf2/rf3 writes, no half-band pre-tune, no RF[4].
    t = FakeTransport()
    config_channel(t, RF2522, 1, txpower=MAX_TXPOWER)
    assert _rf_write_values(t) == _expected_rf(RF_VALS_2522, 1, MAX_TXPOWER)


def test_config_channel_rf5222_no_halfband_with_rf4():
    # RF5222: four writes (rf1..rf4), no half-band (that is RF2525E-only).
    t = FakeTransport()
    config_channel(t, RF5222, 6, txpower=MAX_TXPOWER)
    vals = _rf_write_values(t)
    assert vals == _expected_rf(RF_VALS_5222, 6, MAX_TXPOWER)
    assert len(vals) == 4                       # RF2525E ch would be 6 (half-band pair)


@pytest.mark.parametrize("channel, rf1, rf2, rf3, rf4", [
    (36, 0x00022010, 0x00018896, 0x00000101, 0x00000a1f),     # rt2500usb.c:1633
    (56, 0x00022010, 0x000188aa, 0x00000101, 0x00000a1f),     # rt2500usb.c:1638 (keyed 66 in the C)
    (100, 0x00022010, 0x00008802, 0x00000101, 0x00000a0f),    # rt2500usb.c:1643
    (149, 0x00022020, 0x000090a6, 0x00000101, 0x00000a07),    # rt2500usb.c:1656
])
def test_config_channel_rf5222_5ghz_rows(channel, rf1, rf2, rf3, rf4):
    t = FakeTransport()
    config_channel(t, RF5222, channel, txpower=MAX_TXPOWER)
    assert _rf_write_values(t) == [rf1, rf2, set_field16(rf3, RF3_TXPOWER, MAX_TXPOWER), rf4]


def test_config_channel_rf2525e_reference_unchanged():
    # The hardware-verified reference path is byte-identical: half-band RF[2]
    # pre-write + RF[4] pre-write, then rf1..rf4 — six RF writes for ch1.
    t = FakeTransport()
    config_channel(t, RF2525E, 1, txpower=MAX_TXPOWER)
    vals = _rf_write_values(t)
    assert vals[0] == 0x000008AA                 # half-band pre-tune (ch1)
    assert len(vals) == 6


def test_config_ant_iq_flip_for_rf5222():
    # The antenna path already generalizes: RF5222 flips TX I/Q like RF2525E.
    t = FakeTransport()
    config_ant(t, RF5222, ANTENNA_A, ANTENNA_A)
    assert t.regs[PHY_CSR5] & PHY_CSR5_CCK_FLIP


def _eeprom_with_rf(rf_type: int) -> bytes:
    """Synthetic EEPROM whose ANTENNA word reports ``rf_type`` with tx/rx=A."""
    ee = bytearray(_synthetic_eeprom())
    word = set_field16(0, 0x000C, ANTENNA_A)     # EEPROM_ANTENNA_TX_DEFAULT
    word = set_field16(word, 0x0030, ANTENNA_A)  # EEPROM_ANTENNA_RX_DEFAULT
    word = set_field16(word, 0xF800, rf_type)    # EEPROM_ANTENNA_RF_TYPE
    ee[0x16], ee[0x17] = word & 0xFF, (word >> 8) & 0xFF
    return bytes(ee)


@pytest.mark.parametrize("rf_type", [0x04, 0x07, 0x11])   # outside rt2500usb.c:1448-1453
async def test_connect_unknown_rf_fails_probe(rf_type, monkeypatch):
    # rt2500usb_init_eeprom: -ENODEV after the MAC_CSR0 read, before probe_hw's MAC_CSR19 write.
    t = FakeTransport(_eeprom_with_rf(rf_type))
    t.regs[MAC_CSR0] = RT2570_VERSION_C
    drv = RT2500USBDriver(dev=None)
    drv.transport = t
    monkeypatch.setattr(drv, "_claim", lambda: None)
    monkeypatch.setattr(rt2500usb_driver, "rt2x00usb_find_endpoints", lambda dev: (0x81, 0x01, 64))
    with pytest.raises(BringUpError, match="probe: Invalid RF chipset detected"):
        await drv.connect()
    assert all(w[0] != MAC_CSR19 for w in t.writes)


@pytest.mark.parametrize("rf_type, channels", [
    (RF2525E, list(range(1, 15))),
    (RF5222, list(range(1, 15)) + [36, 40, 44, 48, 149, 153, 157, 161, 52, 56, 60, 64,
                                   100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140]),
])
async def test_connect_exposes_5ghz_channels_only_for_rf5222(rf_type, channels, monkeypatch):
    # rt2500usb_probe_hw_mode (rt2500usb.c:1714-1717): only RF5222 adds SUPPORT_BAND_5GHZ
    t = FakeTransport(_eeprom_with_rf(rf_type))
    t.regs[MAC_CSR0] = RT2570_VERSION_C
    drv = RT2500USBDriver(dev=None)
    drv.transport = t
    monkeypatch.setattr(drv, "_claim", lambda: None)
    monkeypatch.setattr(rt2500usb_driver, "rt2x00usb_find_endpoints", lambda dev: (0x81, 0x01, 64))
    monkeypatch.setattr(rt2500usb_driver, "init_bbp", lambda t, eeprom: None)   # BBP[0] reads 0 here
    monkeypatch.setattr(rt2500usb_driver, "RxReaderThread", MagicMock())
    assert await drv.connect()
    assert drv.SUPPORTED_CHANNELS == channels
    assert RT2500USBDriver.SUPPORTED_CHANNELS == list(range(1, 15))


async def test_connect_overwrites_the_eeprom_rssi_offset_with_default_rssi_offset(monkeypatch):
    # init_eeprom reads 119 (rt2500usb.c:1500-1502); probe_hw sets 120 (rt2500usb.c:1791)
    t = FakeTransport(_synthetic_eeprom())
    t.regs[MAC_CSR0] = RT2570_VERSION_C
    drv = RT2500USBDriver(dev=None)
    drv.transport = t
    monkeypatch.setattr(drv, "_claim", lambda: None)
    monkeypatch.setattr(rt2500usb_driver, "rt2x00usb_find_endpoints", lambda dev: (0x81, 0x01, 64))
    monkeypatch.setattr(rt2500usb_driver, "init_bbp", lambda t, eeprom: None)   # BBP[0] reads 0 here
    monkeypatch.setattr(rt2500usb_driver, "RxReaderThread", MagicMock())
    assert await drv.connect()
    assert drv._rssi_offset == 120


async def test_set_channel_tunes_an_rf5222_5ghz_row(monkeypatch):
    # rf_vals_5222 channel 36 (rt2500usb.c:1633)
    t = FakeTransport(_eeprom_with_rf(RF5222))
    t.regs[MAC_CSR0] = RT2570_VERSION_C
    drv = RT2500USBDriver(dev=None)
    drv.transport = t
    monkeypatch.setattr(drv, "_claim", lambda: None)
    monkeypatch.setattr(rt2500usb_driver, "rt2x00usb_find_endpoints", lambda dev: (0x81, 0x01, 64))
    monkeypatch.setattr(rt2500usb_driver, "init_bbp", lambda t, eeprom: None)   # BBP[0] reads 0 here
    monkeypatch.setattr(rt2500usb_driver, "RxReaderThread", MagicMock())
    assert await drv.connect()
    t.writes.clear()
    await drv.set_channel(36)
    assert _rf_write_values(t) == [
        0x00022010, 0x00018896, set_field16(0x00000101, RF3_TXPOWER, MAX_TXPOWER), 0x00000a1f]
    assert drv.current_channel == 36


@pytest.mark.parametrize("warm", [False, True])
async def test_connect_rx_reader_before_radio_on_started_before_filter(warm, monkeypatch):
    # rt2x00lib_enable_radio (rt2x00dev.c:57-77): RX URBs before STATE_RADIO_ON, ENABLED_RADIO
    # before start_queues; rt2x00lib_start sets STARTED (rt2x00dev.c:1303) before configure_filter.
    t = FakeTransport(_calibrated_eeprom())
    t.regs[MAC_CSR0] = RT2570_VERSION_C
    if warm:
        t.regs[MAC_CSR1] = MAC_CSR1_HOST_READY
    t.device_enabled_radio = False
    t.device_started = False
    csr2_writes = []
    fake_write16 = t.write16

    def recording_write16(addr: int, val: int) -> None:
        if addr == TXRX_CSR2:
            csr2_writes.append((val, t.device_enabled_radio, t.device_started))
        fake_write16(addr, val)

    t.write16 = recording_write16
    writes_at_rx_start = []

    class RecordingRxReader:
        def __init__(self, *args, **kwargs):
            pass

        def start(self) -> None:
            writes_at_rx_start.append(list(t.writes))

        async def stop(self) -> None:
            pass

    drv = RT2500USBDriver(dev=None)
    drv.transport = t
    monkeypatch.setattr(drv, "_claim", lambda: None)
    monkeypatch.setattr(rt2500usb_driver, "rt2x00usb_find_endpoints", lambda dev: (0x81, 0x01, 64))
    monkeypatch.setattr(rt2500usb_driver, "read_rx_burst", lambda dev, ep: None)
    monkeypatch.setattr(rt2500usb_driver, "init_bbp", lambda t, eeprom: None)   # BBP[0] reads 0 here
    monkeypatch.setattr(rt2500usb_driver, "RxReaderThread", RecordingRxReader)
    assert await drv.connect()

    assert len(writes_at_rx_start) == 1
    assert all(w[0] not in ("sw", TXRX_CSR2) for w in writes_at_rx_start[0])
    first_filter = next(i for i, (val, _, _) in enumerate(csr2_writes) if val & TXRX_CSR2_DROP_CRC)
    queue_val, queue_enabled_radio, queue_started = csr2_writes[first_filter - 1]
    assert not queue_val & TXRX_CSR2_DISABLE_RX
    assert queue_enabled_radio and not queue_started
    assert csr2_writes[first_filter][2]


@pytest.mark.parametrize("mac_csr17_settles, logged", [
    # init_registers' set_device_state(STATE_AWAKE) -> -EBUSY, enable_radio -> -EIO (rt2500usb.c:832-833, 961-963)
    (False, ["Device failed to enter state 3 (-16)", "Device failed to enter state 4 (-5)"]),
    # BBP[0] reads 0: wait_bbp_ready -> -EACCES, enable_radio -> -EIO (rt2500usb.c:893-895, 905-906, 961-963)
    (True, ["BBP register access failed, aborting", "Device failed to enter state 4 (-5)"]),
])
async def test_connect_enable_radio_failure_logs_as_the_c_and_fails(
        mac_csr17_settles, logged, monkeypatch, caplog):
    monkeypatch.setattr(rt2500usb_mac.time, "sleep", lambda seconds: None)
    t = FakeTransport(_calibrated_eeprom())
    t.regs[MAC_CSR0] = RT2570_VERSION_C
    fake_read16 = t.read16

    def read16(addr: int) -> int:
        if addr == MAC_CSR17 and not mac_csr17_settles:
            return 0
        return fake_read16(addr)

    t.read16 = read16
    drv = RT2500USBDriver(dev=None)
    drv.transport = t
    monkeypatch.setattr(drv, "_claim", lambda: None)
    monkeypatch.setattr(rt2500usb_driver, "rt2x00usb_find_endpoints", lambda dev: (0x81, 0x01, 64))
    monkeypatch.setattr(rt2500usb_driver, "RxReaderThread", MagicMock())
    with pytest.raises(BringUpError, match="Input/output error"):
        await drv.connect()
    assert [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR] == logged


async def test_connect_ignores_a_set_state_timeout_in_config_ps(monkeypatch, caplog):
    # rt2500usb_config_ps drops set_device_state's result (rt2500usb.c:650)
    monkeypatch.setattr(rt2500usb_mac.time, "sleep", lambda seconds: None)
    t = FakeTransport(_calibrated_eeprom())
    t.regs[MAC_CSR0] = RT2570_VERSION_C
    t.device_started = False
    fake_read16 = t.read16

    def read16(addr: int) -> int:
        if addr == MAC_CSR17 and t.device_started:
            return 0
        return fake_read16(addr)

    t.read16 = read16
    drv = RT2500USBDriver(dev=None)
    drv.transport = t
    monkeypatch.setattr(drv, "_claim", lambda: None)
    monkeypatch.setattr(rt2500usb_driver, "rt2x00usb_find_endpoints", lambda dev: (0x81, 0x01, 64))
    monkeypatch.setattr(rt2500usb_driver, "init_bbp", lambda t, eeprom: None)   # BBP[0] reads 0 here
    monkeypatch.setattr(rt2500usb_driver, "RxReaderThread", MagicMock())
    assert await drv.connect()
    assert [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR] == [
        "Device failed to enter state 3 (-16)"]


def _warm_driver_with_endpoints(monkeypatch, endpoints):
    """A warm RT2570 whose interface 0 holds bulk ``endpoints`` (bEndpointAddress, wMaxPacketSize).
    Returns the driver, its transport, the bulk-IN endpoints read and the bulk-OUT writes."""
    interface = [SimpleNamespace(bEndpointAddress=address, bmAttributes=0x02, wMaxPacketSize=size)
                 for address, size in endpoints]
    written = []
    dev = SimpleNamespace(get_active_configuration=lambda: {(0, 0): interface},
                          write=lambda ep, buf, timeout: written.append((ep, bytes(buf))) or len(buf))
    t = FakeTransport(_calibrated_eeprom())
    t.regs[MAC_CSR0] = RT2570_VERSION_C
    t.regs[MAC_CSR1] = MAC_CSR1_HOST_READY
    t.device_present = True
    drv = RT2500USBDriver(dev=dev)
    drv.transport = t
    monkeypatch.setattr(drv, "_claim", lambda: None)
    reads = []
    monkeypatch.setattr(rt2500usb_driver, "read_rx_burst", lambda dev, ep: reads.append(ep))
    monkeypatch.setattr(rt2500usb_driver, "RxReaderThread", MagicMock())
    return drv, t, reads, written


@pytest.mark.parametrize("endpoints", [[(0x81, 64)], [(0x01, 64)]])
async def test_connect_without_bulk_in_or_bulk_out_fails_with_epipe(endpoints, monkeypatch, caplog):
    # rt2x00usb_find_endpoints (rt2x00usb.c:631-634), at ifup after probe_hw (rt2x00dev.c:1257, 1289)
    drv, t, reads, written = _warm_driver_with_endpoints(monkeypatch, endpoints)
    with pytest.raises(BringUpError, match="Broken pipe"):
        await drv.connect()
    assert [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR] == [
        "Bulk-in/Bulk-out endpoints not found"]
    assert t.writes[-1][0] == MAC_CSR19
    assert reads == []


async def test_connect_reads_the_last_bulk_in_and_sends_on_the_first_bulk_out(monkeypatch):
    # rt2x00usb_find_endpoints (rt2x00usb.c:612-623): every bulk-IN goes to rx, bulk-OUTs to tx[0], tx[1]...
    drv, t, reads, written = _warm_driver_with_endpoints(
        monkeypatch, [(0x81, 64), (0x01, 64), (0x82, 64), (0x02, 64)])
    assert await drv.connect()
    await drv.inject_frame(_synthetic_beacon())
    assert set(reads) == {0x82}
    assert [ep for ep, buf in written] == [0x01]


async def test_set_channel_to_the_current_channel_writes_nothing(monkeypatch):
    # ieee80211_set_monitor_channel returns 0 on an identical chandef (mac80211 cfg.c:1068-1070)
    drv, t, reads, written = _warm_driver_with_endpoints(monkeypatch, [(0x81, 64), (0x01, 64)])
    assert await drv.connect()
    writes = len(t.writes)
    await drv.set_channel(1)
    assert len(t.writes) == writes


async def test_a_tune_that_raises_restarts_rx_and_leaves_the_channel_unchanged(monkeypatch):
    # rt2x00mac_config always restarts RX (rt2x00mac.c:346-348); curr_freq set after config (rt2x00config.c:252-253)
    drv, t, reads, written = _warm_driver_with_endpoints(monkeypatch, [(0x81, 64), (0x01, 64)])
    assert await drv.connect()
    fake_write16 = t.write16

    def write16(addr: int, val: int) -> None:
        if addr == PHY_CSR10:
            raise usb.core.USBError("device not present", errno=errno.ENODEV)
        fake_write16(addr, val)

    t.write16 = write16
    with pytest.raises(usb.core.USBError):
        await drv.set_channel(6)
    assert not t.regs[TXRX_CSR2] & TXRX_CSR2_DISABLE_RX
    assert drv.current_channel == 1


@pytest.mark.parametrize("max_packet_size, frame_len, urb_len", [
    (64, 428, 450),     # TXD + frame = 448, a multiple of 64
    (512, 428, 448),
    (512, 492, 514),    # TXD + frame = 512
])
async def test_inject_pads_against_the_bulk_out_max_packet_size(max_packet_size, frame_len, urb_len, monkeypatch):
    # rt2x00usb_assign_endpoint usb_maxpacket (rt2x00usb.c:589-596); rt2500usb_get_tx_data_len (rt2500usb.c:1199-1211)
    drv, t, reads, written = _warm_driver_with_endpoints(monkeypatch, [(0x81, 64), (0x01, max_packet_size)])
    assert await drv.connect()
    frame = _synthetic_beacon()
    frame = frame + bytes(frame_len - len(frame))
    await drv.inject_frame(frame)
    assert [len(buf) for ep, buf in written] == [urb_len]


def test_parse_eeprom_non_reference_rf_variant():
    # A card reporting RF2522 (not the RF2525E reference) parses cleanly.
    drv = RT2500USBDriver(dev=None)
    drv._parse_eeprom(_eeprom_with_rf(RF2522))
    assert drv.rf_type == RF2522
    assert (drv._ant_tx, drv._ant_rx) == (ANTENNA_A, ANTENNA_A)


# ----------------------------------------------------------------------
# TX descriptor build: the shapes of the captured aireplay-ng TX URBs, fields from the C
# ----------------------------------------------------------------------
_STA = bytes([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])
_AP = bytes([0x02, 0x66, 0x77, 0x88, 0x99, 0xAA])
_BROADCAST = b"\xff" * 6


def _txd_fields(txd: bytes) -> dict[str, int]:
    word0, word1, word2, word3, word4 = struct.unpack("<5I", txd)
    assert (word3, word4) == (0, 0)
    return {
        "retry_limit": get_field16(word0, TXD_W0_RETRY_LIMIT),
        "more_frag": get_field16(word0, TXD_W0_MORE_FRAG),
        "ack": get_field16(word0, TXD_W0_ACK),
        "ofdm": get_field16(word0, TXD_W0_OFDM),
        "new_seq": get_field16(word0, TXD_W0_NEW_SEQ),
        "ifs": get_field16(word0, TXD_W0_IFS),
        "length": get_field16(word0, TXD_W0_DATABYTE_COUNT),
        "aifs": get_field16(word1, TXD_W1_AIFS),
        "cw_min": get_field16(word1, TXD_W1_CWMIN),
        "cw_max": get_field16(word1, TXD_W1_CWMAX),
        "signal": get_field16(word2, TXD_W2_PLCP_SIGNAL),
        "service": get_field16(word2, TXD_W2_PLCP_SERVICE),
        "plcp_length": (get_field16(word2, TXD_W2_PLCP_LENGTH_HIGH) << 8) | get_field16(word2, TXD_W2_PLCP_LENGTH_LOW),
    }


@pytest.mark.parametrize("frame, ack, first_fragment", [
    (b"\x40\x00" + bytes(2) + _BROADCAST + _STA + _BROADCAST + bytes(2) + b"\x00\x00" + bytes(16), False, True),
    (b"\x40\x00" + bytes(2) + _BROADCAST + _STA + _BROADCAST + bytes(2) + b"\x00\x04test" + bytes(17), False, True),
    (b"\xb4\x00" + bytes(2) + _AP + _STA, True, False),                                 # RTS
    (b"\x48\x01" + bytes(2) + _AP + _STA + _AP + bytes(2), True, True),                 # null data
    (b"\xb0\x00" + bytes(2) + _AP + _STA + _AP + bytes(2) + bytes(6), True, True),      # auth
    (b"\xc0\x00" + bytes(2) + _STA + _AP + _AP + bytes(2) + b"\x07\x00", True, True),   # deauth
])
def test_build_tx_desc_captured_frame_shapes(frame, ack, first_fragment):
    # rt2x00queue_create_tx_descriptor + _plcp (rt2x00queue.c:226-282, 384-479), rt2500usb_write_tx_desc
    # (rt2500usb.c:1056-1111); 1 Mbps CCK: GET_DURATION(len + 4, 10), no residual.
    fields = _txd_fields(build_tx_desc(frame, ack, rt2x00_supported_rates[0]))
    assert fields == {
        "retry_limit": 0, "more_frag": 0, "ack": int(ack), "ofdm": 0, "new_seq": int(first_fragment),
        "ifs": IFS_BACKOFF if first_fragment else IFS_SIFS, "length": len(frame),
        "aifs": 2, "cw_min": 5, "cw_max": 10,
        "signal": 0x00, "service": 0x04, "plcp_length": (len(frame) + 4) * 8 * 10 // 10,
    }


def test_build_tx_desc_more_fragments():
    frame = b"\x08\x04" + bytes(2) + _AP + _STA + _AP + bytes(2) + bytes(8)
    assert _txd_fields(build_tx_desc(frame, True, rt2x00_supported_rates[0]))["more_frag"] == 1


def test_build_tx_desc_ofdm_6mbps():
    # rt2x00_supported_rates[4]; OFDM PLCP length is the byte count split 6/6 bits (rt2x00queue.c:257-260)
    frame = b"\xc0\x00" + bytes(2) + _STA + _AP + _AP + bytes(2) + b"\x07\x00" + bytes(100)
    fields = _txd_fields(build_tx_desc(frame, True, rt2x00_supported_rates[4]))
    data_length = len(frame) + 4
    assert (fields["ofdm"], fields["signal"], fields["service"]) == (1, 0x0b, 0x04)
    assert fields["plcp_length"] == (((data_length >> 6) & 0x3f) << 8) | (data_length & 0x3f)


def test_tx_data_len_rules():
    assert _tx_data_len(46, 64) == 46     # even, not a maxpacket multiple
    assert _tx_data_len(45, 64) == 46     # odd → round up to even
    assert _tx_data_len(64, 64) == 66     # exact maxpacket multiple → +2


def test_build_tx_urb_starts_with_desc():
    frame = _synthetic_beacon()
    urb = build_tx_urb(frame, False, rt2x00_supported_rates[0], usb_maxpacket=512)
    assert urb[:20] == build_tx_desc(frame, False, rt2x00_supported_rates[0])
    assert urb[20:20 + len(frame)] == frame
    assert len(urb) % 2 == 0


# ----------------------------------------------------------------------
# Driver registration surface
# ----------------------------------------------------------------------
def test_driver_claims_nintendo_connector():
    ids = {(d.vid, d.pid) for d in SUPPORTED_IDS}
    assert (0x0411, 0x008B) in ids
    assert len(SUPPORTED_IDS) == 29   # 31 kernel rows minus 2 non-RT2570 (BCM4320, ISL3887)
    assert RT2500USBDriver.SUPPORTED_CHANNELS == list(range(1, 15))


def test_driver_registered_in_manager():
    from wifit3.device.manager import driver_for
    cls, _ = driver_for(0x0411, 0x008B)   # the Nintendo/RT2570 id claimed above
    assert cls is RT2500USBDriver


class FakeUsbDev:
    """Records the last bulk write so we can assert inject_frame's path. Also models the
    control endpoint (a tiny CSR store) because inject now quiesces the RX engine — a
    TXRX_CSR2 read-modify-write via stop/start_queue_rx — around the bulk-OUT write."""

    def __init__(self):
        self.last_write = None
        self._regs: dict[int, int] = {}

    def write(self, ep, buf, timeout):
        self.last_write = (ep, bytes(buf))
        return len(buf)

    def ctrl_transfer(self, rt, req, val, idx, data_or_len, timeout):
        if isinstance(data_or_len, int):                 # vendor IN: CSR read
            v = self._regs.get(idx, 0)
            return bytes((v & 0xFF, (v >> 8) & 0xFF))[:data_or_len]
        b = bytes(data_or_len)                            # vendor OUT: CSR write
        if len(b) == 2:
            self._regs[idx] = b[0] | (b[1] << 8)
        return len(b)


async def test_enter_active_monitor_multiwrites_the_mac_into_mac_csr2_and_leaves_txrx_csr2():
    # rt2500usb_config_intf CONFIG_UPDATE_MAC (rt2500usb.c:460-462): conf->mac as one 6-byte USB_MULTI_WRITE
    drv = RT2500USBDriver(dev=MagicMock())
    drv.transport.device_started = True
    mac = bytes.fromhex("021122334455")

    assert await drv.enter_active_monitor(mac, bytes.fromhex("02aabbccddee")) == mac

    assert drv.dev.ctrl_transfer.call_args_list == [
        call(USB_VENDOR_REQUEST_OUT, USB_MULTI_WRITE, 0, MAC_CSR2, mac, REGISTER_TIMEOUT // 2)]
    assert all(c.args[3] != TXRX_CSR2 for c in drv.dev.ctrl_transfer.call_args_list)


async def test_exit_active_monitor_multiwrites_a_zero_mac_into_mac_csr2():
    # rt2x00mac_remove_interface -> rt2x00lib_config_intf(NULL): a zeroed conf.mac (rt2x00config.c:51-53)
    drv = RT2500USBDriver(dev=MagicMock())
    drv.transport.device_started = True

    await drv.exit_active_monitor()

    assert drv.dev.ctrl_transfer.call_args_list == [
        call(USB_VENDOR_REQUEST_OUT, USB_MULTI_WRITE, 0, MAC_CSR2, bytes(6), REGISTER_TIMEOUT // 2)]


async def test_driver_inject_frame_path():
    """The base inject_frame → _stamp_tx_seq → _inject_frame builds the TXD and bulk-outs it once."""
    drv = RT2500USBDriver(dev=FakeUsbDev())
    drv._tx_usb_endpoint = 0x01
    drv._tx_usb_maxpacket = 512
    drv.current_channel = 1
    frame = _synthetic_beacon()

    await drv.inject_frame(frame)

    ep, buf = drv.dev.last_write
    assert ep == 0x01
    stamped = frame[:22] + (0x10).to_bytes(2, "little") + frame[24:]
    assert buf[:20] == build_tx_desc(stamped, False, rt2x00_supported_rates[0])
    assert buf[20:20 + len(frame)] == stamped
