"""Unit tests for the RTL8822BU TX-descriptor build (monitor injection): HALMAC field offsets, the XOR-16
checksum, and the rtw_monitor_xmit_entry paths the captures don't reach (data frames, PKT_OFFSET pad)."""
from types import SimpleNamespace
from unittest.mock import MagicMock

from wifit3.chips.rtl8822bu_dkms.constants import (
    DESC_RATE1M,
    DESC_RATE24M,
    DESC_RATEVHTSS1MCS9,
    HALMAC_RQPN_4BULKOUT_8822B,
    RATEID_IDX_B,
    RATEID_IDX_VHT_1SS,
    RATEID_IDX_VHT_2SS,
    REG_LED_CFG,
    RF_1T1R,
    RF_2T2R,
    RTW_USB_SPEED_2,
)
from wifit3.chips.rtl8822bu_dkms.driver import Rtl8822buDkmsDriver
from wifit3.chips.rtl8822bu_dkms.tx import build_inject_txdesc

# A 26-byte deauth (FC=c0:00, dur, addr1=broadcast, addr2, addr3, seq) — addr1 multicast bit set.
_DEAUTH_BCAST = bytes.fromhex(
    "c0000000" "ffffffffffff" "001122334455" "001122334455" "0000")
# Same but a unicast addr1 (low bit of first octet clear).
_DEAUTH_UNICAST = bytes.fromhex(
    "c0000000" "020000000001" "001122334455" "001122334455" "0000")
# A 24-byte null data frame (FC=48:00) to a unicast addr1 / addr3.
_DATA_UNICAST = bytes.fromhex(
    "48000000" "020000000001" "001122334455" "020000000001" "0000")
# Same with a broadcast addr3.
_DATA_BCAST_ADDR3 = bytes.fromhex(
    "48000000" "020000000001" "001122334455" "ffffffffffff" "0000")
_HS = SimpleNamespace(usb_speed=RTW_USB_SPEED_2)


def test_size_and_frame_appended_verbatim():
    out = build_inject_txdesc(_HS, _DEAUTH_UNICAST)
    assert len(out) == 48 + len(_DEAUTH_UNICAST)
    assert out[48:] == _DEAUTH_UNICAST          # frame appended unmodified


def test_word0_fields():
    w0 = int.from_bytes(build_inject_txdesc(_HS, _DEAUTH_UNICAST)[0:4], "little")
    assert w0 & 0xFFFF == len(_DEAUTH_UNICAST)   # TXPKTSIZE
    assert (w0 >> 16) & 0xFF == 48               # OFFSET == desc size
    assert (w0 >> 26) & 1 == 1                   # LS
    assert (w0 >> 31) & 1 == 1                   # DISQSELSEQ


def test_word1_qsel_macid_rateid():
    w1 = int.from_bytes(build_inject_txdesc(_HS, _DEAUTH_UNICAST, rate_id=RATEID_IDX_B)[4:8], "little")
    assert w1 & 0x7F == 1                         # MACID == RTW_DEFAULT_MGMT_MACID (bcast mgmt)
    assert (w1 >> 8) & 0x1F == 0x12               # QSEL == QSLT_MGNT
    assert (w1 >> 16) & 0x1F == 8                 # RATE_ID == B


def test_matches_captured_aireplay_descriptor():
    # The exact 48-byte descriptor the capture's aireplay-ng injector emitted for a 42-byte broadcast
    # mgmt frame (FC=0x40) — docs/porting/METHODOLOGY.md step-4 byte-diff. Only the frame's own seqctl varies per send.
    frame = bytes([0x40, 0x00, 0x00, 0x00]) + b"\xff" * 6 + bytes(42 - 10)
    expected = bytes.fromhex(
        "2a003085011208000000003f0001000000003200000000000100000020a9000000800000"
        "000000000000000000000000")
    assert build_inject_txdesc(_HS, frame)[:48] == expected


def test_use_rate_and_datarate():
    d = build_inject_txdesc(_HS, _DEAUTH_UNICAST, hw_rate=DESC_RATE24M)
    assert (int.from_bytes(d[0x0C:0x10], "little") >> 8) & 1 == 1    # USE_RATE
    assert int.from_bytes(d[0x10:0x14], "little") & 0x7F == 0x08     # DATARATE 24M


def test_en_hwseq():
    d = build_inject_txdesc(_HS, _DEAUTH_UNICAST)
    assert (int.from_bytes(d[0x20:0x24], "little") >> 15) & 1 == 1   # EN_HWSEQ


def test_checksum_total_xor_is_zero():
    # The checksum field is inside the first 32 bytes (word7), so a correct XOR-16 makes the XOR of
    # all 16 leading words == 0 — exactly how the USB HW validates the descriptor.
    d = build_inject_txdesc(_HS, _DEAUTH_UNICAST)[:48]
    acc = 0
    for i in range(16):
        acc ^= int.from_bytes(d[2 * i:2 * i + 2], "little")
    assert acc == 0


def test_bmc_bit_tracks_addr1_group_bit():
    assert (int.from_bytes(build_inject_txdesc(_HS, _DEAUTH_BCAST)[0:4], "little") >> 24) & 1 == 1
    assert (int.from_bytes(build_inject_txdesc(_HS, _DEAUTH_UNICAST)[0:4], "little") >> 24) & 1 == 0


async def test_driver_inject_uses_1m_cck_on_2ghz():
    driver = Rtl8822buDkmsDriver(MagicMock())
    driver._channel = 1
    sent = []
    driver.transport.usb_write_port = lambda bulkout_id, data: sent.append(data)
    await driver.inject_frame(_DEAUTH_UNICAST)
    assert int.from_bytes(sent[0][0x10:0x14], "little") & 0x7F == DESC_RATE1M
    assert (int.from_bytes(sent[0][4:8], "little") >> 16) & 0x1F == RATEID_IDX_B


async def test_driver_inject_mgmt_uses_1m_cck_on_5ghz():
    # tx_rate is init_mlme_ext_priv's CCK 1M on every band (rtw_mlme_ext.c:1362-1365).
    driver = Rtl8822buDkmsDriver(MagicMock())
    driver._channel = 149
    sent = []
    driver.transport.usb_write_port = lambda bulkout_id, data: sent.append(data)
    await driver.inject_frame(_DEAUTH_UNICAST)
    assert int.from_bytes(sent[0][0x10:0x14], "little") & 0x7F == DESC_RATE1M
    assert (int.from_bytes(sent[0][4:8], "little") >> 16) & 0x1F == RATEID_IDX_B


async def _inject_sent(frame: bytes, rf_type: int = RF_2T2R) -> bytes:
    driver = Rtl8822buDkmsDriver(MagicMock())
    driver.transport.rf_type = rf_type
    driver.transport.usb_speed = RTW_USB_SPEED_2
    sent = []
    driver.transport.usb_write_port = lambda bulkout_id, data: sent.append(data)
    await driver.inject_frame(frame)
    return sent[0]


async def test_driver_inject_data_uses_vht1ss_mcs9_and_vht_2ss_on_2t2r():
    # update_monitor_frame_attrib (rtw_mlme_ext.c:7628-7686): MGN_VHT1SS_MCS9, RATEID_IDX_VHT_2SS on RF_2T2R.
    sent = await _inject_sent(_DATA_UNICAST)
    assert int.from_bytes(sent[0x10:0x14], "little") & 0x7F == DESC_RATEVHTSS1MCS9
    assert (int.from_bytes(sent[4:8], "little") >> 16) & 0x1F == RATEID_IDX_VHT_2SS
    assert (int.from_bytes(sent[0x10:0x14], "little") >> 18) & 0x3F == 12     # retry_ctrl _FALSE


async def test_driver_inject_data_uses_vht_1ss_on_1t1r():
    sent = await _inject_sent(_DATA_UNICAST, RF_1T1R)
    assert (int.from_bytes(sent[4:8], "little") >> 16) & 0x1F == RATEID_IDX_VHT_1SS


async def test_driver_inject_data_to_broadcast_addr3_uses_24m():
    # rtw_xmit.c:4930-4932: MGN_24M when addr3 or addr1 is broadcast.
    sent = await _inject_sent(_DATA_BCAST_ADDR3)
    assert int.from_bytes(sent[0x10:0x14], "little") & 0x7F == DESC_RATE24M
    assert (int.from_bytes(sent[4:8], "little") >> 16) & 0x1F == RATEID_IDX_VHT_2SS


async def test_driver_inject_pads_8_bytes_when_desc_plus_frame_is_a_bulk_size_multiple():
    # update_txdesc (rtl8822bu_xmit.c:52-95) + rtw_dump_xframe (:406-414): 48 + 464 = 512 at USB 2.0 keeps
    # PKT_OFFSET 1 and writes len + 56 with the 8-byte zero pad before the frame.
    frame = _DEAUTH_UNICAST + bytes(464 - len(_DEAUTH_UNICAST))
    sent = await _inject_sent(frame)
    assert len(sent) == 48 + 8 + 464
    assert (int.from_bytes(sent[4:8], "little") >> 24) & 0x1F == 1
    assert sent[48:56] == bytes(8)
    assert sent[56:] == frame


async def test_driver_inject_has_no_pad_off_the_bulk_size_boundary():
    sent = await _inject_sent(_DEAUTH_UNICAST)
    assert len(sent) == 48 + len(_DEAUTH_UNICAST)
    assert (int.from_bytes(sent[4:8], "little") >> 24) & 0x1F == 0


def test_g_id_tracks_addr1_group_bit():
    # G_ID (word2[24:30]) = the RA station's beamforming group: 63 for a broadcast/group-addressed
    # frame, 0 for unicast (no BF station). Matches the captured aireplay injector byte-for-byte
    # (broadcast probe-req G_ID=63, unicast deauth G_ID=0); a hardcoded 63 broke unicast injection.
    assert (int.from_bytes(build_inject_txdesc(_HS, _DEAUTH_BCAST)[8:12], "little") >> 24) & 0x3F == 0x3F
    assert (int.from_bytes(build_inject_txdesc(_HS, _DEAUTH_UNICAST)[8:12], "little") >> 24) & 0x3F == 0x00


async def test_driver_inject_rides_the_extra_queue_pipe_with_four_bulkouts():
    driver = Rtl8822buDkmsDriver(MagicMock())
    driver.transport.pq_map = list(HALMAC_RQPN_4BULKOUT_8822B)
    await driver.inject_frame(_DEAUTH_UNICAST)
    assert driver.transport.usb_write_port.call_args.args[0] == 3     # MGNT -> pq_map[MG] = EXQ -> id 3


async def test_driver_inject_lights_the_led_then_turns_it_off():
    # swledon / swledoff -> pinmux_wl_led_sw_ctrl_88xx (halmac_gpio_88xx.c:74-83): on clears BIT(3), off sets it.
    driver = Rtl8822buDkmsDriver(MagicMock())
    driver._channel = 1
    writes = []
    driver.transport.read8 = lambda addr: writes[-1][1] if writes else (1 << 5) | (1 << 3)
    driver.transport.write8 = lambda addr, value: writes.append((addr, value))
    await driver.inject_frame(_DEAUTH_UNICAST)
    await driver._tx_led_task
    assert writes == [(REG_LED_CFG + 2, 1 << 5), (REG_LED_CFG + 2, (1 << 5) | (1 << 3))]
