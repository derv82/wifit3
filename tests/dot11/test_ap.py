"""Pure-spec tests for the AP-side response builders + the shared EAPOL-Key assembly."""
import struct

import pytest

from wifit3.dot11.ap import (
    BssConfig, Encryption, auth_resp, assoc_resp, build_beacon, build_probe_response, eapol_m1,
    beacon_clone,
)
from wifit3.dot11.eapol import (
    data_header, eapol_key, set_mic, LLC_SNAP_EAPOL, MIC_OFFSET, MIC_LEN, NONCE_LEN,
)
from wifit3.dot11.ie import ssid_ie, rates_ie, ext_rates_ie, iter_information_elements
from wifit3.dot11.rsn import CIPHER_TKIP

_BSSID = bytes.fromhex("112233445566")
_CLIENT = bytes.fromhex("aabbccddeeff")
_ANONCE = bytes(range(32))

# A transition-mode RSN IE: CCMP group+pairwise, AKMs = PSK(2) + SAE(8), MFPC set.
_RSN_PSK_SAE = bytes.fromhex("30180100000fac040100000fac040200000fac02000fac088000")
_RSNXE = bytes.fromhex("f40120")   # SAE hash-to-element advert


def test_auth_resp_is_open_system_seq2_status0():
    f = auth_resp(_BSSID, _CLIENT)
    assert f[0:2] == b"\xb0\x00"
    assert f[4:10] == _CLIENT and f[10:16] == _BSSID and f[16:22] == _BSSID
    assert f[24:] == b"\x00\x00\x02\x00\x00\x00"      # alg 0, seq 2, status 0


def test_assoc_resp_success_with_privacy_and_rates():
    f = assoc_resp(_BSSID, _CLIENT, aid=1)
    assert f[0:2] == b"\x10\x00"
    assert f[24:26] == b"\x11\x00"                    # ESS + Privacy
    assert f[26:28] == b"\x00\x00"                    # status success
    assert f[28:30] == b"\x01\xc0"                    # AID 1, two MSBs set
    assert rates_ie() in f


def test_reassoc_resp_frame_type():
    assert assoc_resp(_BSSID, _CLIENT, reassoc=True)[0:2] == b"\x30\x00"


def test_assoc_resp_copies_beacon_elements_in_hostapd_order():
    wmm = bytes.fromhex("dd07" "0050f202" "0101" "00")
    wps = bytes.fromhex("dd05" "0050f204" "00")
    ext_cap = bytes.fromhex("7f03" "040000")
    ht_op = bytes.fromhex("3d03" "010000")
    ht_cap = bytes.fromhex("2d02" "6e01")             # cap info 0x016e: 40 MHz bit set
    he_cap = bytes.fromhex("ff03" "230102")
    beacon = bytes(36) + ssid_ie(b"x") + wmm + wps + ext_cap + he_cap + ht_op + ht_cap
    f = assoc_resp(_BSSID, _CLIENT, twin_beacon=beacon)
    tail = f[30 + len(rates_ie() + ext_rates_ie()):]
    assert tail == ht_cap + ht_op + he_cap + ext_cap + wmm


def _beacon(capability: int, *elements: bytes) -> bytes:
    return bytes(24) + bytes(8) + struct.pack("<HH", 100, capability) + b"".join(elements)


def test_assoc_resp_capability_is_the_twin_beacon_capability_with_privacy():
    rm_enabled = bytes.fromhex("4605" "7100000000")
    rm_beacon = _beacon(0x1411, rm_enabled)             # ESS + Privacy + Short Slot + RM
    f = assoc_resp(_BSSID, _CLIENT, twin_beacon=rm_beacon)
    assert f[24:26] == struct.pack("<H", 0x1411) and rm_enabled in f
    open_beacon = _beacon(0x0401)                       # ESS + Short Slot, no Privacy
    assert assoc_resp(_BSSID, _CLIENT, twin_beacon=open_beacon)[24:26] == struct.pack("<H", 0x0411)


def test_assoc_resp_copies_the_twin_beacon_rates_in_hostapd_order():
    supp = bytes.fromhex("0108" "828b0c1218243048")
    ext = bytes.fromhex("3202" "606c")
    rm_enabled = bytes.fromhex("4605" "7100000000")
    beacon = _beacon(0x0011, ssid_ie(b"x"), rm_enabled, ext, supp)
    f = assoc_resp(_BSSID, _CLIENT, channel=6, twin_beacon=beacon)
    assert f[30:] == supp + ext + rm_enabled
    assert rates_ie(6) not in f and ext_rates_ie(6) not in f


def test_assoc_resp_rates_follow_the_operating_channel():
    five = assoc_resp(_BSSID, _CLIENT, channel=36)
    assert rates_ie(36) in five and rates_ie(1) not in five
    assert ext_rates_ie(1) not in five                # Extended Rates is 2.4 GHz-only
    two = assoc_resp(_BSSID, _CLIENT, channel=6)
    assert rates_ie(6) in two and ext_rates_ie(6) in two


def test_eapol_m1_layout_fromds_no_mic():
    f = eapol_m1(_BSSID, _CLIENT, _ANONCE, replay=1)
    assert f[0:2] == b"\x08\x02"                      # Data, FromDS
    assert f[4:10] == _CLIENT and f[10:16] == _BSSID and f[16:22] == _BSSID
    assert f[24:32] == LLC_SNAP_EAPOL
    p = f[32:]
    assert p[0:2] == bytes([2, 3])                    # 802.1X v2, EAPOL-Key
    assert p[2:4] == struct.pack(">H", len(p) - 4)    # length covers the descriptor
    assert p[4] == 2                                  # RSN key descriptor
    assert p[5:7] == struct.pack(">H", 0x008A)        # key info: pairwise + ack + keyver2
    assert p[7:9] == struct.pack(">H", 16)            # CCMP key length
    assert p[9:17] == b"\x00\x00\x00\x00\x00\x00\x00\x01"
    assert p[17:49] == _ANONCE
    assert p[MIC_OFFSET:MIC_OFFSET + MIC_LEN] == bytes(MIC_LEN)


def test_beacon_clone_rejects_short_beacon():
    with pytest.raises(ValueError):
        beacon_clone(bytes(20), 1, encryption=Encryption.WPA2_PSK)


def test_data_header_direction():
    to_ap = data_header(to_ds=True, bssid=_BSSID, client=_CLIENT)
    assert to_ap[0:2] == b"\x08\x01" and to_ap[4:10] == _BSSID and to_ap[10:16] == _CLIENT
    from_ap = data_header(to_ds=False, bssid=_BSSID, client=_CLIENT)
    assert from_ap[0:2] == b"\x08\x02" and from_ap[4:10] == _CLIENT and from_ap[10:16] == _BSSID


def test_eapol_key_mic_offset_and_length_field():
    p = eapol_key(key_info=0x010A, key_len=0, replay=1, nonce=_ANONCE, key_data=b"\x30\x02\x01\x00")
    assert p[2:4] == struct.pack(">H", len(p) - 4)
    assert p[MIC_OFFSET:MIC_OFFSET + MIC_LEN] == bytes(MIC_LEN)
    assert p[17:49] == _ANONCE
    assert p.endswith(b"\x30\x02\x01\x00")


def test_eapol_key_rejects_bad_nonce():
    with pytest.raises(ValueError):
        eapol_key(key_info=0, key_len=0, replay=1, nonce=bytes(NONCE_LEN - 1))


def test_set_mic_splices_at_offset():
    p = eapol_key(key_info=0x010A, key_len=0, replay=1, nonce=_ANONCE)
    mic = bytes(range(16))
    out = set_mic(p, mic)
    assert out[MIC_OFFSET:MIC_OFFSET + MIC_LEN] == mic
    assert out[:MIC_OFFSET] == p[:MIC_OFFSET]
    assert out[MIC_OFFSET + MIC_LEN:] == p[MIC_OFFSET + MIC_LEN:]


# Expected bytes, typed from the beacon decisions (not from ap.py's constants).
_BEACON_HDR = "8000" "0000" "ffffffffffff" "112233445566" "112233445566" "0000"
_PROBE_RESP_HDR = "5000" "0000" "aabbccddeeff" "112233445566" "112233445566" "0000"
_TSF_0_INTERVAL_100 = "0000000000000000" "6400"
_CAP_24 = "3104"                       # ESS, Privacy, Short Preamble, Short Slot
_CAP_5 = "1100"                        # ESS, Privacy
_CAP_5_DFS = "1101"                    # ESS, Privacy, Spectrum Management
_CAP_24_OPEN = "2104"                  # ESS, Short Preamble, Short Slot
_CAP_5_OPEN = "0100"                   # ESS
_SSID_LAB = "00036c6162"
_RATES_24 = "010882848b960c121824"
_EXT_RATES_24 = "32043048606c"
_RATES_5 = "01088c129824b048606c"
_TIM = "050400010000"
_ERP = "2a0100"
_RSN_CCMP_GROUP = "30140100000fac040100000fac040100000fac020000"
_HT_CAP = "2d1a0c0000ff" + "00" * 22
_WMM = "dd180050f2020101000003a4000027a4000042435e0062322f00"
_COUNTRY = "070c555304" "24081e" "640c1e" "95051e"
_POWER_CONSTRAINT = "200100"
_TPC_REPORT = "23020d00"
_WPA1 = "dd160050f20101000050f20201000050f20201000050f202"


def _ht_op(channel: int) -> str:
    return f"3d16{channel:02x}" + "00" * 21


@pytest.mark.parametrize("channel, expected", [
    (1, _CAP_24 + _SSID_LAB + _RATES_24 + "030101" + _TIM + _ERP + _EXT_RATES_24
        + _RSN_CCMP_GROUP + _HT_CAP + _ht_op(1) + _WMM),
    (11, _CAP_24 + _SSID_LAB + _RATES_24 + "03010b" + _TIM + _ERP + _EXT_RATES_24
         + _RSN_CCMP_GROUP + _HT_CAP + _ht_op(11) + _WMM),
    (36, _CAP_5 + _SSID_LAB + _RATES_5 + _TIM + _RSN_CCMP_GROUP + _HT_CAP + _ht_op(36) + _WMM),
    (52, _CAP_5_DFS + _SSID_LAB + _RATES_5 + _TIM + _RSN_CCMP_GROUP + _HT_CAP + _ht_op(52) + _WMM),
    (144, _CAP_5_DFS + _SSID_LAB + _RATES_5 + _TIM + _RSN_CCMP_GROUP + _HT_CAP + _ht_op(144) + _WMM),
    (165, _CAP_5 + _SSID_LAB + _RATES_5 + _TIM + _RSN_CCMP_GROUP + _HT_CAP + _ht_op(165) + _WMM),
])
def test_build_beacon_bytes(channel, expected):
    beacon = build_beacon(BssConfig(_BSSID, b"lab", channel, Encryption.WPA2_PSK), tsf=0)
    assert beacon.hex() == _BEACON_HDR + _TSF_0_INTERVAL_100 + expected


@pytest.mark.parametrize("channel, expected", [
    (6, _CAP_24 + _SSID_LAB + _RATES_24 + "030106" + _ERP + _EXT_RATES_24
        + _RSN_CCMP_GROUP + _HT_CAP + _ht_op(6) + _WMM),
    (100, _CAP_5_DFS + _SSID_LAB + _RATES_5 + _RSN_CCMP_GROUP + _HT_CAP + _ht_op(100) + _WMM),
])
def test_build_probe_response_bytes(channel, expected):
    resp = build_probe_response(BssConfig(_BSSID, b"lab", channel, Encryption.WPA2_PSK), _CLIENT,
                                tsf=0)
    assert resp.hex() == _PROBE_RESP_HDR + _TSF_0_INTERVAL_100 + expected


@pytest.mark.parametrize("channel, expected", [
    (1, _CAP_24_OPEN + _SSID_LAB + _RATES_24 + "030101" + _TIM + _ERP + _EXT_RATES_24 + _HT_CAP + _ht_op(1) + _WMM),
    (36, _CAP_5_OPEN + _SSID_LAB + _RATES_5 + _TIM + _HT_CAP + _ht_op(36) + _WMM),
])
def test_build_beacon_open_bytes(channel, expected):
    beacon = build_beacon(BssConfig(_BSSID, b"lab", channel, Encryption.OPEN), tsf=0)
    assert beacon.hex() == _BEACON_HDR + _TSF_0_INTERVAL_100 + expected


def test_build_probe_response_open_bytes():
    resp = build_probe_response(BssConfig(_BSSID, b"lab", 6, Encryption.OPEN), _CLIENT, tsf=0)
    assert resp.hex() == (_PROBE_RESP_HDR + _TSF_0_INTERVAL_100 + _CAP_24_OPEN + _SSID_LAB
                          + _RATES_24 + "030106" + _ERP + _EXT_RATES_24 + _HT_CAP + _ht_op(6)
                          + _WMM)


def test_build_beacon_open_ignores_the_group_cipher():
    bss = BssConfig(_BSSID, b"lab", 6, Encryption.OPEN, group_cipher=CIPHER_TKIP)
    assert build_beacon(bss, tsf=0) == build_beacon(BssConfig(_BSSID, b"lab", 6, Encryption.OPEN), 0)


@pytest.mark.parametrize("channel", [1, 2, 6, 11, 13, 36, 40, 48, 52, 64, 100, 120, 144, 149, 153, 165])
def test_build_beacon_follows_the_channel(channel):
    beacon = build_beacon(BssConfig(_BSSID, b"lab", channel, Encryption.WPA2_PSK), tsf=0)
    bodies = {tag_id: body for tag_id, body, _elem in iter_information_elements(beacon, 36)}
    two_ghz = channel <= 14
    dfs = 52 <= channel <= 64 or 100 <= channel <= 144
    capability = 0x0011 | (0x0420 if two_ghz else 0) | (0x0100 if dfs else 0)
    assert struct.unpack_from("<H", beacon, 34)[0] == capability
    assert bodies.get(3) == (bytes([channel]) if two_ghz else None)
    assert (42 in bodies) == two_ghz
    assert (50 in bodies) == two_ghz
    assert bodies[61] == bytes([channel]) + bytes(21)


def test_build_beacon_tsf_ssid_and_target_elements():
    bss = BssConfig(_BSSID, b"x" * 32, 52, Encryption.WPA2_PSK, group_cipher=CIPHER_TKIP,
                    country=bytes.fromhex(_COUNTRY),
                    power_constraint=bytes.fromhex(_POWER_CONSTRAINT),
                    tpc_report=bytes.fromhex(_TPC_REPORT))
    beacon = build_beacon(bss, tsf=0xFFFFFFFFFFFFFFFF)
    rsn_tkip_group = _RSN_CCMP_GROUP[:14] + "02" + _RSN_CCMP_GROUP[16:]
    assert beacon.hex() == (_BEACON_HDR + "ffffffffffffffff" "6400" + _CAP_5_DFS + "0020" + "78" * 32
                            + _RATES_5 + _TIM + _COUNTRY + _POWER_CONSTRAINT + _TPC_REPORT
                            + rsn_tkip_group + _HT_CAP + _ht_op(52) + _WMM)


# A Wi-Fi 6 AP's beacon elements on ch 52 (MediaTek vendor driver), SSID replaced.
_WIFI6_TARGET_ELEMENTS = bytes.fromhex(
    "00034e6574" "01088c129824b048606c" "030134" "050400010000" + _COUNTRY + "200100" "23020d00"
    "c304122f2f2f" "46050200010000" "3308802a3a6a7a8a9bab" + _RSN_CCMP_GROUP
    + "2d1aef0913ffff" + "00" * 16 + "1804871100" "3d163405" + "00" * 20
    + "bf0cb279ca33faff0c03faff0c23" "c005013a00fcff" "7f0b0000088000000040004020" + _WMM
    + "ff1c230500081a44100420ce926f12af10110c00fafffaff391cc7711c07" "ff0724f43f002ffcff" "ff022703"
    "ff0e26000faaff2faaff4faaff6faaff" "dd07000c4300000000"
    "dd21000ce700000000bf0cb101c0332aff92042aff9204c0050000002affc303010202")


def _target(*elements: bytes) -> bytes:
    """A target beacon from _BSSID: TSF 123456, seq 0x1fa, the target's capability, then ``elements``."""
    return (bytes.fromhex("80000000ffffffffffff") + _BSSID + _BSSID + bytes.fromhex("a01f")
            + struct.pack("<QHH", 123456, 100, 0x1511) + b"".join(elements))


@pytest.mark.parametrize("channel, expected", [
    (44, _CAP_5 + "00034e6574" + _RATES_5 + _TIM + _COUNTRY + _POWER_CONSTRAINT + _TPC_REPORT
         + _RSN_CCMP_GROUP + _HT_CAP + _ht_op(44) + _WMM),
    (52, _CAP_5_DFS + "00034e6574" + _RATES_5 + _TIM + _COUNTRY + _POWER_CONSTRAINT + _TPC_REPORT
         + _RSN_CCMP_GROUP + _HT_CAP + _ht_op(52) + _WMM),
    (1, _CAP_24 + "00034e6574" + _RATES_24 + "030101" + _TIM + _COUNTRY + _POWER_CONSTRAINT
        + _TPC_REPORT + _ERP + _EXT_RATES_24 + _RSN_CCMP_GROUP + _HT_CAP + _ht_op(1) + _WMM),
])
def test_beacon_clone_of_a_wifi6_target_bytes(channel, expected):
    tsf_123456 = struct.pack("<Q", 123456).hex() + "6400"
    clone = beacon_clone(_target(_WIFI6_TARGET_ELEMENTS), channel, encryption=Encryption.WPA2_PSK)
    assert clone.hex() == _BEACON_HDR + tsf_123456 + expected


_MINIMAL_TARGET = (ssid_ie(b"Net"), bytes.fromhex(_RATES_24))


@pytest.mark.parametrize("element", [
    pytest.param("030106", id="DS Parameter Set, target channel"),
    pytest.param("0504010300ff", id="TIM with buffered traffic"),
    pytest.param("2a0104", id="ERP, Barker preamble"),
    pytest.param("32040c121824", id="Extended Rates"),
    pytest.param("0105828b0c12fb", id="Supported Rates with SAE H2E selector"),
    pytest.param("0b050100000000", id="BSS Load"),
    pytest.param("250301240a", id="Channel Switch Announcement"),
    pytest.param("2806010a00000000", id="Quiet"),
    pytest.param("2d1a6e0103ffff" + "00" * 21, id="HT Capabilities, 40 MHz 2 streams"),
    pytest.param("3d160b07" + "00" * 20, id="HT Operation, 40 MHz below"),
    pytest.param("3e0103", id="Secondary Channel Offset"),
    pytest.param("3603aabb01", id="Mobility Domain"),
    pytest.param("3b020151", id="Supported Operating Classes"),
    pytest.param("46057100000000", id="RM Enabled Capabilities"),
    pytest.param("480101", id="20/40 BSS Coexistence"),
    pytest.param("4a0e" + "00" * 14, id="OBSS Scan Parameters"),
    pytest.param("6b0101", id="Interworking"),
    pytest.param("6c027f00", id="Advertisement Protocol"),
    pytest.param("6f04000506aa", id="Roaming Consortium"),
    pytest.param("7f080400080000000040", id="Extended Capabilities"),
    pytest.param("bf0cb279ca33faff0c03faff0c23", id="VHT Capabilities"),
    pytest.param("c005012a00fcff", id="VHT Operation, 80 MHz"),
    pytest.param("c304122f2f2f", id="Transmit Power Envelope"),
    pytest.param("c90d0004b0ff2c" + "00" * 8, id="Reduced Neighbor Report"),
    pytest.param("f40120", id="RSNXE"),
    pytest.param("ff1c230500081a44100420ce926f12af10110c00fafffaff391cc7711c07", id="HE Capabilities"),
    pytest.param("ff0724f43f002ffcff", id="HE Operation"),
    pytest.param("ff0e26000faaff2faaff4faaff6faaff", id="MU EDCA"),
    pytest.param("ff022703", id="Spatial Reuse"),
    pytest.param("ff066a0100000000", id="EHT Operation"),
    pytest.param("ff0c6b000002" + "00" * 8, id="Multi-Link"),
    pytest.param("ff096c" + "00" * 8, id="EHT Capabilities"),
    pytest.param("dd180050f2020180000003a4000027a4000042435e0062322f00", id="target's WMM, U-APSD"),
    pytest.param("dd0e0050f204104a0001101044000102", id="WPS"),
    pytest.param("dd06506f9a0902", id="P2P"),
    pytest.param("dd07000c4300000000", id="MediaTek vendor"),
    pytest.param("ee03010203", id="unknown element"),
    pytest.param(_WPA1, id="WPA1 vendor IE"),
    pytest.param("dd", id="truncated trailing element"),
])
def test_beacon_clone_drops_the_element(element):
    baseline = beacon_clone(_target(*_MINIMAL_TARGET), 6, encryption=Encryption.WPA2_PSK)
    clone = beacon_clone(_target(*_MINIMAL_TARGET, bytes.fromhex(element)), 6,
                         encryption=Encryption.WPA2_PSK)
    assert clone == baseline


@pytest.mark.parametrize("element, bss", [
    (_COUNTRY,
     BssConfig(_BSSID, b"Net", 6, Encryption.WPA2_PSK, country=bytes.fromhex(_COUNTRY))),
    (_POWER_CONSTRAINT,
     BssConfig(_BSSID, b"Net", 6, Encryption.WPA2_PSK,
               power_constraint=bytes.fromhex(_POWER_CONSTRAINT))),
    (_TPC_REPORT,
     BssConfig(_BSSID, b"Net", 6, Encryption.WPA2_PSK, tpc_report=bytes.fromhex(_TPC_REPORT))),
])
def test_beacon_clone_copies_the_element(element, bss):
    clone = beacon_clone(_target(*_MINIMAL_TARGET, bytes.fromhex(element)), 6,
                         encryption=Encryption.WPA2_PSK)
    assert clone == build_beacon(bss, 123456)


@pytest.mark.parametrize("rsn, group_cipher", [
    pytest.param(_RSN_CCMP_GROUP, 4, id="CCMP group"),
    pytest.param("30140100000fac020100000fac040100000fac020000", 2, id="TKIP group"),
    pytest.param("30140100000fac080100000fac080100000fac080000", 8, id="GCMP group, SAE only"),
    pytest.param("30140100000fac0a0100000fac0a0100000fac120000", 10, id="CCMP-256 group"),
    pytest.param(_RSN_PSK_SAE.hex(), 4, id="PSK + SAE, MFPC"),
    pytest.param("301a0100000fac040100000fac040100000fac02cc000000000fac06", 4, id="MFPR + group mgmt cipher"),
    pytest.param("30260100000fac040100000fac040100000fac0200000100" + "ab" * 16, 4, id="PMKID list"),
    pytest.param("30140100005043020100000fac040100000fac020000", 4, id="non 00-0F-AC group: CCMP"),
    pytest.param("30020100", 4, id="truncated RSN: CCMP"),
    pytest.param(None, 4, id="no RSN: CCMP"),
])
def test_beacon_clone_rsn_is_built_with_the_target_group_cipher(rsn, group_cipher):
    elements = _MINIMAL_TARGET if rsn is None else (*_MINIMAL_TARGET, bytes.fromhex(rsn))
    clone = beacon_clone(_target(*elements), 6, encryption=Encryption.WPA2_PSK)
    assert clone == build_beacon(
        BssConfig(_BSSID, b"Net", 6, Encryption.WPA2_PSK, group_cipher=group_cipher), 123456)


@pytest.mark.parametrize("header", [
    pytest.param(bytes.fromhex("8008" "3a01" "aabbccddeeff") + _BSSID + _BSSID + bytes.fromhex("ffff"),
                 id="FC flags, duration, unicast Addr1, sequence"),
    pytest.param(bytes.fromhex("80000000ffffffffffff") + _CLIENT + _BSSID + bytes.fromhex("0000"),
                 id="Addr2 differs from Addr3"),
])
@pytest.mark.parametrize("interval, capability", [(100, 0x1511), (200, 0x0002), (1, 0xFFFF)])
def test_beacon_clone_ignores_the_target_header_and_fixed_fields(header, interval, capability):
    real = header + struct.pack("<QHH", 123456, interval, capability) + b"".join(_MINIMAL_TARGET)
    assert (beacon_clone(real, 6, encryption=Encryption.WPA2_PSK)
            == build_beacon(BssConfig(_BSSID, b"Net", 6, Encryption.WPA2_PSK), 123456))


@pytest.mark.parametrize("target_ssid, ssid, advertised", [
    pytest.param(b"Net", None, b"Net", id="target's"),
    pytest.param(b"", None, b"", id="hidden target, blank"),
    pytest.param(b"\x00\x00\x00", None, b"\x00\x00\x00", id="hidden target, NULs"),
    pytest.param(b"\x00\x00\x00", b"Decloaked", b"Decloaked", id="decloaked"),
    pytest.param(b"Net", b"", b"", id="hidden twin"),
    pytest.param(b"Net", "Café ☕".encode(), "Café ☕".encode(), id="UTF-8"),
    pytest.param(b"Net", b"x" * 32, b"x" * 32, id="32 bytes"),
])
def test_beacon_clone_ssid(target_ssid, ssid, advertised):
    clone = beacon_clone(_target(ssid_ie(target_ssid), bytes.fromhex(_RATES_24)), 6,
                         encryption=Encryption.WPA2_PSK, ssid=ssid)
    assert clone == build_beacon(BssConfig(_BSSID, advertised, 6, Encryption.WPA2_PSK), 123456)
    assert clone[36:38 + len(advertised)] == bytes([0, len(advertised)]) + advertised


def test_beacon_clone_without_an_ssid_element_advertises_blank():
    clone = beacon_clone(_target(bytes.fromhex(_RATES_24)), 6, encryption=Encryption.WPA2_PSK)
    assert clone == build_beacon(BssConfig(_BSSID, b"", 6, Encryption.WPA2_PSK), 123456)


@pytest.mark.parametrize("bssid, tsf, expected_bssid, expected_tsf", [
    (None, None, _BSSID, 123456),
    (_CLIENT, None, _CLIENT, 123456),
    (None, 0, _BSSID, 0),
    (_CLIENT, 0xFFFFFFFFFFFFFFFF, _CLIENT, 0xFFFFFFFFFFFFFFFF),
])
def test_beacon_clone_bssid_and_tsf(bssid, tsf, expected_bssid, expected_tsf):
    clone = beacon_clone(_target(*_MINIMAL_TARGET), 6, bssid, encryption=Encryption.WPA2_PSK,
                         tsf=tsf)
    assert clone == build_beacon(BssConfig(expected_bssid, b"Net", 6, Encryption.WPA2_PSK),
                                 expected_tsf)
    assert clone[10:16] == expected_bssid and clone[16:22] == expected_bssid


def test_assoc_resp_copies_the_clone_ht_capabilities():
    clone = beacon_clone(_target(*_MINIMAL_TARGET), 1, encryption=Encryption.WPA2_PSK)
    assert bytes.fromhex(_HT_CAP) in assoc_resp(_BSSID, _CLIENT, twin_beacon=clone)
