"""Pure-spec tests for the AP-side response builders + the shared EAPOL-Key assembly."""
import struct

import pytest

from wifit3.dot11.ap import (
    BssConfig, auth_resp, assoc_resp, build_beacon, build_probe_response, eapol_m1, beacon_clone,
)
from wifit3.dot11.eapol import (
    data_header, eapol_key, set_mic, LLC_SNAP_EAPOL, MIC_OFFSET, MIC_LEN, NONCE_LEN,
)
from wifit3.dot11.ie import ssid_ie, rates_ie, ext_rates_ie, ds_param_ie, iter_information_elements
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


def test_beacon_clone_and_assoc_resp_agree_on_a_20mhz_ht_cap():
    ht_cap_40mhz = bytes.fromhex("2d02" "6e01")         # cap info 0x016e: 40 MHz bit set
    ht_op_40mhz = bytes.fromhex("3d03" "0b0700")        # primary 11, secondary below, any width
    clone = beacon_clone(_beacon(0x0011, ds_param_ie(11), ht_cap_40mhz, ht_op_40mhz), 1)
    ht_cap_20mhz = bytes.fromhex("2d02" "6c01")
    assert ht_cap_20mhz in clone and ht_cap_40mhz not in clone
    assert bytes.fromhex("3d03" "010000") in clone
    assert ht_cap_20mhz in assoc_resp(_BSSID, _CLIENT, twin_beacon=clone)


def test_beacon_clone_strips_the_sae_h2e_only_selector():
    supp = bytes.fromhex("0108" "828b0c1218243048")
    ext_with_selector = bytes.fromhex("3203" "606cfb")
    clone = beacon_clone(_beacon(0x0011, supp, ds_param_ie(6), ext_with_selector), 6)
    assert clone[36:] == supp + ds_param_ie(6) + bytes.fromhex("3202" "606c")
    supp_with_selector = bytes.fromhex("0105" "828b0c12fb")
    ext_selector_only = bytes.fromhex("3201" "fb")
    clone = beacon_clone(_beacon(0x0011, supp_with_selector, ext_selector_only), 6)
    assert clone[36:] == bytes.fromhex("0104" "828b0c12")


def test_beacon_clone_uses_generic_rates_for_a_decoy_on_the_other_band():
    supp_5ghz = bytes.fromhex("0108" "8c129824b048606c")
    ht_op_36 = bytes.fromhex("3d03" "240000")
    to_2ghz = beacon_clone(_beacon(0x0011, ssid_ie(b"x"), supp_5ghz, ht_op_36), 6)
    assert to_2ghz[36:] == ssid_ie(b"x") + rates_ie(6) + ext_rates_ie(6) + bytes.fromhex("3d03" "060000")
    supp_2ghz = bytes.fromhex("0104" "828b0c12")
    ext_2ghz = bytes.fromhex("3202" "606c")
    to_5ghz = beacon_clone(_beacon(0x0011, supp_2ghz, ds_param_ie(11), ext_2ghz), 36)
    assert to_5ghz[36:] == rates_ie(36) + ds_param_ie(36)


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


def test_beacon_clone_strips_sae_keeps_psk():
    beacon = bytes(36) + ssid_ie(b"Net") + rates_ie() + ds_param_ie(11) + _RSN_PSK_SAE + _RSNXE
    out = beacon_clone(beacon, 1)
    assert out[22:24] == b"\x00\x00"                  # sequence zeroed for HW restamp
    assert ssid_ie(b"Net") in out
    assert ds_param_ie(1) in out and ds_param_ie(11) not in out
    assert b"\x00\x0f\xac\x08" not in out             # SAE AKM gone
    assert b"\x01\x00\x00\x0f\xac\x02" in out         # single PSK AKM
    assert _RSNXE not in out                          # RSN Extended Caps dropped


def test_beacon_clone_rejects_short_beacon():
    with pytest.raises(ValueError):
        beacon_clone(bytes(20), 1)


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


def _element_ids(frame: bytes) -> list[int]:
    return [tag_id for tag_id, _body, _elem in iter_information_elements(frame, 36)]


@pytest.mark.parametrize("channel, capability", [(1, 0x0431), (44, 0x0011), (52, 0x0111)])
def test_beacon_header_and_fixed_fields(channel, capability):
    f = build_beacon(BssConfig(_BSSID, b"lab", channel), tsf=0x1122334455)
    assert f[0:4] == b"\x80\x00\x00\x00"
    assert f[4:10] == b"\xff" * 6 and f[10:16] == _BSSID and f[16:22] == _BSSID
    assert f[22:24] == b"\x00\x00"
    assert struct.unpack_from("<QHH", f, 24) == (0x1122334455, 100, capability)


@pytest.mark.parametrize("channel, ids", [
    (1, [0, 1, 3, 5, 42, 50, 48, 45, 61, 221]),
    (44, [0, 1, 5, 48, 45, 61, 221]),
])
def test_beacon_elements_in_order(channel, ids):
    assert _element_ids(build_beacon(BssConfig(_BSSID, b"lab", channel), tsf=0)) == ids


def test_beacon_ht_operation_is_twin_channel_20mhz():
    f = build_beacon(BssConfig(_BSSID, b"lab", 44), tsf=0)
    ht_op = next(body for tag_id, body, _elem in iter_information_elements(f, 36) if tag_id == 61)
    assert ht_op == bytes([44]) + bytes(21)


def test_beacon_target_elements_and_group_cipher_land_in_their_slots():
    country, power, tpc = bytes.fromhex("0706555304240814"), bytes.fromhex("200100"), bytes.fromhex("23020d00")
    wpa = bytes.fromhex("dd160050f20101000050f20201000050f20201000050f202")
    bss = BssConfig(_BSSID, b"lab", 52, group_cipher=CIPHER_TKIP, country=country,
                    power_constraint=power, tpc_report=tpc, wpa=wpa)
    elements = {tag_id: elem for tag_id, _body, elem in iter_information_elements(build_beacon(bss, 0), 36)
                if tag_id != 221}
    assert _element_ids(build_beacon(bss, 0)) == [0, 1, 5, 7, 32, 35, 48, 45, 61, 221, 221]
    assert (elements[7], elements[32], elements[35]) == (country, power, tpc)
    assert elements[48][2 + 5] == CIPHER_TKIP
    assert wpa in build_beacon(bss, 0)


def test_probe_response_is_the_beacon_minus_tim():
    bss = BssConfig(_BSSID, b"lab", 1)
    beacon, resp = build_beacon(bss, tsf=7), build_probe_response(bss, _CLIENT, tsf=7)
    assert resp[0:2] == b"\x50\x00" and resp[4:10] == _CLIENT
    assert resp[24:36] == beacon[24:36]
    assert resp[36:] == beacon[36:].replace(bytes.fromhex("050400010000"), b"")
