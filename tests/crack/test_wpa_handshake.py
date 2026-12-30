"""Unit tests for crack/handshake.py: the single source of truth for
WPA 4-way crackability + hc22000 emission."""
import pytest

from wifit3.models import ANoncePattern, HandshakeMessage, Handshake
from wifit3.crack import handshake as wpa
from wifit3.crack import hc22000_format as hc
from wifit3.crack.wpa_psk import mic_for, psk_matches
from wifit3.dot11.eapol import eapol_key, set_mic
from wifit3.dot11.mac import str_to_mac

ANONCE = b"\xaa" * 32
SNONCE = b"\x02" * 32


def _rc(n: int) -> str:
    return n.to_bytes(8, "big").hex()


def _frame(msg, replay, *, nonce=None, mic=True, complete=True, ts=0.0, akm=None,
           keyver=0, mdid=b"", r0khid=b"", r1khid=b""):
    """An HandshakeMessage with the fields crackability cares about. `complete=False`
    is a clipped frame, which the parser gives no payload; `mic=False` an M1-style no-MIC frame."""
    payload = bytearray(120)
    payload[5:7] = keyver.to_bytes(2, "big")
    return HandshakeMessage(
        raw=b"",
        msg_num=msg,
        replay_hex=_rc(replay),
        nonce=(nonce if nonce is not None else bytes([msg]) * 32),
        mic=(b"\x11" * 16 if mic else b"\x00" * 16),
        eapol_payload=bytes(payload) if complete else b"",
        timestamp=ts,
        akm=akm,
        mdid=mdid,
        r0khid=r0khid,
        r1khid=r1khid,
    )


_FT_IDENTIFIERS = {"mdid": b"\x12\x34", "r0khid": b"r0kh.example.test",
                   "r1khid": bytes.fromhex("020000000001")}


def _hs(*frames):
    hs = Handshake(bssid="aa:bb:cc:dd:ee:ff", client_mac="11:22:33:44:55:66",
                   beacon_frame=b"B")
    hs.messages.extend(frames)
    return hs


def test_m1_m2_crackable():
    hs = _hs(_frame(1, 5, nonce=ANONCE, mic=False), _frame(2, 5, nonce=SNONCE))
    pairs = wpa.crackable_pairs(hs)
    assert len(pairs) == 1
    assert pairs[0].pair_byte == 0x00
    assert pairs[0].mic_frame.msg_num == 2
    assert pairs[0].anonce_frame.nonce == ANONCE


def test_m2_m3_crackable_uses_the_m2_mic():
    hs = _hs(_frame(2, 5, nonce=SNONCE), _frame(3, 6, nonce=ANONCE))
    pairs = wpa.crackable_pairs(hs)
    assert len(pairs) == 1
    assert pairs[0].pair_byte == 0x02
    assert pairs[0].mic_frame.msg_num == 2          # the MIC is M2's, never M3's


def test_an_m3_seconds_after_the_m2_is_a_guess_that_still_says_m2_m3():
    hs = _hs(_frame(2, 5, nonce=SNONCE, ts=100.0), _frame(3, 6, nonce=ANONCE, ts=103.0))
    [pair] = wpa.crackable_pairs(hs)
    assert (pair.pair_byte, pair.ap_accepted_password) == (0x02, False)


def test_clipped_m2_is_not_crackable():
    # The exact failure that lost a capture: M2's 802.1X payload was truncated,
    # so it can't be the MIC frame -> no crackable pair -> nothing to save.
    hs = _hs(_frame(2, 5, nonce=SNONCE, complete=False), _frame(3, 6, nonce=ANONCE))
    assert wpa.crackable_pairs(hs) == []


def test_m3_m4_only_with_echoed_snonce():
    zeroed = _hs(_frame(3, 6, nonce=ANONCE), _frame(4, 6, nonce=b"\x00" * 32))
    assert wpa.crackable_pairs(zeroed) == []         # zeroed M4 nonce -> no SNonce
    echoed = _hs(_frame(3, 6, nonce=ANONCE), _frame(4, 6, nonce=SNONCE))
    pairs = wpa.crackable_pairs(echoed)
    assert len(pairs) == 1 and pairs[0].pair_byte == 0x05


def test_replay_gap_within_nc_pairs():
    """hcxpcapngtool tolerates a replay-counter gap up to the NC value (8) and
    sets the NC bit so hashcat fixes the small nonce drift. An M3 a few counts off
    from M2.replay+1 still pairs (it's the only candidate)."""
    hs = _hs(_frame(2, 5, nonce=SNONCE), _frame(3, 9, nonce=ANONCE))  # want 6, got 9 → gap 3
    pairs = wpa.crackable_pairs(hs)
    assert len(pairs) == 1
    assert pairs[0].anonce_frame.nonce == ANONCE


def test_replay_gap_beyond_nc_not_paired():
    """Past the NC tolerance (8) a replay mismatch is treated as unrelated."""
    hs = _hs(_frame(2, 5, nonce=SNONCE), _frame(3, 20, nonce=ANONCE))  # gap 14 > 8
    assert wpa.crackable_pairs(hs) == []


def test_lone_m2_binds_to_nearest_preceding_m1():
    """NETGEAR2G shape: the AP spams several M1s (all replay 0, a fresh ANonce each)
    with stale M3s ahead, then the client sends ONE M2 answering the last M1. The
    M2 binds to that nearest preceding M1 (its real association), never a stale
    earlier M3, so exactly one pair, carrying the newest ANonce."""
    a1, a2, a3, snonce = b"\x11" * 32, b"\x22" * 32, b"\x33" * 32, b"\x02" * 32
    hs = _hs(
        _frame(1, 0, nonce=a1, mic=False), _frame(3, 1, nonce=a1),
        _frame(1, 0, nonce=a2, mic=False), _frame(3, 1, nonce=a2),
        _frame(1, 0, nonce=a3, mic=False),     # newest M1, just before the M2
        _frame(2, 0, nonce=snonce),            # M2 answers a3
    )
    pairs = wpa.crackable_pairs(hs)
    assert len(pairs) == 1
    assert pairs[0].anonce_frame.nonce == a3
    assert (pairs[0].anonce_frame.msg_num, pairs[0].mic_frame.msg_num) == (1, 2)


def test_reconnect_spam_does_not_cross_pair():
    """Reconnect spam (the real NETGEAR2G HW capture): the AP resets its key-replay
    counter each association, so a STALE M3 from a prior attempt (a_old, replay 6)
    and a FRESH M2 from the next attempt (replay 5) collide on the M2+M3 replay+1
    rule. The fresh M2 must bind only within its OWN association: to the M1 it
    answered (a_new), never to the stale a_old M3 ahead of it.

    No timestamps are set, so the binding runs purely off ARRIVAL ORDER: this is
    exactly the round-tripped-pcap condition (per-frame timestamps not preserved),
    where the earlier timestamp-based guard was fooled into 5 cross-session pairs."""
    a_old, a_new, s_new = b"\xa1" * 32, b"\xb2" * 32, b"\x02" * 32
    hs = _hs(
        _frame(1, 5, nonce=a_old, mic=False),   # old assoc M1
        _frame(3, 6, nonce=a_old),              # old assoc M3 (stale, ahead of M2)
        _frame(4, 6, nonce=b"\x00" * 32),       # old assoc M4 (zeroed)
        _frame(1, 5, nonce=a_new, mic=False),   # NEW assoc M1 (replay collides)
        _frame(2, 5, nonce=s_new),              # NEW assoc M2 answering the NEW M1
    )
    pairs = wpa.crackable_pairs(hs)
    # Exactly one crackable association, and it's the NEW one: the fresh M2 binds
    # to the M1 it answered (a_new), never to the stale a_old M3 sitting ahead.
    assert len(pairs) == 1
    assert pairs[0].anonce_frame.nonce == a_new
    assert pairs[0].mic_frame.nonce == s_new
    assert a_old not in {p.anonce_frame.nonce for p in pairs}


_PSK = "correct horse"
_SSID = b"HomeNet"


def _signed_m2(replay, *, answered_anonce, ts):
    """An M2 whose MIC a client knowing _PSK makes for the M1 that carried answered_anonce."""
    payload = eapol_key(key_info=0x010A, key_len=0, replay=replay, nonce=SNONCE,
                        key_data=bytes.fromhex("30140100000fac040100000fac040100000fac020000"))
    mic = mic_for(_PSK, _SSID, str_to_mac("aa:bb:cc:dd:ee:ff"), str_to_mac("11:22:33:44:55:66"),
                  answered_anonce, SNONCE, payload)
    return HandshakeMessage(raw=b"", msg_num=2, replay_hex=_rc(replay), nonce=SNONCE, mic=mic,
                            eapol_payload=set_mic(payload, mic), timestamp=ts, akm=2)


def _cracks(hs, pair):
    return psk_matches(_PSK, hc.parse_hc22000(wpa.hc22000_line(_SSID, hs, pair)))


def test_m2_is_not_paired_with_the_previous_attempts_m1():
    """The replay counter restarts with each attempt, so an M1 above the M2's is from an earlier one."""
    previous_anonce, anonce = b"\xaa" * 32, b"\xbb" * 32
    hs = _hs(_frame(1, 3, nonce=previous_anonce, mic=False, ts=100.0),
             _frame(1, 4, nonce=previous_anonce, mic=False, ts=101.0),
             _signed_m2(1, answered_anonce=anonce, ts=104.2))
    assert wpa.crackable_pairs(hs) == []

    hs.messages.append(_frame(1, 2, nonce=anonce, mic=False, ts=105.2))
    hs.messages.append(_signed_m2(3, answered_anonce=anonce, ts=106.2))
    [pair] = wpa.crackable_pairs(hs)
    assert _cracks(hs, pair)


@pytest.mark.parametrize("m1_replay", [1, 6])
@pytest.mark.parametrize("m2_delay_s", [2.0, 4.8])
def test_only_an_incremental_aps_m1_is_paired_with_the_next_associations_m2(m1_replay, m2_delay_s):
    anonce, next_anonce = [b"\xaa" * 28 + counter.to_bytes(4, "big") for counter in (0x2683CCF3, 0x2683CCF4)]
    hs = _hs(_frame(1, m1_replay, nonce=anonce, mic=False, ts=100.0),
             _signed_m2(1, answered_anonce=next_anonce, ts=100.0 + m2_delay_s))
    for anonce_pattern in (ANoncePattern.UNKNOWN, ANoncePattern.RANDOM):
        hs.anonce_pattern = anonce_pattern
        assert wpa.crackable_pairs(hs) == []
    hs.anonce_pattern = ANoncePattern.INCREMENTAL_LE
    [pair] = wpa.crackable_pairs(hs)
    assert _cracks(hs, pair)


def test_a_resent_m2_is_not_a_second_handshake():
    """The copy must not pair with the previous attempt's M1, whose replay counter also matches."""
    previous_anonce, anonce = b"\xaa" * 32, b"\xbb" * 32
    previous_m1 = _frame(1, 7, nonce=previous_anonce, mic=False, ts=100.0)
    m1 = _frame(1, 7, nonce=anonce, mic=False, ts=101.530)
    m2 = _signed_m2(7, answered_anonce=anonce, ts=101.538)
    resent_m2 = _signed_m2(7, answered_anonce=anonce, ts=101.539)
    m3 = _frame(3, 8, nonce=anonce, ts=101.549)
    hs = _hs(previous_m1, m1, m2, resent_m2, m3)
    [pair] = wpa.crackable_pairs(hs)
    assert _cracks(hs, pair)
    assert wpa.handshake_messages(hs, pair) == [m1, m2, resent_m2, m3]


def test_m2_is_paired_with_its_own_m1_not_the_next_connections_m3():
    anonce, next_anonce = b"\xaa" * 32, b"\xbb" * 32
    hs = _hs(_frame(1, 0, nonce=anonce, mic=False, ts=100.0),
             _signed_m2(0, answered_anonce=anonce, ts=100.01),
             _frame(3, 1, nonce=next_anonce, ts=103.0))
    [pair] = wpa.crackable_pairs(hs)
    assert pair.anonce_frame.msg_num == 1
    assert _cracks(hs, pair)


def test_m2_is_paired_with_its_own_m3_not_the_previous_connections_m1():
    previous_anonce, anonce = b"\xaa" * 32, b"\xbb" * 32
    hs = _hs(_frame(1, 0, nonce=previous_anonce, mic=False, ts=100.0),
             _signed_m2(0, answered_anonce=anonce, ts=103.0),
             _frame(3, 1, nonce=anonce, ts=103.01))
    [pair] = wpa.crackable_pairs(hs)
    assert pair.anonce_frame.msg_num == 3
    assert _cracks(hs, pair)


def test_resent_m2_is_not_paired_with_the_previous_connections_m1():
    previous_anonce, anonce = b"\xaa" * 32, b"\xbb" * 32
    hs = _hs(_frame(1, 1, nonce=previous_anonce, mic=False, ts=100.0),
             _frame(1, 1, nonce=anonce, mic=False, ts=103.0),
             _signed_m2(1, answered_anonce=anonce, ts=103.01),
             _signed_m2(2, answered_anonce=anonce, ts=103.11))
    [pair] = wpa.crackable_pairs(hs)
    assert pair.anonce_frame.nonce == anonce
    assert _cracks(hs, pair)


def test_previous_connections_m2_does_not_take_the_resent_m3():
    anonce = b"\xbb" * 32
    previous_m2 = _frame(2, 2, nonce=b"\x0a" * 32, ts=100.0)
    hs = _hs(previous_m2,
             _frame(1, 1, nonce=anonce, mic=False, ts=103.0),
             _signed_m2(1, answered_anonce=anonce, ts=103.01),
             _frame(3, 3, nonce=anonce, ts=103.12))
    [pair] = wpa.crackable_pairs(hs)
    assert pair.mic_frame is not previous_m2
    assert _cracks(hs, pair)


def test_m2_answers_the_first_m1_after_the_ap_resent_it():
    anonce = b"\xaa" * 32
    hs = _hs(_frame(1, 2, nonce=anonce, mic=False, ts=100.1),
             _signed_m2(1, answered_anonce=anonce, ts=100.15))
    [pair] = wpa.crackable_pairs(hs)
    assert _cracks(hs, pair)


def test_one_instance_per_anonce():
    # M1+M2 and M2+M3 of the SAME association collapse to one instance.
    hs = _hs(
        _frame(1, 5, nonce=ANONCE, mic=False),
        _frame(2, 5, nonce=SNONCE),
        _frame(3, 6, nonce=ANONCE),
    )
    assert len(wpa.crackable_pairs(hs)) == 1


def test_rehandshake_is_two_instances():
    hs = _hs(
        _frame(2, 5, nonce=SNONCE), _frame(3, 6, nonce=ANONCE),
        _frame(2, 9, nonce=b"\x07" * 32), _frame(3, 10, nonce=b"\x55" * 32),
    )
    assert len(wpa.crackable_pairs(hs)) == 2


def test_handshake_messages_full_4way_with_m1_retry():
    m1 = _frame(1, 1, nonce=ANONCE, mic=False, ts=100.000)
    m1_retry = _frame(1, 1, nonce=ANONCE, mic=False, ts=100.004)
    m2 = _frame(2, 1, nonce=SNONCE, ts=100.008)
    m3 = _frame(3, 2, nonce=ANONCE, ts=100.020)
    m4 = _frame(4, 2, nonce=b"\x00" * 32, ts=100.024)
    hs = _hs(m1, m1_retry, m2, m3, m4)
    [pair] = wpa.crackable_pairs(hs)
    assert wpa.handshake_messages(hs, pair) == [m1, m1_retry, m2, m3, m4]


def test_one_handshake_when_the_ap_changes_its_anonce_on_each_m1_retry():
    # The client keeps one SNonce, so it is one connection.
    anonces = [b"\x31" * 32, b"\x32" * 32, b"\x33" * 32]
    m1s = [_frame(1, rc, nonce=anonces[rc - 1], mic=False, ts=100.0 + rc) for rc in (1, 2, 3)]
    m2s = [_frame(2, rc, nonce=SNONCE, ts=100.005 + rc) for rc in (1, 2, 3)]
    hs = _hs(m1s[0], m2s[0], m1s[1], m2s[1], m1s[2], m2s[2])
    [pair] = wpa.crackable_pairs(hs)
    assert wpa.handshake_messages(hs, pair) == [m1s[0], m2s[0]]


def test_handshake_messages_excludes_next_association_m4():
    a_m1 = _frame(1, 1, nonce=ANONCE, mic=False, ts=100.0)
    a_m2 = _frame(2, 1, nonce=SNONCE, ts=100.01)
    a_m3 = _frame(3, 2, nonce=ANONCE, ts=100.02)
    b_m1 = _frame(1, 1, nonce=b"\x55" * 32, mic=False, ts=120.0)
    b_m2 = _frame(2, 1, nonce=b"\x07" * 32, ts=120.01)
    b_m3 = _frame(3, 2, nonce=b"\x55" * 32, ts=120.02)
    b_m4 = _frame(4, 2, nonce=b"\x00" * 32, ts=120.03)
    hs = _hs(a_m1, a_m2, a_m3, b_m1, b_m2, b_m3, b_m4)
    by_anonce = {p.anonce_frame.nonce: p for p in wpa.crackable_pairs(hs)}
    assert wpa.handshake_messages(hs, by_anonce[ANONCE]) == [a_m1, a_m2, a_m3]
    assert wpa.handshake_messages(hs, by_anonce[b"\x55" * 32]) == [b_m1, b_m2, b_m3, b_m4]


def test_handshake_messages_excludes_the_m4_of_a_reconnect_within_the_window():
    zero_nonce, next_anonce = b"\x00" * 32, b"\xbb" * 32
    m1 = _frame(1, 0, nonce=ANONCE, mic=False, ts=100.0)
    m2 = _frame(2, 0, nonce=SNONCE, ts=100.01)
    m3 = _frame(3, 1, nonce=ANONCE, ts=100.02)
    m4 = _frame(4, 1, nonce=zero_nonce, ts=100.03)
    next_m1 = _frame(1, 0, nonce=next_anonce, mic=False, ts=104.0)
    next_m2 = _frame(2, 0, nonce=b"\x07" * 32, ts=104.01)
    next_m3 = _frame(3, 1, nonce=next_anonce, ts=104.02)
    next_m4 = _frame(4, 1, nonce=zero_nonce, ts=104.03)
    hs = _hs(m1, m2, m3, m4, next_m1, next_m2, next_m3, next_m4)
    by_anonce = {p.anonce_frame.nonce: p for p in wpa.crackable_pairs(hs)}
    assert wpa.handshake_messages(hs, by_anonce[ANONCE]) == [m1, m2, m3, m4]
    assert wpa.handshake_messages(hs, by_anonce[next_anonce]) == [next_m1, next_m2, next_m3, next_m4]


def test_handshake_messages_has_the_m4_when_we_missed_the_m3():
    m1 = _frame(1, 1, nonce=ANONCE, mic=False, ts=100.0)
    m2 = _frame(2, 1, nonce=SNONCE, ts=100.01)
    m4 = _frame(4, 2, nonce=b"\x00" * 32, ts=100.03)
    hs = _hs(m1, m2, m4)
    [pair] = wpa.crackable_pairs(hs)
    assert wpa.handshake_messages(hs, pair) == [m1, m2, m4]


def test_describe_flags():
    good = wpa.describe(_frame(2, 5, nonce=SNONCE))
    assert good.has_nonce and good.has_mic and good.eapol_complete
    clipped = wpa.describe(_frame(2, 5, nonce=SNONCE, complete=False))
    assert clipped.has_nonce and clipped.has_mic and not clipped.eapol_complete
    m1 = wpa.describe(_frame(1, 5, nonce=ANONCE, mic=False))
    assert m1.has_nonce and not m1.has_mic


# ----- AKM crackability gating (SAE / FT / SHA256-PMKID) ---------------------

def _m1m2(*, offered, client=None, vendor=False):
    """A structurally perfect M1+M2 (always a crackable pair if the AKM allows),
    tagged with the AP's offered AKM suites and the client's chosen one (on the M2)."""
    hs = _hs(_frame(1, 5, nonce=ANONCE, mic=False), _frame(2, 5, nonce=SNONCE, akm=client))
    hs.akm_offered = list(offered)
    hs.vendor_akm_offered = vendor
    return hs


def _hs_pmkid(*, offered, client=None, m1_key_descriptor_version=None, vendor=False):
    hs = Handshake(bssid="aa:bb:cc:dd:ee:ff", client_mac="11:22:33:44:55:66",
                   beacon_frame=b"B", pmkid=b"\x01" * 16, pmkid_akm=client)
    hs.akm_offered = list(offered)
    hs.pmkid_key_descriptor_version = m1_key_descriptor_version
    hs.vendor_akm_offered = vendor
    return hs


def _m2_akm(hs):
    return next((f.akm for f in hs.messages if f.msg_num == 2), None)


def _verdict(hs):
    return wpa.eapol_verdict(_m2_akm(hs), hs)


def _label(hs):
    return wpa.uncrackable_label(_m2_akm(hs), hs)


# --- EAPOL gate: suppress SAE, FT-PSK only as a complete WPA*04 ----------------

def test_sae_only_ap_suppresses_handshake():
    """The user's Beryl AX: beacon offers SAE only → every 4-way is uncrackable,
    so no pair is emitted (and thus no banner / save / hashline)."""
    hs = _m1m2(offered=[8])
    assert _verdict(hs) == "uncrackable"
    assert wpa.crackable_pairs(hs) == []


def test_sae_ext_key_only_ap_suppresses_handshake():
    """WPA3-H2E uses SAE-EXT-KEY (24), still SAE-family → uncrackable."""
    assert wpa.crackable_pairs(_m1m2(offered=[24])) == []


def test_transition_ap_psk_client_is_crackable():
    """Transition AP, but THIS client negotiated PSK (M2 RSN IE) → crackable."""
    hs = _m1m2(offered=[2, 8], client=2)
    assert _verdict(hs) == "crackable"
    assert len(wpa.crackable_pairs(hs)) == 1


def test_transition_ap_sae_client_suppressed():
    """Same transition AP, but this client chose SAE → uncrackable."""
    hs = _m1m2(offered=[2, 8], client=8)
    assert _verdict(hs) == "uncrackable"
    assert wpa.crackable_pairs(hs) == []


def test_transition_ap_unknown_client_not_emitted():
    """Transition AP with no M2 AKM yet: can't confirm which side → withhold."""
    hs = _m1m2(offered=[2, 8], client=None)
    assert _verdict(hs) == "unknown"
    assert wpa.crackable_pairs(hs) == []


def _ft_m1m2(*, keyver=3, **identifiers):
    hs = _hs(_frame(1, 5, nonce=ANONCE, mic=False),
             _frame(2, 5, nonce=SNONCE, akm=4, keyver=keyver, **identifiers))
    hs.akm_offered = [4]
    return hs


def test_ft_psk_handshake_withheld_without_ft_identifiers():
    """FT-PSK (4) cracks only as WPA*04, which needs MDID / R0KH-ID / R1KH-ID."""
    hs = _ft_m1m2()
    assert _verdict(hs) == "crackable"
    assert wpa.crackable_pairs(hs) == []
    assert wpa.withheld_capture_label(hs) == "FT"


def test_ft_psk_handshake_withheld_unless_m2_keyver_3():
    hs = _ft_m1m2(keyver=2, **_FT_IDENTIFIERS)
    assert wpa.crackable_pairs(hs) == []
    assert wpa.withheld_capture_label(hs) == "FT"


def test_ft_psk_handshake_withheld_when_the_mic_is_from_m4():
    hs = _hs(_frame(3, 6, nonce=ANONCE), _frame(4, 6, nonce=SNONCE, akm=4, keyver=3, **_FT_IDENTIFIERS))
    hs.akm_offered = [4]
    assert wpa.crackable_pairs(hs) == []
    assert wpa.withheld_capture_label(hs) == "FT"


def test_ft_psk_handshake_emits_wpa04_with_ft_identifiers():
    hs = _ft_m1m2(**_FT_IDENTIFIERS)
    pairs = wpa.crackable_pairs(hs)
    assert len(pairs) == 1
    assert wpa.withheld_capture_label(hs) is None
    fields = wpa.hc22000_line(b"FTNet", hs, pairs[0]).split("*")
    assert fields[1] == "04" and fields[8] == "80"
    assert fields[9:] == ["1234", b"r0kh.example.test".hex(), "020000000001"]


def test_ft_psk_sha384_uncrackable_and_badged_ft():
    """AKM 19 has a passphrase PMK, but -m 22000's FT path is SHA-256 only. Not Enterprise."""
    hs = _m1m2(offered=[19], client=19)
    assert _verdict(hs) == "uncrackable"
    assert wpa.crackable_pairs(hs) == []
    assert _label(hs) == "FT"
    assert wpa.withheld_capture_label(hs) == "FT"


def test_ft_psk_only_ap_suppressed_without_client_akm():
    assert wpa.crackable_pairs(_m1m2(offered=[4, 19])) == []


def test_psk_sha384_uncrackable_and_badged():
    hs = _m1m2(offered=[20], client=20)
    assert _verdict(hs) == "uncrackable"
    assert wpa.crackable_pairs(hs) == []
    assert _label(hs) == "PSK-SHA384"
    assert wpa.withheld_capture_label(hs) == "PSK-SHA384"


def test_psk_sha384_only_ap_unknown_client_badged():
    hs = _m1m2(offered=[20])
    assert _verdict(hs) == "uncrackable"
    assert wpa.crackable_pairs(hs) == []
    assert wpa.withheld_capture_label(hs) == "PSK-SHA384"


def test_wpa2_plus_ft_unknown_client_withheld():
    """WPA2+FT AP (PSK + FT-PSK), client AKM unknown → can't tell → withhold."""
    assert _verdict(_m1m2(offered=[2, 4])) == "unknown"


def test_no_sae_or_ft_offered_is_unchanged():
    """Plain WPA2-PSK (no SAE/FT): behaves exactly as before: the gate only ever
    removes SAE/FT false-positives, never plain-PSK captures."""
    hs = _m1m2(offered=[2])
    assert _verdict(hs) == "crackable"
    assert len(wpa.crackable_pairs(hs)) == 1
    # No AKM info at all (fixtures / pre-AKM captures): still crackable.
    assert len(wpa.crackable_pairs(_m1m2(offered=[]))) == 1


def test_mixed_akm_only_the_psk_instance_is_crackable():
    """The EvilTwin bug: an SAE 4-way (akm 8) then a later PSK 4-way (akm 2) pool into
    one handshake; only the PSK instance cracks, the SAE one stays withheld + badged."""
    hs = _hs(
        _frame(1, 5, nonce=b"\xaa" * 32, mic=False, ts=100.0, akm=8),   # SAE assoc
        _frame(2, 5, nonce=b"\x11" * 32, ts=100.1, akm=8),
        _frame(1, 9, nonce=b"\xbb" * 32, mic=False, ts=200.0, akm=2),   # PSK assoc (the twin)
        _frame(2, 9, nonce=b"\x22" * 32, ts=200.1, akm=2),
    )
    hs.akm_offered = [2, 8]                                             # transition AP
    pairs = wpa.crackable_pairs(hs)
    assert len(pairs) == 1 and pairs[0].mic_frame.akm == 2             # the PSK M2 only
    assert wpa.withheld_capture_label(hs) == "SAE"                     # SAE instance still surfaced


# --- EAPOL gate: suppress EAP / Enterprise (PMK from the MSK, no passphrase) --

def test_eap_only_ap_suppresses_handshake():
    """Enterprise AP (EAP AKM): a full 4-way is captured but the PMK comes from
    the 802.1X MSK, not a passphrase → hashcat -m 22000 can't touch it."""
    hs = _m1m2(offered=[1])
    assert _verdict(hs) == "uncrackable"
    assert wpa.crackable_pairs(hs) == []
    assert _label(hs) == "EAP/Enterprise"
    assert wpa.withheld_capture_label(hs) == "EAP/Enterprise"


def test_eap_variants_all_suppressed():
    """FT-EAP (3), EAP-SHA256 (5), EAP-Suite-B[-192] (11/12), FT-EAP-Suite-B-192 (13)."""
    for suite in (3, 5, 11, 12, 13):
        assert wpa.crackable_pairs(_m1m2(offered=[suite])) == [], suite


def test_transition_ap_eap_client_suppressed():
    """WPA2-Enterprise/PSK transition, THIS client negotiated EAP → withheld + badged."""
    hs = _m1m2(offered=[1, 2], client=1)
    assert _verdict(hs) == "uncrackable"
    assert wpa.withheld_capture_label(hs) == "EAP/Enterprise"


def test_transition_ap_psk_client_over_eap_is_crackable():
    """Same transition AP, but this client negotiated PSK → crackable, no EAP badge."""
    hs = _m1m2(offered=[1, 2], client=2)
    assert _verdict(hs) == "crackable"
    assert len(wpa.crackable_pairs(hs)) == 1
    assert wpa.withheld_capture_label(hs) is None


def test_transition_ap_eap_unknown_client_not_badged_eap():
    """EAP+PSK offered, client unknown: withhold (could be PSK), but don't badge it
    EAP: we can't confirm which side, so no misleading 'EAP/Enterprise' line."""
    hs = _m1m2(offered=[1, 2], client=None)
    assert _verdict(hs) == "unknown"
    assert wpa.crackable_pairs(hs) == []
    assert wpa.withheld_capture_label(hs) is None


def test_withheld_capture_label_needs_a_usable_pairing():
    """withheld_capture_label fires only on a real captured 4-way, not a stray M1,
    so the log line means 'you got a handshake but it's worthless', not noise."""
    m1_only = _hs(_frame(1, 5, nonce=ANONCE, mic=False))
    m1_only.akm_offered = [1]
    assert wpa.uncrackable_label(None, m1_only) == "EAP/Enterprise"   # AKM says EAP
    assert wpa.withheld_capture_label(m1_only) is None          # but no usable pair


def test_withheld_capture_label_badges_sae_and_ft():
    """SAE and FT are captured-but-uncrackable too, so they now badge; a plain-PSK
    capture still isn't badged at all."""
    assert wpa.withheld_capture_label(_m1m2(offered=[8])) == "SAE"
    assert wpa.withheld_capture_label(_m1m2(offered=[4], client=4)) == "FT"
    assert wpa.withheld_capture_label(_m1m2(offered=[2])) is None            # crackable PSK


def test_handshake_uncrackable_label_needs_no_pair():
    """Unlike withheld_capture_label, it reads the AKM off any frame, so an incomplete
    SAE handshake (a lone M2) is still named; a crackable PSK frame is not."""
    sae = _hs(_frame(2, 5, nonce=SNONCE, akm=8))               # M2 only, no valid pair
    sae.akm_offered = [8]
    assert wpa.withheld_capture_label(sae) is None
    assert wpa.handshake_uncrackable_label(sae) == "SAE"
    assert wpa.handshake_uncrackable_label(_hs(_frame(2, 5, nonce=SNONCE, akm=2))) is None


# --- EAPOL gate: suppress OWE / Enhanced Open (PMK from ECDH, no password) ----

def test_owe_only_ap_suppresses_handshake():
    """OWE (Enhanced Open, AKM 18): a full 4-way is captured but the PMK is ECDH-
    derived, not a passphrase → hashcat -m 22000 can't touch it; badged 'OWE'."""
    hs = _m1m2(offered=[18])
    assert _verdict(hs) == "uncrackable"
    assert wpa.crackable_pairs(hs) == []
    assert _label(hs) == "OWE"
    assert wpa.withheld_capture_label(hs) == "OWE"


def test_owe_client_akm_suppressed_and_badged():
    """Client's negotiated AKM = OWE → withheld + badged, authoritative even with no
    beacon AKM list parsed yet."""
    hs = _m1m2(offered=[], client=18)
    assert _verdict(hs) == "uncrackable"
    assert wpa.withheld_capture_label(hs) == "OWE"


def test_owe_label_not_confused_with_sae():
    """An OWE-only AP must badge 'OWE', never fall through to the 'SAE' default."""
    assert _label(_m1m2(offered=[18])) == "OWE"
    assert wpa.withheld_capture_label(_m1m2(offered=[18])) == "OWE"


def test_owe_needs_a_usable_pairing():
    """Like EAP: the OWE badge fires only on a real captured 4-way, not a stray M1."""
    m1_only = _hs(_frame(1, 5, nonce=ANONCE, mic=False))
    m1_only.akm_offered = [18]
    assert wpa.uncrackable_label(None, m1_only) == "OWE"
    assert wpa.withheld_capture_label(m1_only) is None


# --- PMKID (WPA*01) gate: PSK (AKM 2, HMAC-SHA1) and PSK-SHA256 (AKM 6) --------

def test_pmkid_plain_psk_crackable():
    assert wpa.crackable_pmkid_akm(_hs_pmkid(offered=[2], client=2)) == 2
    assert wpa.crackable_pmkid_akm(_hs_pmkid(offered=[2])) == 2   # unknown client, PSK-only AP


def test_pmkid_sha256_client_crackable():
    assert wpa.crackable_pmkid_akm(_hs_pmkid(offered=[2, 6], client=6)) == 6


def test_pmkid_sha256_only_ap_crackable():
    """SHA256-PSK offered with no plain PSK → the PMKID can only be HMAC-SHA256."""
    assert wpa.crackable_pmkid_akm(_hs_pmkid(offered=[6])) == 6


def test_pmkid_unknown_client_assumes_sha1():
    """Asymmetry vs SAE: AKM 6 is rare, so a PMKID of unknown AKM on a PSK+PSK256
    AP is assumed to be the common SHA1 one (emit). We don't withhold."""
    assert wpa.crackable_pmkid_akm(_hs_pmkid(offered=[2, 6], client=None)) == 2


def test_pmkid_unknown_client_takes_m1_key_descriptor_version():
    """hcxpcapngtool's rule: a PMKID from a keyver-3 M1 is HMAC-SHA256, from keyver 2 HMAC-SHA1."""
    assert wpa.crackable_pmkid_akm(_hs_pmkid(offered=[2, 6], m1_key_descriptor_version=3)) == 6
    assert wpa.crackable_pmkid_akm(_hs_pmkid(offered=[2, 6], m1_key_descriptor_version=2)) == 2
    assert wpa.crackable_pmkid_akm(_hs_pmkid(offered=[], m1_key_descriptor_version=3)) == 6


def test_pmkid_m1_key_descriptor_version_never_overrides_the_withhold():
    assert wpa.crackable_pmkid_akm(_hs_pmkid(offered=[1], m1_key_descriptor_version=2)) is None
    assert wpa.crackable_pmkid_akm(_hs_pmkid(offered=[2, 8], m1_key_descriptor_version=2)) is None
    assert wpa.crackable_pmkid_akm(_hs_pmkid(offered=[4, 6], m1_key_descriptor_version=3)) is None
    assert wpa.crackable_pmkid_akm(_hs_pmkid(offered=[2, 6], client=8,
                                             m1_key_descriptor_version=3)) is None


def test_pmkid_sae_or_ft_unknown_withheld():
    """SAE/FT in the mix with unknown client → strict withhold (could be the
    uncrackable one)."""
    assert not wpa.pmkid_crackable(_hs_pmkid(offered=[2, 8]))   # PSK + SAE
    assert not wpa.pmkid_crackable(_hs_pmkid(offered=[2, 4]))   # PSK + FT-PSK


def test_ft_pmkid_needs_ft_identifiers_from_an_m2():
    hs = _hs_pmkid(offered=[4], client=4)
    assert wpa.crackable_pmkid_akm(hs) is None
    hs.messages.append(_frame(2, 5, nonce=SNONCE, akm=4, keyver=3, **_FT_IDENTIFIERS))
    assert wpa.crackable_pmkid_akm(hs) == 4


def test_ft_psk_sha384_pmkid_suppressed():
    hs = _hs_pmkid(offered=[19], client=19)
    hs.messages.append(_frame(2, 5, nonce=SNONCE, akm=19, keyver=3, **_FT_IDENTIFIERS))
    assert not wpa.pmkid_crackable(hs)


def test_akm6_eapol_and_pmkid_both_crackable():
    eapol = _m1m2(offered=[6], client=6)
    assert len(wpa.crackable_pairs(eapol)) == 1
    assert wpa.pmkid_crackable(_hs_pmkid(offered=[6], client=6))


def test_hc22000_line_shape():
    hs = _hs(_frame(1, 5, nonce=ANONCE, mic=False), _frame(2, 5, nonce=SNONCE))
    line = wpa.hc22000_line(b"TestNet", hs, wpa.crackable_pairs(hs)[0])
    parts = line.split("*")
    assert parts[0] == "WPA" and parts[1] == "02"
    assert parts[2] == "11" * 16                 # MIC (from M2)
    assert parts[3] == "aabbccddeeff"            # AP MAC
    assert parts[6] == ANONCE.hex()              # ANonce
    assert parts[8] == "80"                      # M1+M2 (0x00) | NC bit (0x80)


@pytest.mark.parametrize("anonce_pattern, m1_m2, m2_m3", [
    (ANoncePattern.RANDOM, "00", "02"),
    (ANoncePattern.UNKNOWN, "80", "82"),
    (ANoncePattern.INCREMENTAL_LE, "a0", "a2"),
    (ANoncePattern.INCREMENTAL_BE, "c0", "c2"),
])
def test_hc22000_line_has_the_bits_of_the_anonce_pattern(anonce_pattern, m1_m2, m2_m3):
    for msg_num, replay, message_pair in ((1, 1, m1_m2), (3, 2, m2_m3)):
        ts = 200.0 if msg_num == 1 else 200.02
        hs = _hs(*sorted([_frame(msg_num, replay, nonce=ANONCE, ts=ts), _signed_m2(1, answered_anonce=ANONCE, ts=200.01)],
                         key=lambda message: message.timestamp))
        hs.anonce_pattern = anonce_pattern
        [pair] = wpa.crackable_pairs(hs)
        assert wpa.hc22000_line(_SSID, hs, pair).endswith(f"*{message_pair}")
        assert _cracks(hs, pair)


def test_reserved_akm_is_not_crackable_and_never_misnamed_sae():
    hs = _m1m2(offered=[42], client=42)
    assert _verdict(hs) == "uncrackable"
    assert wpa.crackable_pairs(hs) == []
    assert not hs.is_complete
    assert hc.eapol_hashlines(b"Net", hs) == []
    assert _label(hs) == "Unsupported AKM"
    assert wpa.withheld_capture_label(hs) == "Unsupported AKM"


def test_reserved_akm_unknown_selection_offer_is_withheld():
    assert _verdict(_m1m2(offered=[42])) == "uncrackable"
    assert wpa.crackable_pairs(_m1m2(offered=[42])) == []
    assert _verdict(_m1m2(offered=[2, 42])) == "unknown"
    assert wpa.crackable_pairs(_m1m2(offered=[2, 42])) == []
    assert hc.eapol_hashlines(b"Net", _m1m2(offered=[2, 42])) == []


def test_vendor_akm_only_is_not_legacy_psk_fallback():
    hs = _m1m2(offered=[], vendor=True)
    assert _verdict(hs) == "uncrackable"
    assert wpa.crackable_pairs(hs) == []
    assert wpa.withheld_capture_label(hs) == "Unsupported AKM"


def test_vendor_akm_mixed_with_psk_needs_a_proven_selection():
    assert _verdict(_m1m2(offered=[2], vendor=True)) == "unknown"
    assert wpa.crackable_pairs(_m1m2(offered=[2], vendor=True)) == []
    assert len(wpa.crackable_pairs(_m1m2(offered=[2], client=2, vendor=True))) == 1


def test_vendor_akm_pmkid_fallback_is_withheld():
    for offered in ([], [2]):
        hs = _hs_pmkid(offered=offered, vendor=True, m1_key_descriptor_version=2)
        assert wpa.crackable_pmkid_akm(hs) is None
        assert hc.pmkid_hashline(b"Net", hs) is None


def test_mixed_eap_psk_crackable_only_with_a_proven_psk_selection():
    assert len(wpa.crackable_pairs(_m1m2(offered=[1, 2], client=2))) == 1
    assert wpa.crackable_pairs(_m1m2(offered=[1, 2], client=None)) == []


def test_pmkid_mixed_enterprise_psk_offer_withheld_without_selection():
    hs = _hs_pmkid(offered=[1, 2], m1_key_descriptor_version=2)
    assert wpa.crackable_pmkid_akm(hs) is None
    assert wpa.pmkid_crackable(hs) is False
    assert hc.pmkid_hashline(b"Net", hs) is None
    for off in ([2, 42], [42], [2, 8], [2, 4]):
        assert wpa.crackable_pmkid_akm(_hs_pmkid(offered=off, m1_key_descriptor_version=2)) is None, off


def test_pmkid_mixed_offer_crackable_with_a_proven_psk_selection():
    assert wpa.crackable_pmkid_akm(_hs_pmkid(offered=[1, 2], client=2)) == 2


def test_pmkid_legacy_fallback_with_no_akm_evidence_is_preserved():
    assert wpa.crackable_pmkid_akm(_hs_pmkid(offered=[])) == 2
    assert wpa.crackable_pmkid_akm(_hs_pmkid(offered=[], m1_key_descriptor_version=3)) == 6


def test_rsn_ie_without_a_standard_akm_is_withheld():
    eapol = _m1m2(offered=[])
    eapol.rsn_ie_seen = True
    assert _verdict(eapol) == "uncrackable"
    assert wpa.crackable_pairs(eapol) == []
    pmkid = _hs_pmkid(offered=[], m1_key_descriptor_version=2)
    pmkid.rsn_ie_seen = True
    assert wpa.crackable_pmkid_akm(pmkid) is None
