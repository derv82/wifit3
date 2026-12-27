"""Tests for the passive WEP IV collector."""
from wifit3.wlan.wep_store import WepCaptureStore

BSSID = "11:22:33:44:55:66"


def test_dedup_counts_unique_ivs():
    c = WepCaptureStore()
    c.record(BSSID, b"\x01\x02\x03")
    c.record(BSSID, b"\x01\x02\x03")   # duplicate IV
    c.record(BSSID, b"\x04\x05\x06")
    stats = c.stats(BSSID)
    assert stats.unique_ivs == 2
    assert c.unique_count(BSSID) == 2


def test_remove_purges_all_state_for_one_bssid():
    c = WepCaptureStore()
    c.record(BSSID, b"\x01\x02\x03")
    c.record_broadcast_frame(BSSID, b"\x00" * 68)
    c.record_crack_sample(BSSID, b"\x01\x02\x03", b"\x00" * 16)

    c.remove(BSSID)

    assert c.stats(BSSID) is None
    assert c.unique_count(BSSID) == 0
    assert c.arp_candidates(BSSID) == []
    assert c.chop_candidates(BSSID) == []
    assert c.crack_sample_count(BSSID) == 0


def test_per_bssid_isolation():
    c = WepCaptureStore()
    c.record("aa:aa:aa:aa:aa:aa", b"\x01\x01\x01")
    c.record("bb:bb:bb:bb:bb:bb", b"\x01\x01\x01")
    assert c.unique_count("aa:aa:aa:aa:aa:aa") == 1
    assert c.unique_count("bb:bb:bb:bb:bb:bb") == 1


def test_record_returns_same_stats_object():
    """The interface attaches the returned WepStats to the AP once, then
    relies on later records mutating that same instance in place."""
    c = WepCaptureStore()
    s1 = c.record(BSSID, b"\x01\x02\x03")
    s2 = c.record(BSSID, b"\x04\x05\x06")
    assert s1 is s2
    assert s1.unique_ivs == 2


# ---- ARP replay candidates -------------------------------------------------

def test_arp_candidate_retained_when_size_matches():
    c = WepCaptureStore()
    frame = b"\x00" * 68          # canonical WEP ARP-request length
    assert c.record_broadcast_frame(BSSID, frame) is True
    assert c.arp_candidates(BSSID) == [frame]


def test_arp_candidate_rejected_on_wrong_size():
    c = WepCaptureStore()
    assert c.record_broadcast_frame(BSSID, b"\x00" * 100) is False
    assert c.arp_candidates(BSSID) == []


def test_arp_candidates_stored_both_directions():
    """We keep ALL ARP-sized broadcast frames regardless of direction: the
    replay engine re-addresses them and prunes non-yielding ones later."""
    c = WepCaptureStore()
    for i in range(5):
        c.record_broadcast_frame(BSSID, bytes([i]) + b"\x00" * 67)
    assert len(c.arp_candidates(BSSID)) == 5


def test_arp_ring_capped():
    from wifit3.wlan.wep_store import ARP_RING_MAXLEN
    c = WepCaptureStore()
    for i in range(ARP_RING_MAXLEN + 50):
        c.record_broadcast_frame(BSSID, i.to_bytes(2, "big") + b"\x00" * 66)
    assert len(c.arp_candidates(BSSID)) == ARP_RING_MAXLEN


def test_chop_candidates_include_non_arp_broadcast_frames():
    """ChopChop's seed pool is broader than the ARP-replay one: any broadcast
    WEP data frame of usable size (incl. IP broadcasts) is kept, even though
    only the ARP-sized one lands in the (replay) ARP ring."""
    c = WepCaptureStore()
    c.record_broadcast_frame(BSSID, b"\x00" * 68)     # ARP-sized → both rings
    c.record_broadcast_frame(BSSID, b"\x00" * 90)     # non-ARP IP-ish → chop only
    assert len(c.arp_candidates(BSSID)) == 1        # ARP ring: ARP-sized only
    assert len(c.chop_candidates(BSSID)) == 2       # chop ring: both


def test_chop_candidates_skip_runts():
    from wifit3.wlan.wep_store import CHOP_MIN_LEN
    c = WepCaptureStore()
    c.record_broadcast_frame(BSSID, b"\x00" * (CHOP_MIN_LEN - 1))   # too short
    assert c.chop_candidates(BSSID) == []


def test_crack_samples_dedup_by_iv():
    c = WepCaptureStore()
    assert c.record_crack_sample(BSSID, b"\x01\x02\x03", b"\xaa" * 16) is True
    assert c.record_crack_sample(BSSID, b"\x01\x02\x03", b"\xbb" * 16) is False  # dup IV
    assert c.record_crack_sample(BSSID, b"\x04\x05\x06", b"\xcc" * 16) is True
    assert c.crack_sample_count(BSSID) == 2
    assert c.crack_samples(BSSID)[0] == (b"\x01\x02\x03", b"\xaa" * 16)
