from wifit3.crack import sae
from wifit3.crack.sae_recovery import passphrase_matches, sae_target, store_recovered_state
from wifit3.crack.state_search import rand_and_mask, scalar_of
from wifit3.dot11.mac import str_to_mac
from wifit3.dot11.sae import SaeCommitStatus
from wifit3.persist.sae_capture import SaeCapture, sae_hashline

_STATE = 0x1e1bb039
_SSID = b"example"
_PASSPHRASE = b"password"
_BSSID = "02:00:00:00:00:01"
_CLIENT = "02:00:00:00:00:02"
_MAC_A = str_to_mac(_BSSID)
_MAC_B = str_to_mac(_CLIENT)

# The post-reboot lab captures: the swept state and the AP commit scalar it reproduces.
_LAB_H2E = (0x1e1bb039, 0xa8742c2e1c72dbc804fcfc9be4d0b2142328655540df38c88086ac84415442c9)
_LAB_HUNTING = (0x0ea76737, 0xa7eba404c4f6efea88d4ce13ab8be9fe72d994daaaeb881d683a22ebcb45d2d7)


def _commit_for(pwe: sae.Point, state: int, status: int) -> SaeCapture:
    """A capture whose element is -(mask * pwe), the way the AP builds it from its own PWE."""
    rand, mask = rand_and_mask(state)
    element_x, element_y = sae.point_negate(sae.point_multiply(mask, pwe))
    return SaeCapture(bssid=_BSSID, ssid="example", ssid_bytes=_SSID, client_mac=_CLIENT,
                      method=SaeCommitStatus(status), group=19, captured_at=1765900000,
                      scalar=scalar_of(rand, mask), element_x=element_x, element_y=element_y)


def _hash_to_element_capture() -> SaeCapture:
    pt = sae.derive_pt(_PASSPHRASE, _SSID)
    return _commit_for(sae.derive_pwe_from_pt(pt, _MAC_A, _MAC_B), _STATE, 126)


def _hunting_capture() -> SaeCapture:
    pwe = sae.derive_pwe_hunting_and_pecking(_PASSPHRASE, _MAC_A, _MAC_B)
    return _commit_for(pwe, _STATE, 0)


def test_the_lab_states_reproduce_their_capture_scalars():
    for state, scalar in (_LAB_H2E, _LAB_HUNTING):
        rand, mask = rand_and_mask(state)
        assert scalar_of(rand, mask) == scalar


def test_a_hash_to_element_commit_recovers_its_pwe_and_cracks():
    capture = _hash_to_element_capture()
    assert store_recovered_state(capture, _STATE)
    target = sae_target(capture)
    assert target is not None
    assert passphrase_matches(target, _PASSPHRASE)
    assert not passphrase_matches(target, b"wrong")


def test_a_hunting_and_pecking_commit_recovers_its_pwe_and_cracks():
    capture = _hunting_capture()
    assert store_recovered_state(capture, _STATE)
    target = sae_target(capture)
    assert target is not None
    assert passphrase_matches(target, _PASSPHRASE)
    assert not passphrase_matches(target, b"wrong")


def test_a_public_key_commit_cracks_like_hash_to_element():
    pt = sae.derive_pt(_PASSPHRASE, _SSID)
    capture = _commit_for(sae.derive_pwe_from_pt(pt, _MAC_A, _MAC_B), _STATE, 127)
    assert store_recovered_state(capture, _STATE)
    target = sae_target(capture)
    assert target is not None
    assert passphrase_matches(target, _PASSPHRASE)
    assert not passphrase_matches(target, b"wrong")


def test_the_recovered_pwe_is_the_aps_own_pwe():
    capture = _hunting_capture()
    store_recovered_state(capture, _STATE)
    assert (capture.pwe_x, capture.pwe_y) == sae.derive_pwe_hunting_and_pecking(
        _PASSPHRASE, _MAC_A, _MAC_B)


def test_a_state_that_fails_the_scalar_is_rejected():
    capture = _hash_to_element_capture()
    assert not store_recovered_state(capture, _STATE ^ 1)
    assert capture.mask is None and capture.pwe_x is None


def test_there_is_no_target_before_the_pwe_is_recovered():
    assert sae_target(_hash_to_element_capture()) is None


def test_a_hash_to_element_target_is_the_mac_independent_pt():
    capture = _hash_to_element_capture()
    store_recovered_state(capture, _STATE)
    target = sae_target(capture)
    assert target.pt == sae.derive_pt(_PASSPHRASE, _SSID)
    assert target.pwe_x is None


def test_the_hashline_of_a_hunting_and_pecking_commit_holds_its_pwe():
    capture = _hunting_capture()
    store_recovered_state(capture, _STATE)
    pwe_x, _ = sae.derive_pwe_hunting_and_pecking(_PASSPHRASE, _MAC_A, _MAC_B)
    assert sae_hashline(capture) == f"SAE*01*{pwe_x:064x}*020000000001*020000000002*6578616d706c65"


def test_the_hashline_of_a_hash_to_element_commit_holds_its_pt_not_its_pwe():
    capture = _hash_to_element_capture()
    store_recovered_state(capture, _STATE)
    pt_x, _ = sae.derive_pt(_PASSPHRASE, _SSID)
    assert pt_x != capture.pwe_x
    assert sae_hashline(capture) == f"SAE*02*{pt_x:064x}*020000000001*020000000002*6578616d706c65*"


def test_a_commit_hashcat_cannot_crack_has_no_hashline():
    capture = _hash_to_element_capture()
    assert sae_hashline(capture) is None                    # no PWE yet
    store_recovered_state(capture, _STATE)
    capture.ssid_bytes = b""
    assert sae_hashline(capture) is None
    capture.ssid_bytes, capture.method = _SSID, SaeCommitStatus.HASH_TO_ELEMENT_PUBLIC_KEY
    assert sae_hashline(capture) is None
