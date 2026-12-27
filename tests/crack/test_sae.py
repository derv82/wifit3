import pytest

from wifit3.crack import sae
from wifit3.dot11.sae import SaeCommit, SaeCommitStatus, SaeGroup

# IEEE 802.11-2020 Annex J.10: hunting-and-pecking, group 19
_J10_PASSWORD = b"mekmitasdigoat"
_J10_OUR_MAC = bytes.fromhex("4d3f2fffe387")
_J10_PEER_MAC = bytes.fromhex("a5d8aa958e3c")
_J10_RAND = 0x992465fd3daa3c60aa6565b7f62a2a7f2e12dd12f198faf4fbed89d7ff1ace94
_J10_MASK = 0x9507a90f777a044d6a0830b91ea3d5dd70bece44e1acffb86983b5e1bf9fb322
_J10_OUR_COMMIT = SaeCommit(
    sender=_J10_OUR_MAC, receiver=_J10_PEER_MAC, method=SaeCommitStatus.HUNT_AND_PECK, group=SaeGroup.P256,
    scalar=0x2e2c0f0db52440ad146d967114ce005ce1eab0aa2c2e5c2871b774f6c2575c65,
    element_x=0xd5ad9e00829707aa36ba8b859738fc961d08243505f47c035376d7ac4bc8d7b9,
    element_y=0x5083bf43827d0fc31ed778dd3671fd21a46d1091d64b6f9a1e1272621325dbe1)
_J10_PEER_COMMIT = SaeCommit(
    sender=_J10_PEER_MAC, receiver=_J10_OUR_MAC, method=SaeCommitStatus.HUNT_AND_PECK, group=SaeGroup.P256,
    scalar=0x591b96f3397fb945100848e7b550543b6720d88337ee93fc49fd6df7e08b5223,
    element_x=0xe71b9bb048d3873f20556953a96c91536fd8ee6ca9b4a68a148b056a909be03e,
    element_y=0x83ae208f60f8ef5537858074db06687032399862999b511e0a1552a5fea317c2)
_J10_KCK = bytes.fromhex("1e733f6d9bd53256287304338831b09a39406d121017073a5c30db36f36cb81a")

_OUR_MAC = bytes.fromhex("020000000002")
_AP_MAC = bytes.fromhex("020000000001")


def _pwe(method: SaeCommitStatus, password: bytes) -> sae.Point:
    if method == SaeCommitStatus.HASH_TO_ELEMENT:
        return sae.derive_pwe_from_pt(sae.derive_pt(password, b"example"), _OUR_MAC, _AP_MAC)
    return sae.derive_pwe_hunting_and_pecking(password, _OUR_MAC, _AP_MAC)


def _commit(sender: bytes, receiver: bytes, method: SaeCommitStatus, pwe: sae.Point, rand: int,
            mask: int) -> SaeCommit:
    element_x, element_y = sae.point_negate(sae.point_multiply(mask, pwe))
    return SaeCommit(sender=sender, receiver=receiver, method=method, group=SaeGroup.P256,
                     scalar=(rand + mask) % sae.P256_ORDER, element_x=element_x, element_y=element_y)


def test_derive_kck_matches_802_11_annex_j10():
    pwe = sae.derive_pwe_hunting_and_pecking(_J10_PASSWORD, _J10_OUR_MAC, _J10_PEER_MAC)
    our_commit = _commit(_J10_OUR_MAC, _J10_PEER_MAC, SaeCommitStatus.HUNT_AND_PECK, pwe, _J10_RAND, _J10_MASK)
    assert our_commit == _J10_OUR_COMMIT
    assert sae.derive_kck(pwe, _J10_RAND, our_commit, _J10_PEER_COMMIT) == _J10_KCK


@pytest.mark.parametrize("method", [SaeCommitStatus.HUNT_AND_PECK, SaeCommitStatus.HASH_TO_ELEMENT])
@pytest.mark.parametrize("ap_password, confirms_match", [(b"password", True), (b"wrong", False)])
def test_confirms_agree_only_on_the_same_password(method, ap_password, confirms_match):
    our_rand, our_mask, ap_rand, ap_mask = 11111, 22222, 33333, 44444
    our_pwe, ap_pwe = _pwe(method, b"password"), _pwe(method, ap_password)
    our_commit = _commit(_OUR_MAC, _AP_MAC, method, our_pwe, our_rand, our_mask)
    ap_commit = _commit(_AP_MAC, _OUR_MAC, method, ap_pwe, ap_rand, ap_mask)

    our_confirm = sae.derive_confirm(sae.derive_kck(our_pwe, our_rand, our_commit, ap_commit), 1,
                                     our_commit, ap_commit)
    expected_by_ap = sae.derive_confirm(sae.derive_kck(ap_pwe, ap_rand, ap_commit, our_commit), 1,
                                        our_commit, ap_commit)

    assert (our_confirm == expected_by_ap) is confirms_match


def test_derive_kck_is_none_when_the_ap_element_cancels_its_scalar():
    pwe = _pwe(SaeCommitStatus.HUNT_AND_PECK, b"password")
    our_commit = _commit(_OUR_MAC, _AP_MAC, SaeCommitStatus.HUNT_AND_PECK, pwe, 11111, 22222)
    ap_commit = _commit(_AP_MAC, _OUR_MAC, SaeCommitStatus.HUNT_AND_PECK, pwe, 0, 44444)
    assert sae.derive_kck(pwe, 11111, our_commit, ap_commit) is None
