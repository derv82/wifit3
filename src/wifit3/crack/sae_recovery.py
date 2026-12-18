"""A recovered SAE Commit as a dictionary target: PT for hash-to-element, PWE.x for
hunting-and-pecking."""
from dataclasses import dataclass
from typing import Optional

from wifit3.crack import sae
from wifit3.crack.state_search import rand_and_mask, scalar_of
from wifit3.dot11.mac import str_to_mac
from wifit3.dot11.sae import STATUS_SAE_HASH_TO_ELEMENT
from wifit3.persist.sae_capture import SaeCapture


@dataclass(frozen=True)
class SaeTarget:
    status: int
    ssid_bytes: bytes
    mac_a: bytes
    mac_b: bytes
    pt: Optional[sae.Point] = None
    pwe_x: Optional[int] = None


def store_recovered_state(capture: SaeCapture, state: int) -> bool:
    """Fill ``capture``'s recovery fields from a swept state; False when it fails the scalar."""
    rand, mask = rand_and_mask(state)
    if scalar_of(rand, mask) != capture.scalar:
        return False
    pwe = sae.pwe_from_commit(mask, (capture.element_x, capture.element_y))
    if pwe is None:
        return False
    capture.lfsr_state, capture.mask = state, mask
    capture.pwe_x, capture.pwe_y = pwe
    return True


def sae_target(capture: SaeCapture) -> Optional[SaeTarget]:
    """``capture``'s dictionary target, or None until its PWE has been recovered."""
    if capture.pwe_x is None or capture.pwe_y is None or capture.ssid_bytes is None:
        return None
    mac_a, mac_b = str_to_mac(capture.bssid), str_to_mac(capture.client_mac)
    if capture.status != STATUS_SAE_HASH_TO_ELEMENT:
        return SaeTarget(capture.status, capture.ssid_bytes, mac_a, mac_b, pwe_x=capture.pwe_x)
    pt = sae.pt_from_pwe((capture.pwe_x, capture.pwe_y), mac_a, mac_b)
    if pt is None:
        return None
    return SaeTarget(capture.status, capture.ssid_bytes, mac_a, mac_b, pt=pt)


def passphrase_matches(target: SaeTarget, passphrase: bytes) -> bool:
    if target.status == STATUS_SAE_HASH_TO_ELEMENT:
        return sae.derive_pt(passphrase, target.ssid_bytes) == target.pt
    if target.pwe_x is None:
        raise ValueError("hunting-and-pecking SAE target has no PWE x")
    return sae.hunting_and_pecking_matches_x(passphrase, target.mac_a, target.mac_b,
                                             target.pwe_x)
