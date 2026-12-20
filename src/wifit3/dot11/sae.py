"""SAE Authentication frames (802.11-2020 9.4.1.x / 12.4.7.4): the group-19 Commit."""
import enum
import struct
from dataclasses import dataclass
from typing import Optional

from wifit3.dot11.mac import mac_header
from wifit3.dot11.packet import AuthPacket

AUTH_SAE = 3
AUTH_TR_SEQ_SAE_COMMIT = 1
STATUS_ANTI_CLOGGING_TOKEN_REQUIRED = 76
STATUS_FINITE_CYCLIC_GROUP_UNSUPPORTED = 77
GROUP_P256 = 19

_FIELDS_OFFSET = 30   # 24B MAC header + algorithm, sequence, status
_GROUP_LENGTH = 2
_P256_LENGTH = 32
_ELEMENT_ID_EXTENSION = 255
_EXTENSION_ID_ANTI_CLOGGING_TOKEN = 93


class PweMethod(enum.IntEnum):
    """A Commit's status field: which PWE derivation its sender used."""
    HUNT_AND_PECK = 0
    HASH_TO_ELEMENT = 126


@dataclass(frozen=True)
class SaeCommit:
    sender: bytes
    receiver: bytes
    method: PweMethod
    group: int
    scalar: int
    element_x: int
    element_y: int


def sae_commit_group(pkt: AuthPacket) -> Optional[int]:
    """The group of an SAE Commit whose status is a PWE method, else None."""
    if len(pkt.raw) < _FIELDS_OFFSET + _GROUP_LENGTH:
        return None
    if pkt.algorithm != AUTH_SAE or pkt.transaction_sequence != AUTH_TR_SEQ_SAE_COMMIT:
        return None
    if pkt.status not in (PweMethod.HUNT_AND_PECK, PweMethod.HASH_TO_ELEMENT):
        return None
    return struct.unpack_from("<H", pkt.raw, _FIELDS_OFFSET)[0]


def parse_sae_commit(pkt: AuthPacket) -> Optional[SaeCommit]:
    """The group-19 Commit in an Authentication frame without an anti-clogging token, else None.
    The AP's Commit never carries a token."""
    raw = pkt.raw
    if len(raw) < _FIELDS_OFFSET + _GROUP_LENGTH + 3 * _P256_LENGTH:
        return None
    group = sae_commit_group(pkt)
    if group != GROUP_P256:
        return None
    start = _FIELDS_OFFSET + _GROUP_LENGTH
    scalar, element_x, element_y = (
        int.from_bytes(raw[start + i * _P256_LENGTH:start + (i + 1) * _P256_LENGTH], "big")
        for i in range(3))
    return SaeCommit(sender=raw[10:16], receiver=raw[4:10], method=PweMethod(pkt.status),
                     group=group, scalar=scalar, element_x=element_x, element_y=element_y)


def build_sae_commit(commit: SaeCommit, token: bytes = b"") -> bytes:
    """``commit`` as an Authentication frame addressed to the AP, so addr3 is the receiver.
    A hunting-and-pecking token sits before the scalar, an H2E one in a trailing container."""
    frame = (mac_header(b"\xb0\x00", commit.receiver, commit.sender, commit.receiver)
             + struct.pack("<HHHH", AUTH_SAE, AUTH_TR_SEQ_SAE_COMMIT, commit.method, commit.group))
    scalar_and_element = b"".join(value.to_bytes(_P256_LENGTH, "big") for value in
                                  (commit.scalar, commit.element_x, commit.element_y))
    if not token:
        return frame + scalar_and_element
    if commit.method == PweMethod.HASH_TO_ELEMENT:
        container = bytes([_ELEMENT_ID_EXTENSION, len(token) + 1,
                           _EXTENSION_ID_ANTI_CLOGGING_TOKEN])
        return frame + scalar_and_element + container + token
    return frame + token + scalar_and_element


def anti_clogging_token(pkt: AuthPacket) -> bytes:
    """The token an AP asks for with status 76, bare or in its container element; b"" if absent."""
    if pkt.status != STATUS_ANTI_CLOGGING_TOKEN_REQUIRED:
        return b""
    token = pkt.raw[_FIELDS_OFFSET + _GROUP_LENGTH:]
    if len(token) > 3 and token[0] == _ELEMENT_ID_EXTENSION:
        if token[2] != _EXTENSION_ID_ANTI_CLOGGING_TOKEN:
            return b""
        return token[3:2 + token[1]]
    return token
