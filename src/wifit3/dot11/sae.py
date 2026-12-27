"""SAE Authentication frames (802.11-2020 9.4.1.x / 12.4.7.4): the Commit and Confirm."""
import enum
import struct
from dataclasses import dataclass
from typing import Optional

from wifit3.dot11.mac import mac_header
from wifit3.dot11.packet import AuthPacket

AUTH_SAE = 3
AUTH_TR_SEQ_SAE_COMMIT = 1
AUTH_TR_SEQ_SAE_CONFIRM = 2
STATUS_SUCCESS = 0
STATUS_UNSPECIFIED_FAILURE = 1
STATUS_CHALLENGE_FAILURE = 15
STATUS_ANTI_CLOGGING_TOKEN_REQUIRED = 76
STATUS_FINITE_CYCLIC_GROUP_UNSUPPORTED = 77

_FRAME_CONTROL_FLAGS_OFFSET = 1
_MORE_FRAGMENTS = 0x04
_PROTECTED_FRAME = 0x40
_SEQUENCE_CONTROL_OFFSET = 22
_FRAGMENT_NUMBER_MASK = 0x0F
_FIELDS_OFFSET = 30   # 24B MAC header + algorithm, sequence, status
_GROUP_LENGTH = 2
_SEND_CONFIRM_LENGTH = 2
_CONFIRM_LENGTH = 32   # HMAC-SHA256, the hash of group 19
_ELEMENT_ID_EXTENSION = 255
_EXTENSION_ID_PASSWORD_IDENTIFIER = 33
_EXTENSION_ID_ANTI_CLOGGING_TOKEN = 93


class SaeCommitStatus(enum.IntEnum):
    """A Commit's Status Code: how its sender derived the PWE, and whether it uses SAE-PK."""
    HUNT_AND_PECK = 0
    HASH_TO_ELEMENT = 126
    HASH_TO_ELEMENT_PUBLIC_KEY = 127


class SaeGroup(enum.IntEnum):
    """An SAE elliptic-curve group, by its IANA Diffie-Hellman group number."""
    P256 = 19
    P384 = 20
    P521 = 21
    P192 = 25
    P224 = 26
    BRAINPOOL_P256R1 = 28
    BRAINPOOL_P384R1 = 29
    BRAINPOOL_P512R1 = 30

    @property
    def prime_length(self) -> int:
        return _PRIME_LENGTHS[self]


_PRIME_LENGTHS = {
    SaeGroup.P256: 32,
    SaeGroup.P384: 48,
    SaeGroup.P521: 66,
    SaeGroup.P192: 24,
    SaeGroup.P224: 28,
    SaeGroup.BRAINPOOL_P256R1: 32,
    SaeGroup.BRAINPOOL_P384R1: 48,
    SaeGroup.BRAINPOOL_P512R1: 64,
}


@dataclass(frozen=True)
class SaeCommit:
    sender: bytes
    receiver: bytes
    method: SaeCommitStatus
    group: SaeGroup
    scalar: int
    element_x: int
    element_y: int
    password_identifier: bytes = b""   # only H2E mixes it into the password element


@dataclass(frozen=True)
class SaeConfirm:
    sender: bytes
    receiver: bytes
    send_confirm: int
    confirm: bytes


def _is_sae_frame(pkt: AuthPacket, transaction_sequence: int) -> bool:
    """Whether this is an unprotected, unfragmented SAE frame with ``transaction_sequence``."""
    raw = pkt.raw
    if len(raw) < _FIELDS_OFFSET:
        return False
    if raw[_FRAME_CONTROL_FLAGS_OFFSET] & (_MORE_FRAGMENTS | _PROTECTED_FRAME):
        return False
    if raw[_SEQUENCE_CONTROL_OFFSET] & _FRAGMENT_NUMBER_MASK:
        return False
    return pkt.algorithm == AUTH_SAE and pkt.transaction_sequence == transaction_sequence


def sae_commit_group(pkt: AuthPacket) -> Optional[int]:
    """The group of an unprotected, unfragmented SAE Commit with a known status, else None."""
    if len(pkt.raw) < _FIELDS_OFFSET + _GROUP_LENGTH or not _is_sae_frame(pkt, AUTH_TR_SEQ_SAE_COMMIT):
        return None
    if pkt.status not in tuple(SaeCommitStatus):
        return None
    return struct.unpack_from("<H", pkt.raw, _FIELDS_OFFSET)[0]


def _password_identifier(raw: bytes, start: int) -> bytes:
    position = start
    while position + 3 <= len(raw):
        element_id, length = raw[position], raw[position + 1]
        if position + 2 + length > len(raw):
            break
        if (element_id == _ELEMENT_ID_EXTENSION and length >= 1
                and raw[position + 2] == _EXTENSION_ID_PASSWORD_IDENTIFIER):
            return raw[position + 3:position + 2 + length]
        position += 2 + length
    return b""


def parse_sae_commit(pkt: AuthPacket) -> Optional[SaeCommit]:
    """The Commit in a known group in an Authentication frame without an anti-clogging token, else
    None. The AP's Commit never carries a token."""
    group_number = sae_commit_group(pkt)
    if group_number not in tuple(SaeGroup):
        return None
    group = SaeGroup(group_number)
    length = group.prime_length
    raw = pkt.raw
    if len(raw) < _FIELDS_OFFSET + _GROUP_LENGTH + 3 * length:
        return None
    start = _FIELDS_OFFSET + _GROUP_LENGTH
    scalar, element_x, element_y = (
        int.from_bytes(raw[start + i * length:start + (i + 1) * length], "big")
        for i in range(3))
    return SaeCommit(sender=raw[10:16], receiver=raw[4:10], method=SaeCommitStatus(pkt.status),
                     group=group, scalar=scalar, element_x=element_x, element_y=element_y,
                     password_identifier=_password_identifier(raw, start + 3 * length))


def build_sae_commit(commit: SaeCommit, token: bytes = b"") -> bytes:
    """``commit`` as an Authentication frame addressed to the AP, so addr3 is the receiver.
    A hunting-and-pecking token sits before the scalar, an H2E one in a trailing container."""
    frame = (mac_header(b"\xb0\x00", commit.receiver, commit.sender, commit.receiver)
             + struct.pack("<HHHH", AUTH_SAE, AUTH_TR_SEQ_SAE_COMMIT, commit.method, commit.group))
    scalar_and_element = b"".join(value.to_bytes(commit.group.prime_length, "big") for value in
                                  (commit.scalar, commit.element_x, commit.element_y))
    if not token:
        return frame + scalar_and_element
    if commit.method != SaeCommitStatus.HUNT_AND_PECK:
        container = bytes([_ELEMENT_ID_EXTENSION, len(token) + 1,
                           _EXTENSION_ID_ANTI_CLOGGING_TOKEN])
        return frame + scalar_and_element + container + token
    return frame + token + scalar_and_element


def parse_sae_confirm(pkt: AuthPacket) -> Optional[SaeConfirm]:
    """The Confirm in a status-0 Authentication frame for group 19, else None."""
    raw = pkt.raw
    confirm_start = _FIELDS_OFFSET + _SEND_CONFIRM_LENGTH
    if len(raw) < confirm_start + _CONFIRM_LENGTH:
        return None
    if not _is_sae_frame(pkt, AUTH_TR_SEQ_SAE_CONFIRM) or pkt.status != STATUS_SUCCESS:
        return None
    return SaeConfirm(sender=raw[10:16], receiver=raw[4:10],
                      send_confirm=struct.unpack_from("<H", raw, _FIELDS_OFFSET)[0],
                      confirm=raw[confirm_start:confirm_start + _CONFIRM_LENGTH])


def build_sae_confirm(confirm: SaeConfirm) -> bytes:
    """``confirm`` as an Authentication frame addressed to the AP, so addr3 is the receiver."""
    return (mac_header(b"\xb0\x00", confirm.receiver, confirm.sender, confirm.receiver)
            + struct.pack("<HHHH", AUTH_SAE, AUTH_TR_SEQ_SAE_CONFIRM, STATUS_SUCCESS, confirm.send_confirm)
            + confirm.confirm)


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
