"""SAE Authentication frames (802.11-2020 9.4.1.x / 12.4.7.4): the group-19 Commit."""
import struct
from dataclasses import dataclass
from typing import Optional

AUTH_ALGORITHM_SAE = 3
SAE_COMMIT = 1
STATUS_SAE_HASH_TO_ELEMENT = 126
GROUP_P256 = 19
_FIELDS_OFFSET = 30   # 24B MAC header + algorithm, sequence, status
_P256_LENGTH = 32


@dataclass(frozen=True)
class SaeCommit:
    sender: bytes
    receiver: bytes
    status: int
    group: int
    scalar: int
    element_x: int
    element_y: int


def parse_sae_commit(raw: bytes) -> Optional[SaeCommit]:
    """The group-19 Commit in an Authentication frame without an anti-clogging token, else None.
    The AP's Commit never carries a token."""
    if len(raw) < _FIELDS_OFFSET + 2 + 3 * _P256_LENGTH or raw[0] != 0xB0:
        return None
    algorithm, sequence, status = struct.unpack_from("<HHH", raw, 24)
    if algorithm != AUTH_ALGORITHM_SAE or sequence != SAE_COMMIT:
        return None
    if status not in (0, STATUS_SAE_HASH_TO_ELEMENT):
        return None
    group = struct.unpack_from("<H", raw, _FIELDS_OFFSET)[0]
    if group != GROUP_P256:
        return None
    start = _FIELDS_OFFSET + 2
    scalar, element_x, element_y = (
        int.from_bytes(raw[start + i * _P256_LENGTH:start + (i + 1) * _P256_LENGTH], "big")
        for i in range(3))
    return SaeCommit(sender=raw[10:16], receiver=raw[4:10], status=status, group=group,
                     scalar=scalar, element_x=element_x, element_y=element_y)
