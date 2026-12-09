import struct

import pytest

from wifit3.chips.mt7921au.constants import (
    MT_TX_FRAG_FIRST,
    MT_TX_FRAG_LAST,
    MT_TX_FRAG_MID,
    MT_TX_FRAG_NONE,
    MT_TXD2_FRAG,
)
from wifit3.chips.mt7921au.tx import build_tx

USB_HEADER_SIZE = 4
TXD2_OFFSET = USB_HEADER_SIZE + 8
FRAME_CONTROL_PROBE_REQUEST = 0x0040
FRAME_CONTROL_MORE_FRAGMENTS = 0x0400


def _probe_request(more_fragments: bool, fragment_number: int) -> bytes:
    frame_control = FRAME_CONTROL_PROBE_REQUEST
    if more_fragments:
        frame_control |= FRAME_CONTROL_MORE_FRAGMENTS
    return (struct.pack("<HH", frame_control, 0) + b"\xff" * 6 + b"\x02" * 6 + b"\xff" * 6
            + struct.pack("<H", fragment_number))


@pytest.mark.parametrize("more_fragments, fragment_number, expected", [
    (False, 0, MT_TX_FRAG_NONE),
    (True, 0, MT_TX_FRAG_FIRST),
    (True, 1, MT_TX_FRAG_MID),
    (False, 1, MT_TX_FRAG_LAST),
])
def test_build_tx_sets_the_fragment_position(more_fragments, fragment_number, expected):
    wire, _endpoint = build_tx(_probe_request(more_fragments, fragment_number))
    txd2 = struct.unpack_from("<I", wire, TXD2_OFFSET)[0]
    assert (txd2 & MT_TXD2_FRAG) >> 14 == expected
