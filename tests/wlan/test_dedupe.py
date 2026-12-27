"""StreamMerger (wlan/dedupe.py): a frame heard by several cards gets through once."""

from wifit3.wlan.dedupe import StreamMerger


def _frame(*, fc=b"\x80\x00", dur=b"\x00\x00", a1=b"\x11" * 6, a2=b"\x22" * 6,
           a3=b"\x33" * 6, seq=b"\x00\x00", tail=b""):
    return fc + dur + a1 + a2 + a3 + seq + tail


def _deduplicated(*received: tuple[str, bytes, float]) -> list[bytes]:
    """The frames that get through, given each (card, frame, time received)."""
    merger = StreamMerger(window=0.3)
    return [frame for card, frame, now in received if merger.submit_detailed(card, frame, now)[0]]


def test_a_frame_heard_by_three_cards_gets_through_once():
    frame = _frame()
    assert _deduplicated(("wlan0", frame, 0.0), ("wlan1", frame, 0.05), ("wlan2", frame, 0.1)) == [frame]


def test_a_reused_sequence_number_after_the_window_gets_through():
    frame = _frame()
    assert _deduplicated(("wlan0", frame, 0.0), ("wlan1", frame, 0.5)) == [frame, frame]


def test_copies_that_differ_only_in_duration_get_through_once():
    first, second = _frame(dur=b"\x00\x00"), _frame(dur=b"\xff\xff")
    assert _deduplicated(("wlan0", first, 0.0), ("wlan1", second, 0.1)) == [first]


def test_a_retransmission_gets_through():
    frame, retry = _frame(fc=b"\x80\x00"), _frame(fc=b"\x80\x08")
    assert _deduplicated(("wlan0", frame, 0.0), ("wlan0", retry, 0.05)) == [frame, retry]


def test_the_next_sequence_number_gets_through():
    first, second = _frame(seq=b"\x00\x10"), _frame(seq=b"\x00\x20")
    assert _deduplicated(("wlan0", first, 0.0), ("wlan0", second, 0.05)) == [first, second]


def test_a_control_frame_heard_twice_gets_through_once():
    ack = b"\xd4\x00\x00\x00" + b"\x11" * 6
    assert _deduplicated(("wlan0", ack, 0.0), ("wlan1", ack, 0.05)) == [ack]


def test_only_a_cards_first_copy_counts_as_its_first():
    merger = StreamMerger(window=0.3)
    assert merger.submit_detailed("wlan0", _frame(), 0.0) == (True, True)
    assert merger.submit_detailed("wlan1", _frame(), 0.05) == (False, True)
    assert merger.submit_detailed("wlan1", _frame(), 0.1) == (False, False)


def test_qos_data_on_different_tids_with_the_same_seq_is_two_frames():
    qos_data = b"\x88\x01"
    assert StreamMerger.key(_frame(fc=qos_data, tail=b"\x00\x00")) != StreamMerger.key(
        _frame(fc=qos_data, tail=b"\x06\x00"))
    assert StreamMerger.key(_frame(fc=qos_data, tail=b"\x06\x00")) == StreamMerger.key(
        _frame(fc=qos_data, tail=b"\x06\x00"))


def test_qos_control_follows_addr4_in_a_four_address_frame():
    wds_qos_data = b"\x88\x03"
    addr4 = b"\x44" * 6
    assert StreamMerger.key(_frame(fc=wds_qos_data, tail=addr4 + b"\x00\x00")) != StreamMerger.key(
        _frame(fc=wds_qos_data, tail=addr4 + b"\x06\x00"))
