import os

from wifit3.persist.pcap.reader import read_pcap
from wifit3.ui.recording import Recording
from wifit3.wlan.array import WlanArray

_FRAME = b"\x80\x00" + bytes(34)


def _fail_on_error(error: OSError) -> None:
    raise AssertionError(error)


def test_recording_saves_frames_until_stopped():
    array = WlanArray()
    recording = Recording(array, on_error=_fail_on_error)
    array.on_frame(_FRAME, 1000.5, 6, -42)
    array.on_frame(_FRAME, 1002.25, 36, None)
    recording.stop()
    assert array.on_frame is None
    assert recording.frame_count == 2
    assert list(read_pcap(recording.path)) == [(_FRAME, 1000.5), (_FRAME, 1002.25)]


def test_a_new_recording_keeps_the_last_one():
    array = WlanArray()
    recordings = []
    for timestamp in (1000.5, 1001.5, 1002.5):
        recording = Recording(array, on_error=_fail_on_error)
        array.on_frame(_FRAME, timestamp, 6, -42)
        recording.stop()
        recordings.append(recording)
    assert [list(read_pcap(recording.path)) for recording in recordings] == [
        [(_FRAME, 1000.5)], [(_FRAME, 1001.5)], [(_FRAME, 1002.5)]]


def test_a_failed_write_stops_the_recording_and_reports_once():
    array = WlanArray()
    errors: list[OSError] = []
    recording = Recording(array, on_error=errors.append)
    write_frame = array.on_frame
    os.close(recording._writer._file.fileno())      # every write to disk fails from here
    while not errors:                               # frames are buffered until one fails
        write_frame(_FRAME, 1000.5, 6, -42)
    assert len(errors) == 1
    assert array.on_frame is None
