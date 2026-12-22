import gzip
import subprocess
import sys
from pathlib import Path

import pytest

from wifit3.crack import sae
from wifit3.crack.state_search import rand_and_mask, scalar_of
from wifit3.dot11.ap import BssConfig, Encryption, build_beacon
from wifit3.dot11.mac import mac_header
from wifit3.dot11.sae import GROUP_P256, PweMethod, SaeCommit, build_sae_commit
from wifit3.persist.pcap import write_pcap

pytestmark = pytest.mark.slow

SAE_DIRECTORY = Path(__file__).resolve().parents[2] / "scripts" / "sae"
SCRIPT = SAE_DIRECTORY / "pcap2hashcat.py"
BSSID = bytes.fromhex("020000000001")
STATION = bytes.fromhex("020000000101")
OTHER_STATION = bytes.fromhex("020000000102")
PASSWORD = b"password"
LFSR_STATE = 0x0001B3C7
NOT_RANDOMBYTE_SCALAR = 0x1122334455667788991122334455667788991122334455667788991122334455
MEDIATEK_VENDOR_ELEMENT = bytes([221, 4]) + bytes.fromhex("000ce7") + b"\x00"


def _beacon(ssid: bytes, mediatek: bool = True) -> bytes:
    beacon = build_beacon(BssConfig(BSSID, ssid, 6, Encryption.WPA2_PSK), tsf=0)
    if mediatek:
        return beacon + MEDIATEK_VENDOR_ELEMENT
    return beacon


def _ap_commit(station: bytes = STATION, randombyte: bool = True) -> bytes:
    """The AP's Hunting & Pecking Commit to ``station``; its scalar and mask come from RandomByte()."""
    rand, mask = rand_and_mask(LFSR_STATE)
    pwe = sae.derive_pwe_hunting_and_pecking(PASSWORD, BSSID, station)
    masked_pwe = sae.point_multiply(mask, pwe)
    assert masked_pwe is not None
    element = sae.point_negate(masked_pwe)
    scalar = scalar_of(rand, mask) if randombyte else NOT_RANDOMBYTE_SCALAR
    commit = SaeCommit(sender=BSSID, receiver=station, method=PweMethod.HUNT_AND_PECK, group=GROUP_P256,
                       scalar=scalar, element_x=element[0], element_y=element[1])
    return mac_header(b"\xb0\x00", station, BSSID, BSSID) + build_sae_commit(commit)[24:]


def _run(*arguments: Path | str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *map(str, arguments)],
                          capture_output=True, text=True, encoding="utf-8")


def _cracks(line: str, password: bytes) -> bool:
    _, _, pwe_x, ap_mac, station_mac, _ = line.split("*")
    return sae.hunting_and_pecking_matches_x(password, bytes.fromhex(ap_mac), bytes.fromhex(station_mac),
                                             int(pwe_x, 16))


def test_pcap2hashcat_stays_where_hashcat_links_to_it():
    assert SCRIPT.is_file()


def test_every_line_from_the_sample_captures_cracks():
    result = _run(SAE_DIRECTORY / "sample-captures")

    assert result.returncode == 0, result.stderr
    lines = result.stdout.splitlines()
    assert len(lines) == 2
    for line in lines:
        assert _cracks(line, b"password")


def test_a_directory_is_searched_recursively_by_magic_not_extension(tmp_path: Path):
    write_pcap(tmp_path / "plain.pcap", [(_beacon(b"test-ap"), 1.0), (_ap_commit(), 2.0)])
    (tmp_path / "nested").mkdir()
    (tmp_path / "nested" / "upload.cap").write_bytes(gzip.compress((tmp_path / "plain.pcap").read_bytes()))
    (tmp_path / "notes.pcap").write_text("not a capture")

    result = _run(tmp_path)

    assert result.returncode == 0, result.stderr
    assert "Files read: 3   Capture files: 2" in result.stderr
    [line] = result.stdout.splitlines()
    assert line.endswith(f"*{BSSID.hex()}*{STATION.hex()}*{b'test-ap'.hex()}")
    assert _cracks(line, PASSWORD)


def test_a_gzip_file_that_is_not_a_capture_is_skipped_without_an_error(tmp_path: Path):
    write_pcap(tmp_path / "good.pcap", [(_beacon(b"test-ap"), 1.0), (_ap_commit(), 2.0)])
    (tmp_path / "backup.tar.gz").write_bytes(gzip.compress(bytes(100_000)))

    result = _run(tmp_path)

    assert result.returncode == 0, result.stderr
    assert "skipped" not in result.stderr
    assert "Files read: 2   Capture files: 1" in result.stderr
    [line] = result.stdout.splitlines()
    assert _cracks(line, PASSWORD)


def test_a_damaged_gzip_file_is_skipped_and_the_good_files_still_give_lines(tmp_path: Path):
    write_pcap(tmp_path / "good.pcap", [(_beacon(b"test-ap"), 1.0), (_ap_commit(), 2.0)])
    (tmp_path / "damaged.pcap.gz").write_bytes(gzip.compress((tmp_path / "good.pcap").read_bytes())[:100])

    result = _run(tmp_path)

    assert result.returncode == 0, result.stderr
    assert f"skipped {tmp_path / 'damaged.pcap.gz'}: " in result.stderr
    [line] = result.stdout.splitlines()
    assert _cracks(line, PASSWORD)


def test_one_line_per_ap_from_its_latest_commit(tmp_path: Path):
    write_pcap(tmp_path / "capture.pcap", [(_beacon(b"test-ap"), 1.0), (_ap_commit(STATION), 2.0),
                                           (_ap_commit(OTHER_STATION), 3.0)])

    result = _run(tmp_path / "capture.pcap")

    assert result.returncode == 0, result.stderr
    [line] = result.stdout.splitlines()
    assert f"*{OTHER_STATION.hex()}*" in line


def test_the_oldest_commit_is_tried_when_the_latest_is_not_recoverable(tmp_path: Path):
    write_pcap(tmp_path / "capture.pcap", [(_beacon(b"test-ap"), 1.0), (_ap_commit(STATION), 2.0),
                                           (_ap_commit(OTHER_STATION, randombyte=False), 3.0)])

    result = _run(tmp_path / "capture.pcap")

    assert result.returncode == 0, result.stderr
    [line] = result.stdout.splitlines()
    assert f"*{STATION.hex()}*" in line
    assert _cracks(line, PASSWORD)


def test_the_oldest_commit_is_tried_when_the_latest_has_an_element_not_on_the_curve(tmp_path: Path):
    damaged_commit = bytearray(_ap_commit(OTHER_STATION))
    damaged_commit[95] ^= 1  # last byte of the element's x
    write_pcap(tmp_path / "capture.pcap", [(_beacon(b"test-ap"), 1.0), (_ap_commit(STATION), 2.0),
                                           (bytes(damaged_commit), 3.0)])

    result = _run(tmp_path / "capture.pcap")

    assert result.returncode == 0, result.stderr
    [line] = result.stdout.splitlines()
    assert f"*{STATION.hex()}*" in line
    assert _cracks(line, PASSWORD)


def test_a_non_mediatek_ap_needs_any_chipset(tmp_path: Path):
    write_pcap(tmp_path / "capture.pcap", [(_beacon(b"test-ap", mediatek=False), 1.0), (_ap_commit(), 2.0)])

    without_flag = _run(tmp_path / "capture.pcap")
    with_flag = _run("--any-chipset", tmp_path / "capture.pcap")

    assert without_flag.stdout == ""
    assert "MediaTek chipset" in without_flag.stderr
    assert "PRNG state recovered" not in without_flag.stderr
    assert len(with_flag.stdout.splitlines()) == 1
    assert "MediaTek chipset" not in with_flag.stderr


def test_the_outfile_is_appended_to_and_never_created_empty(tmp_path: Path):
    write_pcap(tmp_path / "mediatek.pcap", [(_beacon(b"test-ap"), 1.0), (_ap_commit(), 2.0)])
    write_pcap(tmp_path / "other.pcap", [(_beacon(b"test-ap", mediatek=False), 1.0), (_ap_commit(), 2.0)])
    outfile = tmp_path / "sae.hc49800"
    empty_outfile = tmp_path / "empty.hc49800"

    first = _run(tmp_path / "mediatek.pcap", "-o", outfile)
    second = _run(tmp_path / "mediatek.pcap", "-o", outfile)
    nothing = _run(tmp_path / "other.pcap", "-o", empty_outfile)

    assert first.stdout == "" and second.stdout == ""
    assert len(outfile.read_text().splitlines()) == 2
    assert f"SAE*01 lines saved to {outfile}: 1" in second.stderr
    assert nothing.returncode == 0
    assert not empty_outfile.exists()


def test_a_missing_path_exits_1_before_reading_anything(tmp_path: Path):
    write_pcap(tmp_path / "capture.pcap", [(_beacon(b"test-ap"), 1.0), (_ap_commit(), 2.0)])
    missing_path = tmp_path / "missing.pcap"

    result = _run(tmp_path / "capture.pcap", missing_path)

    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == f"Not found:\n{missing_path}\n"


def test_an_outfile_in_a_missing_directory_exits_1_before_reading_anything(tmp_path: Path):
    write_pcap(tmp_path / "capture.pcap", [(_beacon(b"test-ap"), 1.0), (_ap_commit(), 2.0)])

    result = _run(tmp_path / "capture.pcap", "-o", tmp_path / "missing" / "sae.hc49800")

    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == f"OUTFILE directory not found: {tmp_path / 'missing'}\n"


def test_an_outfile_that_is_a_directory_exits_1_before_reading_anything(tmp_path: Path):
    write_pcap(tmp_path / "capture.pcap", [(_beacon(b"test-ap"), 1.0), (_ap_commit(), 2.0)])

    result = _run(tmp_path / "capture.pcap", "-o", tmp_path)

    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == f"OUTFILE is a directory: {tmp_path}\n"


def test_a_hidden_ssid_leaves_the_essid_field_empty(tmp_path: Path):
    write_pcap(tmp_path / "capture.pcap", [(_beacon(b""), 1.0), (_ap_commit(), 2.0)])

    result = _run(tmp_path / "capture.pcap")

    assert result.returncode == 0, result.stderr
    [line] = result.stdout.splitlines()
    assert line.endswith(f"*{BSSID.hex()}*{STATION.hex()}*")


def test_a_beacon_in_a_later_file_still_counts(tmp_path: Path):
    write_pcap(tmp_path / "1-commit.pcap", [(_ap_commit(), 1.0)])
    write_pcap(tmp_path / "2-beacon.pcap", [(_beacon(b"test-ap"), 2.0)])

    result = _run(tmp_path)

    assert result.returncode == 0, result.stderr
    assert len(result.stdout.splitlines()) == 1
