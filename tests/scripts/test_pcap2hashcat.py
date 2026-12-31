import gzip
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from wifit3.crack import sae
from wifit3.crack.state_search import rand_and_mask, scalar_of
from wifit3.dot11.ap import BssConfig, Encryption, build_beacon
from wifit3.dot11.mac import mac_header
from wifit3.dot11.sae import SaeCommit, SaeCommitStatus, SaeGroup, build_sae_commit
from wifit3.persist.pcap.writer import write_pcap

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
    commit = SaeCommit(sender=BSSID, receiver=station, method=SaeCommitStatus.HUNT_AND_PECK, group=SaeGroup.P256,
                       scalar=scalar, element_x=element[0], element_y=element[1])
    return mac_header(b"\xb0\x00", station, BSSID, BSSID) + build_sae_commit(commit)[24:]


def _ap_h2e_commit(station: bytes = STATION, ssid: bytes = b"test-ap", password: bytes = PASSWORD,
                   identifier: bytes = b"") -> bytes:
    """The AP's H2E Commit to ``station``, with a Password Identifier element when ``identifier`` is set."""
    rand, mask = rand_and_mask(LFSR_STATE)
    pwe = sae.derive_pwe_from_pt(sae.derive_pt(password + identifier, ssid), BSSID, station)
    masked_pwe = sae.point_multiply(mask, pwe)
    assert masked_pwe is not None
    element = sae.point_negate(masked_pwe)
    commit = SaeCommit(sender=BSSID, receiver=station, method=SaeCommitStatus.HASH_TO_ELEMENT, group=SaeGroup.P256,
                       scalar=scalar_of(rand, mask), element_x=element[0], element_y=element[1])
    frame = mac_header(b"\xb0\x00", station, BSSID, BSSID) + build_sae_commit(commit)[24:]
    if identifier:
        frame += bytes([255, 1 + len(identifier), 33]) + identifier
    return frame


def _association_request(ssid: bytes) -> bytes:
    return mac_header(b"\x00\x00", BSSID, STATION, BSSID) + struct.pack("<HH", 0x0011, 10) + bytes([0, len(ssid)]) + ssid


def _run(*arguments: Path | str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *map(str, arguments)],
                          capture_output=True, text=True, encoding="utf-8")


def _cracks(line: str, password: bytes) -> bool:
    _, _, pwe_x, ap_mac, station_mac, _ = line.split("*")
    return sae.hunting_and_pecking_matches_x(password, bytes.fromhex(ap_mac), bytes.fromhex(station_mac),
                                             int(pwe_x, 16))


def _cracks_h2e(line: str, password: bytes) -> bool:
    _, _, pt_x, _, _, essid, identifier = line.split("*")
    pt = sae.derive_pt(password + bytes.fromhex(identifier), bytes.fromhex(essid))
    return pt is not None and pt[0] == int(pt_x, 16)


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
    assert "2 capture files, " in result.stderr
    assert "skipped" not in result.stderr
    [line] = result.stdout.splitlines()
    assert line.endswith(f"*{BSSID.hex()}*{STATION.hex()}*{b'test-ap'.hex()}")
    assert _cracks(line, PASSWORD)


def test_a_gzip_file_that_is_not_a_capture_is_skipped_without_an_error(tmp_path: Path):
    write_pcap(tmp_path / "good.pcap", [(_beacon(b"test-ap"), 1.0), (_ap_commit(), 2.0)])
    (tmp_path / "backup.tar.gz").write_bytes(gzip.compress(bytes(100_000)))

    result = _run(tmp_path)

    assert result.returncode == 0, result.stderr
    assert "skipped" not in result.stderr
    assert "1 capture file, " in result.stderr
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
    assert "1 non-MediaTek AP skipped" in without_flag.stderr
    assert "unrecoverable PRNG" not in without_flag.stderr
    assert len(with_flag.stdout.splitlines()) == 1
    assert "non-MediaTek" not in with_flag.stderr


def test_an_ap_without_a_beacon_is_not_called_non_mediatek(tmp_path: Path):
    write_pcap(tmp_path / "capture.pcap", [(_ap_commit(), 1.0)])

    without_flag = _run(tmp_path / "capture.pcap")
    with_flag = _run("--any-chipset", tmp_path / "capture.pcap")

    assert "1 AP without a beacon or probe response skipped" in without_flag.stderr
    assert "non-MediaTek" not in without_flag.stderr
    assert len(with_flag.stdout.splitlines()) == 1
    assert "without a beacon" not in with_flag.stderr


def test_an_ap_with_a_line_is_only_in_the_vulnerable_row(tmp_path: Path):
    write_pcap(tmp_path / "capture.pcap", [(_beacon(b""), 1.0), (_ap_commit(STATION), 2.0),
                                           (_ap_h2e_commit(OTHER_STATION), 3.0)])

    result = _run(tmp_path / "capture.pcap")

    assert result.returncode == 0, result.stderr
    assert "1 vulnerable AP found" in result.stderr
    assert "hidden" not in result.stderr


def test_no_capture_files_says_so(tmp_path: Path):
    (tmp_path / "notes.txt").write_text("not a capture")

    result = _run(tmp_path)

    assert result.returncode == 0
    assert "0 pcap or pcapng files found" in result.stderr


def test_a_capture_without_sae_points_to_hcxpcapngtool(tmp_path: Path):
    write_pcap(tmp_path / "wpa2.pcap", [(_beacon(b"test-ap"), 1.0)])

    result = _run(tmp_path / "wpa2.pcap")

    assert result.returncode == 0
    assert "0 AP SAE Commits found (not WPA3-SAE; for WPA2 use hcxpcapngtool and -m 22000)" in result.stderr


def test_a_file_named_and_found_in_a_directory_is_read_once(tmp_path: Path):
    write_pcap(tmp_path / "capture.pcap", [(_beacon(b"test-ap"), 1.0), (_ap_commit(), 2.0)])

    result = _run(tmp_path, tmp_path / "capture.pcap")

    assert result.returncode == 0, result.stderr
    assert "1 capture file, 2 frames" in result.stderr


def test_o_can_come_between_paths(tmp_path: Path):
    write_pcap(tmp_path / "first.pcap", [(_beacon(b"test-ap"), 1.0), (_ap_commit(STATION), 2.0)])
    write_pcap(tmp_path / "second.pcap", [(_ap_commit(OTHER_STATION), 3.0)])

    result = _run(tmp_path / "first.pcap", "-o", tmp_path / "sae", tmp_path / "second.pcap")

    assert result.returncode == 0, result.stderr
    assert "2 capture files" in result.stderr


def test_a_hash_file_saved_with_a_utf8_bom_gets_no_duplicate(tmp_path: Path):
    write_pcap(tmp_path / "capture.pcap", [(_beacon(b"test-ap"), 1.0), (_ap_commit(), 2.0)])
    first = _run(tmp_path / "capture.pcap")
    (tmp_path / "sae.hc49800").write_bytes(b"\xef\xbb\xbf" + first.stdout.encode())

    result = _run(tmp_path / "capture.pcap", "-o", tmp_path / "sae")

    assert result.returncode == 0, result.stderr
    assert "0 new in" in result.stderr
    assert len((tmp_path / "sae.hc49800").read_text().splitlines()) == 1


def test_the_outfile_is_appended_to_without_duplicates_and_never_created_empty(tmp_path: Path):
    write_pcap(tmp_path / "mediatek.pcap", [(_beacon(b"test-ap"), 1.0), (_ap_commit(), 2.0)])
    write_pcap(tmp_path / "other.pcap", [(_beacon(b"test-ap", mediatek=False), 1.0), (_ap_commit(), 2.0)])
    outfile = tmp_path / "sae.hc49800"
    outfile.write_text("SAE*01*older-line")  # no newline at the end

    first = _run(tmp_path / "mediatek.pcap", "-o", tmp_path / "sae")
    second = _run(tmp_path / "mediatek.pcap", "-o", tmp_path / "sae")
    nothing = _run(tmp_path / "other.pcap", "-o", tmp_path / "empty")

    assert first.stdout == "" and second.stdout == ""
    older_line, new_line = outfile.read_text().splitlines()
    assert older_line == "SAE*01*older-line" and _cracks(new_line, PASSWORD)
    assert f"1 new in {outfile}" in first.stderr
    assert f"0 new in {outfile} (1 already there)" in second.stderr
    assert nothing.returncode == 0
    assert not (tmp_path / "empty.hc49800").exists() and not (tmp_path / "empty.hc51200").exists()


def test_a_file_named_on_the_command_line_that_is_not_a_capture_is_reported(tmp_path: Path):
    notes_path = tmp_path / "notes.txt"
    notes_path.write_text("not a capture")

    result = _run(notes_path)

    assert result.returncode == 0
    assert f"skipped {notes_path}: not a capture" in result.stderr


def test_a_missing_path_exits_1_before_reading_anything(tmp_path: Path):
    write_pcap(tmp_path / "capture.pcap", [(_beacon(b"test-ap"), 1.0), (_ap_commit(), 2.0)])
    missing_path = tmp_path / "missing.pcap"

    result = _run(tmp_path / "capture.pcap", missing_path)

    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == f"Not found:\n{missing_path}\n"


def test_an_outfile_in_a_missing_directory_exits_1_before_reading_anything(tmp_path: Path):
    write_pcap(tmp_path / "capture.pcap", [(_beacon(b"test-ap"), 1.0), (_ap_commit(), 2.0)])

    result = _run(tmp_path / "capture.pcap", "-o", tmp_path / "missing" / "sae")

    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == f"Output directory not found: {tmp_path / 'missing'}\n"


def test_an_outfile_that_is_a_directory_exits_1_before_reading_anything(tmp_path: Path):
    write_pcap(tmp_path / "capture.pcap", [(_beacon(b"test-ap"), 1.0), (_ap_commit(), 2.0)])
    (tmp_path / "sae.hc51200").mkdir()

    result = _run(tmp_path / "capture.pcap", "-o", tmp_path / "sae")

    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == f"Output file is a directory: {tmp_path / 'sae.hc51200'}\n"


def test_an_output_name_that_is_a_directory_exits_1_before_reading_anything(tmp_path: Path):
    write_pcap(tmp_path / "capture.pcap", [(_beacon(b"test-ap"), 1.0), (_ap_commit(), 2.0)])

    result = _run(tmp_path / "capture.pcap", "-o", tmp_path)

    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == f"Output name is a directory: {tmp_path}\n"


def test_a_hidden_ssid_leaves_the_essid_field_empty(tmp_path: Path):
    write_pcap(tmp_path / "capture.pcap", [(_beacon(b""), 1.0), (_ap_commit(), 2.0)])

    result = _run(tmp_path / "capture.pcap")

    assert result.returncode == 0, result.stderr
    [line] = result.stdout.splitlines()
    assert line.endswith(f"*{BSSID.hex()}*{STATION.hex()}*")


def test_an_h2e_commit_gives_an_sae02_line(tmp_path: Path):
    write_pcap(tmp_path / "capture.pcap", [(_beacon(b"test-ap"), 1.0), (_ap_h2e_commit(), 2.0)])

    result = _run(tmp_path / "capture.pcap")

    assert result.returncode == 0, result.stderr
    [line] = result.stdout.splitlines()
    assert line.startswith("SAE*02*") and line.endswith(f"*{BSSID.hex()}*{STATION.hex()}*{b'test-ap'.hex()}*")
    assert _cracks_h2e(line, PASSWORD)
    assert "SAE*02 (H2E): 1 line (-m 51200)" in result.stderr


def test_an_h2e_ap_with_a_hidden_ssid_is_skipped_and_counted(tmp_path: Path):
    write_pcap(tmp_path / "capture.pcap", [(_beacon(b""), 1.0), (_ap_h2e_commit(), 2.0)])

    result = _run(tmp_path / "capture.pcap")

    assert result.returncode == 0, result.stderr
    assert result.stdout == ""
    assert "1 hidden AP ignored" in result.stderr


def test_an_association_request_gives_the_ssid_of_a_hidden_h2e_ap(tmp_path: Path):
    write_pcap(tmp_path / "capture.pcap", [(_beacon(b""), 1.0), (_association_request(b"test-ap"), 2.0),
                                           (_ap_h2e_commit(), 3.0)])

    result = _run(tmp_path / "capture.pcap")

    assert result.returncode == 0, result.stderr
    [line] = result.stdout.splitlines()
    assert _cracks_h2e(line, PASSWORD)


def test_h2e_lines_are_one_per_password_identifier(tmp_path: Path):
    write_pcap(tmp_path / "capture.pcap", [(_beacon(b"test-ap"), 1.0), (_ap_h2e_commit(STATION), 2.0),
                                           (_ap_h2e_commit(OTHER_STATION, identifier=b"alice"), 3.0)])

    result = _run(tmp_path / "capture.pcap")

    assert result.returncode == 0, result.stderr
    lines = result.stdout.splitlines()
    assert sorted(line.rsplit("*", 1)[1] for line in lines) == ["", b"alice".hex()]
    assert all(_cracks_h2e(line, PASSWORD) for line in lines)


def test_an_h2e_commit_takes_the_ssid_of_its_own_capture_file(tmp_path: Path):
    write_pcap(tmp_path / "1-old.pcap", [(_beacon(b"old-name"), 1.0),
                                         (_ap_h2e_commit(ssid=b"old-name", password=b"old-password"), 2.0)])
    write_pcap(tmp_path / "2-new.pcap", [(_beacon(b"new-name"), 3.0),
                                         (_ap_h2e_commit(ssid=b"new-name", password=b"new-password"), 4.0)])

    result = _run(tmp_path)

    assert result.returncode == 0, result.stderr
    lines = {bytes.fromhex(line.split("*")[5]): line for line in result.stdout.splitlines()}
    assert _cracks_h2e(lines[b"old-name"], b"old-password")
    assert _cracks_h2e(lines[b"new-name"], b"new-password")


def test_hunting_and_pecking_and_h2e_commits_give_both_line_types(tmp_path: Path):
    write_pcap(tmp_path / "capture.pcap", [(_beacon(b"test-ap"), 1.0), (_ap_commit(STATION), 2.0),
                                           (_ap_h2e_commit(OTHER_STATION), 3.0)])

    result = _run(tmp_path / "capture.pcap")

    assert result.returncode == 0, result.stderr
    sae01, sae02 = result.stdout.splitlines()
    assert _cracks(sae01, PASSWORD) and _cracks_h2e(sae02, PASSWORD)
    assert "SAE*01 (H&P): 1 line" in result.stderr and "SAE*02 (H2E): 1 line" in result.stderr


@pytest.mark.parametrize("output_name", ["sae", "sae.hc49800", "sae.hc51200"])
def test_the_output_name_gets_one_file_per_line_type(tmp_path: Path, output_name: str):
    write_pcap(tmp_path / "capture.pcap", [(_beacon(b"test-ap"), 1.0), (_ap_commit(STATION), 2.0),
                                           (_ap_h2e_commit(OTHER_STATION), 3.0)])

    result = _run(tmp_path / "capture.pcap", "-o", tmp_path / output_name)

    assert result.returncode == 0, result.stderr
    assert result.stdout == ""
    assert (tmp_path / "sae.hc49800").read_text().startswith("SAE*01*")
    assert (tmp_path / "sae.hc51200").read_text().startswith("SAE*02*")


def test_a_beacon_in_a_later_file_still_counts(tmp_path: Path):
    write_pcap(tmp_path / "1-commit.pcap", [(_ap_commit(), 1.0)])
    write_pcap(tmp_path / "2-beacon.pcap", [(_beacon(b"test-ap"), 2.0)])

    result = _run(tmp_path)

    assert result.returncode == 0, result.stderr
    assert len(result.stdout.splitlines()) == 1
