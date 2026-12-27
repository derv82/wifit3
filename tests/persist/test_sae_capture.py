from pathlib import Path
from typing import Optional

import pytest

from wifit3.crack import sae
from wifit3.dot11.sae import SaeCommitStatus
from wifit3.models import HashMode
from wifit3.persist.config import Config
from wifit3.persist.sae_capture import (
    SAE_SUFFIX,
    SaeCapture,
    hc49800_line,
    hc51200_line,
    read_sae_capture,
    sae_hashline_path,
    save_sae_capture,
    write_sae_capture,
)

_BSSID = "02:00:00:00:00:01"
_CLIENT = "02:00:00:00:00:02"
_SCALAR = 0x1122334455667788991122334455667788991122334455667788991122334455
_ELEMENT_X = 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff
_ELEMENT_Y = 0xdeadbeef00000000000000000000000000000000000000000000000000000001


def _capture(ssid: Optional[str] = "example", ssid_bytes: Optional[bytes] = b"example",
             method: SaeCommitStatus = SaeCommitStatus.HASH_TO_ELEMENT,
             captured_at: int = 1765900000, scalar: int = _SCALAR,
             lfsr_state: Optional[int] = None, mask: Optional[int] = None,
             pwe_x: Optional[int] = None, pwe_y: Optional[int] = None) -> SaeCapture:
    return SaeCapture(bssid=_BSSID, ssid=ssid, ssid_bytes=ssid_bytes, client_mac=_CLIENT,
                      method=method, group=19, captured_at=captured_at,
                      scalar=scalar, element_x=_ELEMENT_X, element_y=_ELEMENT_Y,
                      lfsr_state=lfsr_state, mask=mask, pwe_x=pwe_x, pwe_y=pwe_y)


def test_sae_capture_round_trips_without_a_recovery_layer(tmp_path: Path):
    path = tmp_path / "commit.json"
    write_sae_capture(_capture(), path)
    assert read_sae_capture(path) == _capture()


def test_sae_capture_round_trips_a_recovered_pwe(tmp_path: Path):
    path = tmp_path / "commit.json"
    recovered = _capture(lfsr_state=0x1e1bb039, mask=_SCALAR, pwe_x=_ELEMENT_X, pwe_y=_ELEMENT_Y)
    write_sae_capture(recovered, path)
    assert read_sae_capture(path) == recovered


def test_hc49800_line_of_a_hunting_and_pecking_pwe():
    assert hc49800_line(_ELEMENT_X, bytes.fromhex("020000000001"), bytes.fromhex("020000000002"), b"example") == (
        "SAE*01*00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff"
        "*020000000001*020000000002*6578616d706c65")


def test_writing_a_hunting_and_pecking_commit_with_its_pwe_writes_its_hc49800(tmp_path: Path):
    path = tmp_path / f"example_02-00-00-00-00-01_1765900000{SAE_SUFFIX}"
    capture = _capture(method=SaeCommitStatus.HUNT_AND_PECK, pwe_x=_ELEMENT_X, pwe_y=_ELEMENT_Y)
    write_sae_capture(capture, path)
    write_sae_capture(capture, path)
    hashcat_path = tmp_path / "example_02-00-00-00-00-01_1765900000.hc49800"
    assert sae_hashline_path(path, HashMode.SAE_HNP) == hashcat_path
    assert hashcat_path.read_bytes() == (
        b"SAE*01*00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff"
        b"*020000000001*020000000002*6578616d706c65\n")


def test_writing_a_hash_to_element_commit_with_its_pwe_writes_its_hc51200(tmp_path: Path):
    path = tmp_path / f"example_02-00-00-00-00-01_1765900000{SAE_SUFFIX}"
    pt = sae.derive_pt(b"password", b"example")
    pwe_x, pwe_y = sae.derive_pwe_from_pt(pt, bytes.fromhex("020000000001"), bytes.fromhex("020000000002"))
    write_sae_capture(_capture(pwe_x=pwe_x, pwe_y=pwe_y), path)
    hashcat_path = tmp_path / "example_02-00-00-00-00-01_1765900000.hc51200"
    assert sorted(tmp_path.iterdir()) == sorted([path, hashcat_path])
    assert hashcat_path.read_bytes() == (
        f"SAE*02*{pt[0]:064x}*020000000001*020000000002*6578616d706c65*\n".encode())


@pytest.mark.parametrize("method, pwe", [
    (SaeCommitStatus.HUNT_AND_PECK, None),
    (SaeCommitStatus.HASH_TO_ELEMENT, None),
    (SaeCommitStatus.HASH_TO_ELEMENT_PUBLIC_KEY, _ELEMENT_X),
])
def test_a_commit_without_a_pwe_or_with_sae_pk_gets_no_hashcat_file(
        tmp_path: Path, method: SaeCommitStatus, pwe: Optional[int]):
    path = tmp_path / f"example{SAE_SUFFIX}"
    write_sae_capture(_capture(method=method, pwe_x=pwe, pwe_y=pwe), path)
    assert list(tmp_path.iterdir()) == [path]


def test_a_hidden_ssid_leaves_the_hc49800_essid_field_empty():
    line = hc49800_line(_ELEMENT_X, bytes.fromhex("020000000001"), bytes.fromhex("020000000002"), b"")
    assert line.endswith("*020000000001*020000000002*")


def test_hc51200_line_of_a_hash_to_element_pt():
    assert hc51200_line(_ELEMENT_X, bytes.fromhex("020000000001"), bytes.fromhex("020000000002"), b"example",
                        b"") == (
        "SAE*02*00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff"
        "*020000000001*020000000002*6578616d706c65*")


def test_hc51200_line_ends_with_the_password_identifier():
    line = hc51200_line(_ELEMENT_X, bytes.fromhex("020000000001"), bytes.fromhex("020000000002"), b"example",
                        b"alice")
    assert line.endswith("*6578616d706c65*616c696365")


def test_sae_capture_keeps_an_ssid_that_is_not_utf8(tmp_path: Path):
    path = tmp_path / "commit.json"
    write_sae_capture(_capture(ssid=None, ssid_bytes=b"\xff\xfe\x00example"), path)
    stored = read_sae_capture(path)
    assert stored is not None and stored.ssid is None
    assert stored.ssid_bytes == b"\xff\xfe\x00example"


def test_reading_a_malformed_sae_capture_is_none(tmp_path: Path):
    path = tmp_path / "commit.json"
    path.write_text("{not json", encoding="utf-8")
    assert read_sae_capture(path) is None


def test_reading_an_sae_capture_without_a_scalar_is_none(tmp_path: Path):
    path = tmp_path / "commit.json"
    path.write_text('{"bssid": "02:00:00:00:00:01", "status": 126}', encoding="utf-8")
    assert read_sae_capture(path) is None


def test_reading_a_missing_sae_capture_is_none(tmp_path: Path):
    assert read_sae_capture(tmp_path / "absent.json") is None


def test_saving_names_the_file_from_the_ssid_bssid_and_capture_time():
    result = save_sae_capture(_capture())
    assert result.was_new
    assert result.path.name == f"example_02-00-00-00-00-01_1765900000{SAE_SUFFIX}"
    assert read_sae_capture(result.path) == _capture()


def test_saving_the_same_scalar_twice_returns_the_first_file():
    first = save_sae_capture(_capture())
    again = save_sae_capture(_capture(captured_at=1765900999))
    assert not again.was_new
    assert again.path == first.path
    assert len(list(Path(Config.captures_dir).glob(f"*{SAE_SUFFIX}"))) == 1


def test_saving_a_different_scalar_writes_a_second_file():
    first = save_sae_capture(_capture())
    second = save_sae_capture(_capture(scalar=_SCALAR ^ 1, captured_at=1765900999))
    assert second.was_new
    assert second.path != first.path
    assert len(list(Path(Config.captures_dir).glob(f"*{SAE_SUFFIX}"))) == 2
