from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from wifit3.crack.hc22000_format import read_hc22000
from wifit3.crack.wpa_psk import pmkid, psk_matches
from wifit3.dot11.eapol import LLC_SNAP_EAPOL, data_header, eapol_key, set_mic
from wifit3.dot11.wpa import KCK_LEN, derive_pmk, derive_ptk, eapol_mic
from wifit3.persist.capture_import import CaptureImport
from wifit3.persist.config import Config
from wifit3.persist.meta import meta_path, read_meta
from wifit3.persist.pcap.handshakes import HandshakePcaps, read_access_points, read_handshakes
from wifit3.persist.pcap.reader import read_pcap
from wifit3.persist.pcap.writer import write_pcap
from wifit3.persist.save import save_handshake
from wifit3.persist.vault import Vault
from tests.persist.test_pcap_handshakes import _AA, _BSSID, _PMK, _PSK, _RSN_IE_PSK, _SPA, _SSID, _beacon, _m1_m2

PMKID = f"WPA*01*{'33' * 16}*aabbccddeeff*112233445566*5465737431***"
OTHER_PMKID = f"WPA*01*{'44' * 16}*aabbccddeeff*112233445566*5465737431***"


@pytest.fixture
def selected_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(Config, "captures_dir", str(tmp_path / "captures"))
    (tmp_path / "old").mkdir()
    return tmp_path / "old"


def _imported(paths: list[Path]) -> CaptureImport:
    result = CaptureImport()
    result.add_paths(paths)
    return result


def test_a_directory_is_walked_recursively_and_other_file_types_are_skipped(selected_dir: Path):
    (selected_dir / "sub").mkdir()
    (selected_dir / "sub" / "a.HC22000").write_text(PMKID + "\n")
    (selected_dir / "b.meta").write_bytes(b"")
    (selected_dir / "c.jpg").write_bytes(b"")
    (selected_dir / "wordlist.txt").write_bytes(b"")
    result = _imported([selected_dir])
    assert (result.files, result.pmkids) == (2, 1)
    assert result.problems == [("old/b.meta", "unreadable .meta")]


def test_a_zip_is_read_with_its_subdirectories_and_a_zip_inside_it_is_skipped(selected_dir: Path):
    with zipfile.ZipFile(selected_dir / "export.zip", "w") as archive:
        archive.writestr("a.hc22000", PMKID + "\n")
        archive.writestr("sub/b.hc22000", OTHER_PMKID + "\n")
        archive.writestr("inner.zip", b"")
        archive.writestr("readme.md", b"")
    result = _imported([selected_dir / "export.zip"])
    assert (result.files, result.pmkids) == (2, 2)
    assert result.problems == [("export.zip/inner.zip", "zip inside zip, skipped")]


def test_a_corrupt_zip_is_a_problem(selected_dir: Path):
    (selected_dir / "broken.zip").write_bytes(b"not a zip")
    result = _imported([selected_dir / "broken.zip"])
    assert result.problems == [("broken.zip", "corrupt zip")]


def test_files_in_the_captures_directory_are_skipped(selected_dir: Path):
    captures_dir = Path(Config.captures_dir)
    captures_dir.mkdir()
    (captures_dir / "Test1_aa-bb-cc-dd-ee-ff.hc22000").write_text(PMKID + "\n")
    result = _imported([selected_dir.parent])
    assert (result.files, result.pmkids, result.problems) == (0, 0, [])


def test_an_import_counts_what_was_imported_and_what_the_vault_already_had(selected_dir: Path):
    (selected_dir / "a.hc22000").write_text(PMKID + "\n")
    (selected_dir / "b.hc22000").write_text(PMKID + "\n" + OTHER_PMKID + "\n")
    result = _imported([selected_dir])
    assert (result.files, result.handshakes, result.pmkids, result.duplicates, result.bssids) == (
        2, 0, 2, 1, {"aa:bb:cc:dd:ee:ff"})


def _handshake_pcaps() -> list[str]:
    return sorted(path.name for path in Path(Config.captures_dir).glob("*_handshake.pcap"))


def test_a_pcaps_4way_becomes_a_hashline_and_a_pcap_dated_by_its_frames(selected_dir: Path):
    write_pcap(selected_dir / "a.pcap", [(_beacon(), 999.0), *_m1_m2(1, 1000.0)])
    result = _imported([selected_dir / "a.pcap"])
    assert (result.handshakes, result.bssids, result.problems) == (1, {_BSSID}, [])
    assert _handshake_pcaps() == ["HomeNet_02-00-00-00-00-01_1000_handshake.pcap"]
    dates = read_meta(meta_path(_SSID, _BSSID))["hashlines"]
    assert [record["captured"] for record in dates.values()] == [[1000]]


def test_an_import_notes_whether_the_ap_accepted_a_pcaps_4way_but_not_an_hc22000s(selected_dir: Path):
    m4 = data_header(to_ds=True, bssid=_AA, client=_SPA) + LLC_SNAP_EAPOL + eapol_key(key_info=0x030a, key_len=0, replay=2, nonce=bytes(32))
    write_pcap(selected_dir / "a.pcap", [(_beacon(), 999.0), *_m1_m2(1, 1000.0), (m4, 1000.02), *_m1_m2(2, 1060.0)])
    _imported([selected_dir / "a.pcap"])
    hashlines = read_meta(meta_path(_SSID, _BSSID))["hashlines"]
    assert {record["captured"][0]: record["accepted"] for record in hashlines.values()} == {1000: True, 1060: False}

    [hc22000_path] = Path(Config.captures_dir).glob("*.hc22000")
    (selected_dir / "b.hc22000").write_text(hc22000_path.read_text().replace(_BSSID.replace(":", ""), "020000000002"))
    _imported([selected_dir / "b.hc22000"])
    hashlines = read_meta(meta_path(_SSID, "02:00:00:00:00:02"))["hashlines"]
    assert len(hashlines) == 2 and not any("accepted" in record for record in hashlines.values())


def test_a_pcaps_pmkid_becomes_a_hashline_dated_by_its_m1(selected_dir: Path):
    m1 = eapol_key(key_info=0x008a, key_len=16, replay=1, nonce=b"\xa0" * 32,
                   key_data=bytes.fromhex("dd14000fac04") + bytes(range(16)))
    m1_frame = data_header(to_ds=False, bssid=_AA, client=_SPA) + LLC_SNAP_EAPOL + m1
    write_pcap(selected_dir / "a.pcap", [(_beacon(), 999.0), (m1_frame, 1000.0)])
    result = _imported([selected_dir / "a.pcap"])
    assert (result.pmkids, result.bssids, result.problems) == (1, {_BSSID}, [])
    dates = read_meta(meta_path(_SSID, _BSSID))["hashlines"]
    assert [record["captured"] for record in dates.values()] == [[1000]]


def test_a_pcap_import_writes_no_pcap_when_save_pcap_is_off(selected_dir: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(Config, "save_pcap", False)
    write_pcap(selected_dir / "a.pcap", [(_beacon(), 999.0), *_m1_m2(1, 1000.0)])
    result = _imported([selected_dir / "a.pcap"])
    assert result.handshakes == 1
    assert _handshake_pcaps() == []


def test_cumulative_pcaps_write_each_4way_once(selected_dir: Path):
    first, second = _m1_m2(1, 1000.0), _m1_m2(2, 1060.0)
    write_pcap(selected_dir / "old.pcap", [(_beacon(), 999.0), *first])
    write_pcap(selected_dir / "new.pcap", [(_beacon(), 999.0), *first, *second])
    result = _imported([selected_dir])
    assert (result.handshakes, result.duplicates) == (2, 1)
    assert _handshake_pcaps() == ["HomeNet_02-00-00-00-00-01_1000_handshake.pcap",
                                  "HomeNet_02-00-00-00-00-01_1060_handshake.pcap"]


def test_reimporting_a_pcap_writes_no_second_pcap(selected_dir: Path):
    write_pcap(selected_dir / "a.pcap", [(_beacon(), 999.0), *_m1_m2(1, 1000.0)])
    _imported([selected_dir / "a.pcap"])
    result = _imported([selected_dir / "a.pcap"])
    assert (result.handshakes, result.duplicates) == (0, 1)
    assert len(_handshake_pcaps()) == 1


def _m1(anonce: bytes) -> bytes:
    return data_header(to_ds=False, bssid=_AA, client=_SPA) + LLC_SNAP_EAPOL + eapol_key(
        key_info=0x008a, key_len=16, replay=1, nonce=anonce)


def _m2(anonce: bytes, snonce: bytes = b"\x5b" * 32) -> bytes:
    """An M2 of the association that got ``anonce``."""
    m2 = eapol_key(key_info=0x010a, key_len=0, replay=1, nonce=snonce, key_data=_RSN_IE_PSK)
    mic = eapol_mic(derive_ptk(_PMK, _AA, _SPA, anonce, snonce, KCK_LEN), m2)
    return data_header(to_ds=True, bssid=_AA, client=_SPA) + LLC_SNAP_EAPOL + set_mic(m2, mic)


_ANONCES = [b"\xa0" * 31 + bytes([last]) for last in range(3)]


@pytest.mark.parametrize("earlier_anonce, m2_anonce, m2_delay_s", [
    pytest.param(_ANONCES[0], _ANONCES[2], 2.0, id="incremental, M2 of the next association 2 s later"),
    pytest.param(_ANONCES[0], _ANONCES[1], 0.005, id="incremental"),
    pytest.param(b"\x77" * 32, _ANONCES[1], 0.005, id="random"),
])
def test_importing_a_saved_pcap_gives_the_hashline_saved_during_capture(
        selected_dir: Path, monkeypatch: pytest.MonkeyPatch, earlier_anonce: bytes, m2_anonce: bytes,
        m2_delay_s: float):
    earlier_m1, m1, m2 = _m1(earlier_anonce), _m1(_ANONCES[1]), _m2(m2_anonce)
    [ap] = read_access_points("capture", [(_beacon(), 899.0), (earlier_m1, 900.0),
                                          (m1, 1000.0), (m2, 1000.0 + m2_delay_s)])
    [client_mac] = ap.handshakes
    saved_during_capture = read_hc22000(save_handshake(ap, client_mac).path)
    [pcap_path] = HandshakePcaps().save(ap, client_mac)
    assert [frame for frame, _ in read_pcap(pcap_path)] == [_beacon(), earlier_m1, m1, m2]
    assert [psk_matches(_PSK, line) for _, line in saved_during_capture] == [True]

    monkeypatch.setattr(Config, "captures_dir", str(selected_dir / "imported"))
    result = _imported([pcap_path])
    assert result.problems == []
    [imported_path] = Path(Config.captures_dir).glob("*.hc22000")
    assert read_hc22000(imported_path) == saved_during_capture


@pytest.mark.parametrize("earlier_m1_time, time_in_pcap", [(900.0, 900.0), (997.0, 990.0)])
def test_an_anonce_frame_is_never_within_pairing_range_of_the_4way(
        selected_dir: Path, earlier_m1_time: float, time_in_pcap: float):
    earlier_m1, earlier_m2 = _m1(_ANONCES[0]), _m2(_ANONCES[0])
    m1, m2 = _m1(_ANONCES[1]), _m2(_ANONCES[1], snonce=b"\x5c" * 32)
    [ap] = read_access_points("capture", [
        (_beacon(), 899.0), (earlier_m1, earlier_m1_time), (earlier_m2, earlier_m1_time + 0.005),
        (m1, 1000.0), (m2, 1000.005)])
    [client_mac] = ap.handshakes
    pcap_paths = HandshakePcaps().save(ap, client_mac)
    frames = [dict(read_pcap(path)) for path in pcap_paths]
    [saved] = [times for times in frames if m2 in times]
    assert (saved[_beacon()], saved[earlier_m1], saved[m1]) == (time_in_pcap, time_in_pcap, 1000.0)
    for paths in (pcap_paths, pcap_paths[::-1]):     # the earlier M1 is in both pcaps, with different times
        assert [h.messages_label for h in read_handshakes(_BSSID, None, paths)] == ["M1+M2", "M1+M2"]


def test_an_ap_with_no_ssid_and_a_pcap_with_nothing_crackable_are_problems(selected_dir: Path):
    hidden_beacon = _beacon().replace(b"\x00\x07HomeNet", b"\x00\x00")
    write_pcap(selected_dir / "hidden.pcap", [(hidden_beacon, 999.0), *_m1_m2(1, 1000.0)])
    write_pcap(selected_dir / "beacon.pcap", [(_beacon(), 999.0)])
    result = _imported([selected_dir])
    assert result.problems == [("old/beacon.pcap", "no handshakes or PMKIDs found"),
                               ("old/hidden.pcap", "SSID not found in beacon/probe/assoc frames")]


WEP_KEY_FILE = "HomeNet_aa-bb-cc-dd-ee-ff_1700000000_wep_key.txt"
WEP_KEY_TEXT = "SSID: HomeNet\nBSSID: aa:bb:cc:dd:ee:ff\nWEP key (hex):   6162636465\n"


def test_a_wep_key_file_is_copied_in_under_its_own_name_once(selected_dir: Path):
    (selected_dir / WEP_KEY_FILE).write_text(WEP_KEY_TEXT)
    result = _imported([selected_dir])
    assert (result.keys, result.bssids) == (1, {"aa:bb:cc:dd:ee:ff"})
    assert (Path(Config.captures_dir) / WEP_KEY_FILE).read_text() == WEP_KEY_TEXT
    result = _imported([selected_dir])
    assert (result.keys, result.duplicates) == (0, 1)


def test_a_psk_is_saved_only_for_an_ap_with_a_handshake_or_pmkid(selected_dir: Path):
    (selected_dir / "a.hc22000").write_text(PMKID + "\n")
    psk_text = "SSID: Test1\nBSSID: aa:bb:cc:dd:ee:ff\nPSK: rightpass\n"
    (selected_dir / "Test1_aa-bb-cc-dd-ee-ff_1700000000_wpa_psk.txt").write_text(psk_text)
    (selected_dir / "Other_11-22-33-44-55-66_1700000000_wpa_psk.txt").write_text(psk_text)
    result = _imported([selected_dir])
    vault = Vault()
    result.save_psks(vault)
    assert result.keys == 1
    assert [key.value for key in vault.ap_state("aa:bb:cc:dd:ee:ff").keys] == ["rightpass"]
    assert result.problems == [("old/Other_11-22-33-44-55-66_1700000000_wpa_psk.txt",
                                "no handshake or PMKID of this AP, PSK skipped")]


def test_a_wpa_sec_potfile_saves_each_psk_for_its_ap_and_skips_lines_with_extra_colons(selected_dir: Path):
    (selected_dir / "wpa-sec.founds.potfile").write_bytes(
        b"aabbccddeeff:112233445566:WPA2-WPA3-PMKID:password\n"
        b"aabbccddee01:112233445566:wifit3-gbk-\xc4\xe3:password\n"
        b"aabbccddee02:112233445566:wifit3:col:on:password\n"
        b"aabbccddee02:112233445566:wifit3:col:on:pass:word\n")
    result = _imported([selected_dir])
    vault = Vault()
    result.save_psks(vault)
    assert result.keys == 2
    assert [key.value for key in vault.ap_state("aa:bb:cc:dd:ee:ff").keys] == ["password"]
    assert vault.ap_state("aa:bb:cc:dd:ee:01").ssid_bytes == b"wifit3-gbk-\xc4\xe3"
    assert vault.ap_state("aa:bb:cc:dd:ee:02").keys == ()
    assert result.problems == [("old/wpa-sec.founds.potfile", "2 wpa-sec lines skipped: ESSID or PSK contains ':'")]


def _pmkid_hashline(psk: str, ssid: bytes, mac_ap: str) -> str:
    pmk = derive_pmk(psk, ssid)
    mac_sta = "112233445566"
    return f"WPA*01*{pmkid(pmk, bytes.fromhex(mac_ap), bytes.fromhex(mac_sta)).hex()}*{mac_ap}*{mac_sta}*{ssid.hex()}***"


def test_a_hashcat_potfile_saves_each_psk_for_the_aps_whose_hashline_its_pmk_matches(selected_dir: Path):
    (selected_dir / "a.hc22000").write_text(_pmkid_hashline("rightpass", b"Test1", "aabbccddeeff") + "\n"
                                            + _pmkid_hashline("pass:word", b"Test2", "aabbccddee01") + "\n")
    (selected_dir / "hashcat.potfile").write_text(
        f"{derive_pmk('rightpass', b'Test1').hex()}*{b'Test1'.hex()}:rightpass\n"
        f"{derive_pmk('pass:word', b'Test2').hex()}*{b'Test2'.hex()}:$HEX[{b'pass:word'.hex()}]\n"
        f"{derive_pmk('wrongpass', b'Test1').hex()}*{b'Test1'.hex()}:wrongpass\n"
        "not a potfile line\n")
    result = _imported([selected_dir])
    vault = Vault()
    result.save_psks(vault)
    assert result.keys == 2
    assert [key.value for key in vault.ap_state("aa:bb:cc:dd:ee:ff").keys] == ["rightpass"]
    assert [key.value for key in vault.ap_state("aa:bb:cc:dd:ee:01").keys] == ["pass:word"]
    assert result.problems == [("old/hashcat.potfile", "1 lines not hashcat 22000 or wpa-sec"),
                               ("old/hashcat.potfile", "1 hashcat lines match no hashline in the Vault")]


META_FILE = "Test1_aa-bb-cc-dd-ee-ff.meta"


def test_a_meta_is_merged_into_the_aps_meta_keeping_existing_values(selected_dir: Path):
    existing = {"bssid": "aa:bb:cc:dd:ee:ff", "ssid": "Test1", "hashlines": {"h1": {"captured": [1], "accepted": False}},
                "manual_captures": ["a.txt"], "exhausted": {"w": {"h1": 5}}}
    imported = {"bssid": "aa:bb:cc:dd:ee:ff", "ssid": "Other",
                "hashlines": {"h1": {"captured": [2], "accepted": True}, "h2": {"captured": [3], "accepted": False}},
                "manual_captures": ["b.txt"], "exhausted": {"w": {"h1": 9, "h2": 7}}, "unknown": 1}
    Path(Config.captures_dir).mkdir()
    (Path(Config.captures_dir) / META_FILE).write_text(json.dumps(existing))
    (selected_dir / META_FILE).write_text(json.dumps(imported))
    _imported([selected_dir])
    assert read_meta(Path(Config.captures_dir) / META_FILE) == {
        "bssid": "aa:bb:cc:dd:ee:ff", "ssid": "Test1",
        "hashlines": {"h1": {"captured": [1, 2], "accepted": True}, "h2": {"captured": [3], "accepted": False}},
        "manual_captures": ["a.txt", "b.txt"], "exhausted": {"w": {"h1": 5, "h2": 7}}}


def test_a_metas_nickname_goes_to_config_only_when_the_bssid_has_none(selected_dir: Path,
                                                                     monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(Config, "nicknames", {"11:22:33:44:55:66": "Kept"})
    (selected_dir / META_FILE).write_text(json.dumps({"bssid": "aa:bb:cc:dd:ee:ff", "nickname": "Lab"}))
    (selected_dir / "Other_11-22-33-44-55-66.meta").write_text(
        json.dumps({"bssid": "11:22:33:44:55:66", "nickname": "Replaced"}))
    result = _imported([selected_dir])
    assert result.nicknames == 1
    assert Config.nicknames == {"11:22:33:44:55:66": "Kept", "aa:bb:cc:dd:ee:ff": "Lab"}


def test_an_invalid_meta_and_a_meta_named_for_another_bssid_are_problems(selected_dir: Path):
    (selected_dir / "a.meta").write_text("{not json")
    (selected_dir / "b_11-22-33-44-55-66.meta").write_text(json.dumps({"bssid": "aa:bb:cc:dd:ee:ff"}))
    result = _imported([selected_dir])
    assert result.problems == [("old/a.meta", "unreadable .meta"),
                               ("old/b_11-22-33-44-55-66.meta", "not a wifit3 .meta")]
