"""WPA passphrase tests: SSID variants, wordlist streaming."""
import hashlib
from pathlib import Path

import pytest

from wifit3.crack import passwords
from wifit3.crack.default_psks import default_psks
from wifit3.crack.passwords import expand_wordlists, read_passwords, ssid_variants
from wifit3.dot11.wpa import derive_pmk, is_valid_psk


def test_ssid_variants_start_with_the_cases_and_primary_suffixes():
    assert ssid_variants("HomeNet")[:12] == [
        "HomeNet123", "HomeNet1234", "HomeNet12345678", "HomeNet!",
        "homenet123", "homenet1234", "homenet12345678", "homenet!",
        "HOMENET123", "HOMENET1234", "HOMENET12345678", "HOMENET!",
    ]
    assert ssid_variants("lowercase")[:10] == [
        "lowercase", "LOWERCASE", "lowercase123", "lowercase1234", "lowercase12345678",
        "lowercase!", "LOWERCASE123", "LOWERCASE1234", "LOWERCASE12345678", "LOWERCASE!",
    ]


def test_ssid_variants_add_leetspeak_separators_and_common_suffixes():
    variants = ssid_variants("HomeNet")
    assert {"H0meNet1", "Hom3Net1", "H0m3N3t1", "HomeNet_123", "HomeNet-1234", "HomeNet@2026",
            "HomeNetpassword"} <= set(variants)
    assert len(variants) == len(set(variants))
    assert all(is_valid_psk(psk) for psk in variants)


def test_ssid_variants_pad_numbers_only_as_far_as_eight_bytes_needs():
    ducky = set(ssid_variants("ducky"))
    assert {"ducky012", "ducky001", "ducky1234"} <= ducky
    assert not {"ducky12", "ducky0012"} & ducky
    longname = set(ssid_variants("longname"))
    assert {"longname12", "longname9999"} <= longname and "longname012" not in longname
    assert len(ssid_variants("ab")) < 100


def test_all_ssid_variants_try_every_default_psk_before_any_ssid_variant():
    variants = passwords.all_ssid_variants([(b"HomeNet", "02:ab:cd:00:00:01"),
                                            (b"CafeWifi", "02:ab:cd:00:00:02")])
    defaults = default_psks("HomeNet", "02:ab:cd:00:00:01") + default_psks("CafeWifi", "02:ab:cd:00:00:02")
    assert variants[:len(defaults)] == defaults
    assert variants[len(defaults):] == list(dict.fromkeys(ssid_variants("HomeNet") + ssid_variants("CafeWifi")))


def test_read_passwords_strips_newlines_and_skips_invalid(tmp_path: Path):
    wordlist = tmp_path / "words.txt"
    wordlist.write_bytes(b"password1\r\nshort\nhashcat!\n\xff\xfevalidpass\n" + b"x" * 64 + b"\n")
    assert list(read_passwords(wordlist)) == ["password1", "hashcat!", "validpass"]


def test_ssid_passwords_tries_every_ssid_before_any_variant():
    assert passwords.ssid_passwords(["HomeNet1", "CafeWifi"])[:2] == ["HomeNet1", "CafeWifi"]
    assert "homenet1123" in passwords.ssid_passwords(["HomeNet1"])


def test_ssid_passwords_stops_at_the_cap():
    ssids = [f"network{i:05d}" for i in range(2000)]
    result = passwords.ssid_passwords(ssids)
    assert len(result) == passwords._MAX_SSID_PASSWORDS
    assert result == ssids[:passwords._MAX_SSID_PASSWORDS]


def test_eap_identity_passwords_are_tried_as_sent_without_variants():
    assert passwords.eap_identity_passwords(["3A94D2B4FC"]) == ["3A94D2B4FC"]


def test_an_email_identity_also_gives_the_part_before_the_at():
    assert passwords.eap_identity_passwords(["alice.smith@corp.example", "P@ssword1@corp.example"]) == [
        "alice.smith@corp.example", "alice.smith", "P@ssword1@corp.example", "P@ssword1"]


def test_eap_identity_passwords_skip_what_cannot_be_a_psk():
    assert passwords.eap_identity_passwords(["bob", "bob@corp.example", "x" * 64]) == ["bob@corp.example"]


# ----- wordlist expansion ---------------------------------------------------

def test_expand_wordlists_lists_the_files_inside_a_directory(tmp_path):
    directory = tmp_path / "dictionary folder"
    directory.mkdir()
    (directory / "second.txt").write_text("two\n")
    (directory / "first.txt").write_text("one\n")
    (directory / "nested").mkdir()

    assert expand_wordlists([str(directory)]) == [
        str((directory / "first.txt").resolve()), str((directory / "second.txt").resolve())]


def test_expand_wordlists_keeps_the_requested_order_of_files(tmp_path):
    second, first = tmp_path / "z.txt", tmp_path / "a.txt"
    second.write_text("two\n")
    first.write_text("one\n")

    assert expand_wordlists([str(second), str(first)]) == [str(second.resolve()),
                                                           str(first.resolve())]


def test_expand_wordlists_drops_what_does_not_exist(tmp_path):
    assert expand_wordlists([str(tmp_path / "missing.txt")]) == []


@pytest.mark.parametrize(("ssid_bytes", "password"), [
    pytest.param(b"Caf\xc3\xa9", "Caf\xe91234", id="utf-8"),
    pytest.param(b"Caf\xe9", "$HEX[436166e93132333435363738]", id="latin-1"),
    pytest.param(b"\xd6\xd0\xce\xc4", "$HEX[d6d0cec43132333435363738]", id="gbk"),
])
def test_all_ssid_variants_builds_passwords_from_the_ssid_bytes(ssid_bytes, password):
    variants = passwords.all_ssid_variants([(ssid_bytes, "02:ab:cd:00:00:01")])
    assert password in variants
    "".join(variants).encode("utf-8")                   # no lone surrogate reaches a wordlist or JSON


def test_derive_pmk_takes_a_hex_passphrase_as_its_bytes():
    psk = "$HEX[436166e93132333435363738]"
    assert is_valid_psk(psk)
    assert derive_pmk(psk, b"Caf\xe9") == hashlib.pbkdf2_hmac("sha1", b"Caf\xe912345678", b"Caf\xe9", 4096, 32)
