"""WPA passphrases: SSID variants, wordlist streaming."""
from collections.abc import Iterable, Iterator
from pathlib import Path

from wifit3.crack.default_psks import default_psks
from wifit3.dot11.wpa import is_valid_psk, psk_bytes

DEFAULT_PASSWORDS_PATH = Path(__file__).parent / "assets" / "default_passwords.txt"
SSID_VARIANTS_VERSION = 2

# ssid_passwords() fans each probed SSID out to 3 cases x (1 + len(_SSID_SUFFIXES)) = up to 15
# passwords, each one PBKDF2 (~2 ms on a Pi core), and caps the total.
_SSID_SUFFIXES = ("123", "1234", "12345678", "!")
_MAX_SSID_PASSWORDS = 1500
_COMMON_SSID_SUFFIXES = (
    "1", "12", "12345", "123456", "1234567", "0", "00", "000", "0000",
    "1111", "111111", "11111111", "66666666", "88888888", "password",
    "wifi", "admin", "home", "@", "#", "!!", "!123", "@123",
)
_RECENT_YEAR_SUFFIXES = ("2026", "2025", "2024")
_SEPARATORS = ("_", "-", "@")
_SEPARATOR_SUFFIXES = _SSID_SUFFIXES + ("123456",) + _RECENT_YEAR_SUFFIXES
_LEET_SUFFIXES = ("1",) + _SSID_SUFFIXES
_LEET_REPLACEMENTS = {"a": "4", "e": "3", "i": "1", "o": "0", "s": "5"}
_MAX_NUMBER_DIGITS = 4


def _leet_variants(value: str) -> list[str]:
    variants: dict[str, None] = {}
    replaced = list(value)
    for index, character in enumerate(value):
        replacement = _LEET_REPLACEMENTS.get(character.lower())
        if replacement is not None:
            variants[value[:index] + replacement + value[index + 1:]] = None
            replaced[index] = replacement
    combined = "".join(replaced)
    if combined != value:
        variants[combined] = None
    return list(variants)[:16]


def _with_number(base: str, number: int) -> str:
    """``base`` + ``number``, zero-padded only as far as 8 bytes needs, to at most 4 digits."""
    return base + str(number).zfill(min(8 - len(psk_bytes(base)), _MAX_NUMBER_DIGITS))


def ssid_variants(ssid: str) -> list[str]:
    """Passwords built from one SSID: its cases, suffixes, leetspeak and numbers 0-9999."""
    bases = list(dict.fromkeys((ssid, ssid.lower(), ssid.upper())))
    candidates: list[str] = list(bases)
    for base in bases:
        for suffix in _SSID_SUFFIXES:
            candidates.append(base + suffix)
    for base in bases:
        for leet_base in _leet_variants(base):
            candidates.append(leet_base)
            for suffix in _LEET_SUFFIXES:
                candidates.append(leet_base + suffix)
    for suffix in _SEPARATOR_SUFFIXES:
        for base in bases:
            for separator in _SEPARATORS:
                candidates.append(base + separator + suffix)
    for suffix in _COMMON_SSID_SUFFIXES + _RECENT_YEAR_SUFFIXES:
        for base in bases:
            candidates.append(base + suffix)
    for number in range(10_000):
        for base in bases:
            candidates.append(_with_number(base, number))
    return [psk for psk in dict.fromkeys(candidates) if is_valid_psk(psk)]


def all_ssid_variants(networks: Iterable[tuple[bytes, str]]) -> list[str]:
    """``default_psks`` of every (SSID bytes, BSSID), then their ``ssid_variants``, deduped; a password
    that is not UTF-8 as ``$HEX[...]``."""
    unique = [(ssid_bytes.decode("utf-8", errors="surrogateescape"), bssid)
              for ssid_bytes, bssid in dict.fromkeys(networks)]
    defaults = [psk for ssid, bssid in unique for psk in default_psks(ssid, bssid)]
    variants = [psk for ssid, _ in unique for psk in ssid_variants(ssid)]
    passwords: list[str] = []
    for psk in dict.fromkeys(defaults + variants):
        try:
            psk.encode("utf-8")
            passwords.append(psk)
        except UnicodeEncodeError:
            passwords.append(f"$HEX[{psk_bytes(psk).hex()}]")
    return passwords


def ssid_passwords(ssids: Iterable[str]) -> list[str]:
    """Every SSID as-is, then its cases and _SSID_SUFFIXES; deduped, stopping at
    _MAX_SSID_PASSWORDS."""
    unique = list(dict.fromkeys(ssids))
    candidates: list[str] = list(unique)
    for ssid in unique:
        bases = (ssid, ssid.lower(), ssid.upper())
        candidates.extend(bases)
        for base in bases:
            for suffix in _SSID_SUFFIXES:
                candidates.append(base + suffix)
    passwords: dict[str, None] = {}
    for psk in candidates:
        if len(passwords) == _MAX_SSID_PASSWORDS:
            break
        if is_valid_psk(psk):
            passwords[psk] = None
    return list(passwords)


def eap_identity_passwords(identities: Iterable[str]) -> list[str]:
    """Every EAP identity as sent, followed by the part before the ``@`` of an email address; no variants."""
    candidates: list[str] = []
    for identity in identities:
        candidates.append(identity)
        username, at, _domain = identity.rpartition("@")
        if at:
            candidates.append(username)
    return [psk for psk in dict.fromkeys(candidates) if is_valid_psk(psk)]


def read_passwords(path: Path) -> Iterator[str]:
    with path.open(encoding="utf-8", errors="ignore") as wordlist:
        for line in wordlist:
            psk = line.rstrip("\r\n")
            if is_valid_psk(psk):
                yield psk


def expand_wordlists(wordlist_paths: list[str]) -> list[str]:
    """The existing files among ``wordlist_paths``; a directory contributes the files inside it."""
    expanded: list[str] = []
    for raw in wordlist_paths:
        path = Path(raw).expanduser()
        if path.is_dir():
            children = sorted(child.resolve() for child in path.iterdir() if child.is_file())
            expanded.extend(str(child) for child in children)
        elif path.is_file():
            expanded.append(str(path.resolve()))
    return expanded
