"""SAE group 19 (NIST P-256) password element: H2E, hunting-and-pecking, and PWE recovered
from a captured commit element. Mirrors hostap src/common/sae.c; plain ints, not constant time.
"""
import hashlib
import hmac
from typing import Optional

from wifit3.dot11.sae import SaeCommit
from wifit3.dot11.wpa import kdf_sha256

P256_PRIME = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
A = P256_PRIME - 3
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
SSWU_Z = P256_PRIME - 10       # sswu_curve_param(), group 19: z = -10
P256_PRIME_LENGTH = 32
HASH_LENGTH = 32               # sae_ecc_prime_len_2_hash_len(32)
HUNTING_AND_PECKING_ITERATIONS = 40   # dragonfly_min_pwe_loop_iter(19); hostap runs on past it
                                      # until found, so a match is missed with probability 2^-40

Point = tuple[int, int]


def point_double(point: Optional[Point]) -> Optional[Point]:
    if point is None:
        return None
    x, y = point
    if y == 0:
        return None
    slope = (3 * x * x + A) * pow(2 * y, -1, P256_PRIME) % P256_PRIME
    doubled_x = (slope * slope - 2 * x) % P256_PRIME
    return doubled_x, (slope * (x - doubled_x) - y) % P256_PRIME


def point_add(left: Optional[Point], right: Optional[Point]) -> Optional[Point]:
    if left is None:
        return right
    if right is None:
        return left
    (left_x, left_y), (right_x, right_y) = left, right
    if left_x == right_x:
        if (left_y + right_y) % P256_PRIME == 0:
            return None
        return point_double(left)
    slope = (right_y - left_y) * pow(right_x - left_x, -1, P256_PRIME) % P256_PRIME
    sum_x = (slope * slope - left_x - right_x) % P256_PRIME
    return sum_x, (slope * (left_x - sum_x) - left_y) % P256_PRIME


def point_multiply(scalar: int, point: Optional[Point]) -> Optional[Point]:
    product: Optional[Point] = None
    addend = point
    while scalar:
        if scalar & 1:
            product = point_add(product, addend)
        addend = point_double(addend)
        scalar >>= 1
    return product


def point_negate(point: Point) -> Point:
    x, y = point
    return x, (-y) % P256_PRIME


def curve_y_squared(x: int) -> int:
    return (x * x * x + A * x + B) % P256_PRIME


def square_root(value: int) -> int:
    """P256_PRIME is 3 mod 4, so sqrt(v) = v^((p+1)/4): hostap dragonfly_sqrt()."""
    return pow(value, (P256_PRIME + 1) // 4, P256_PRIME)


def is_quadratic_residue(value: int) -> bool:
    """Legendre symbol v^((p-1)/2) in {0, 1}: the qr test in hostap sswu()."""
    return pow(value, (P256_PRIME - 1) // 2, P256_PRIME) in (0, 1)


def hkdf_extract(salt: bytes, data: bytes) -> bytes:
    return hmac.new(salt, data, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF-Expand(SHA256): hostap hmac_sha256_kdf() with a NULL label."""
    block = b""
    output = b""
    counter = 1
    while len(output) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        output += block
        counter += 1
    return output[:length]


def sswu(u: int) -> Point:
    """Simplified Shallue-van de Woestijne-Ulas map for group 19: hostap sswu()."""
    u_squared = u * u % P256_PRIME
    z_u_squared = SSWU_Z * u_squared % P256_PRIME
    m = (z_u_squared + z_u_squared * z_u_squared) % P256_PRIME
    if m == 0:
        x1 = B * pow(SSWU_Z * A % P256_PRIME, -1, P256_PRIME) % P256_PRIME
    else:
        t = pow(m, P256_PRIME - 2, P256_PRIME)
        x1 = (P256_PRIME - B) * pow(A, -1, P256_PRIME) % P256_PRIME * (1 + t) % P256_PRIME
    x2 = z_u_squared * x1 % P256_PRIME
    gx1 = curve_y_squared(x1)
    if is_quadratic_residue(gx1):
        x, v = x1, gx1
    else:
        x, v = x2, curve_y_squared(x2)
    y = square_root(v)
    if u & 1 != y & 1:
        y = P256_PRIME - y
    return x, y


def derive_pt(password: bytes, ssid: bytes) -> Optional[Point]:
    """PT = SSWU(u1) + SSWU(u2) over an SSID-salted password seed, without a password
    identifier: hostap sae_derive_pt_ecc() plus sae_pwd_seed()."""
    pwd_seed = hkdf_extract(ssid, password)
    value_length = P256_PRIME_LENGTH + (P256_PRIME_LENGTH + 1) // 2
    u1 = int.from_bytes(hkdf_expand(pwd_seed, b"SAE Hash to Element u1 P1", value_length), "big")
    u2 = int.from_bytes(hkdf_expand(pwd_seed, b"SAE Hash to Element u2 P2", value_length), "big")
    return point_add(sswu(u1 % P256_PRIME), sswu(u2 % P256_PRIME))


def h2e_val(mac_a: bytes, mac_b: bytes) -> int:
    """val = H(0^32, MAX(MAC) || MIN(MAC)) mod (q - 1) + 1:
    hostap sae_derive_pwe_from_pt_ecc() plus sae_max_min_addr()."""
    high, low = (mac_a, mac_b) if mac_a > mac_b else (mac_b, mac_a)
    return (int.from_bytes(hkdf_extract(bytes(HASH_LENGTH), high + low), "big")
            % (P256_ORDER - 1) + 1)


def derive_pwe_from_pt(pt: Optional[Point], mac_a: bytes, mac_b: bytes) -> Optional[Point]:
    return point_multiply(h2e_val(mac_a, mac_b), pt)


def pt_from_pwe(pwe: Point, mac_a: bytes, mac_b: bytes) -> Optional[Point]:
    """PT = val^-1 * PWE: the per-SSID crack target, computed once per capture."""
    return point_multiply(pow(h2e_val(mac_a, mac_b), -1, P256_ORDER), pwe)


def derive_pwe_hunting_and_pecking(password: bytes, mac_a: bytes,
                                   mac_b: bytes) -> Optional[Point]:
    """PWE for a status-0 commit, stopping at the first counter whose pwd-value is a valid x:
    hostap sae_derive_pwe_ecc() plus sae_test_pwd_seed_ecc()."""
    high, low = (mac_a, mac_b) if mac_a > mac_b else (mac_b, mac_a)
    prime_bytes = P256_PRIME.to_bytes(P256_PRIME_LENGTH, "big")
    for counter in range(1, 201):
        pwd_seed = hmac.new(high + low, password + bytes([counter]), hashlib.sha256).digest()
        # pwd-value = KDF-256(pwd-seed, "SAE Hunting and Pecking", p): sha256_prf_bits()
        pwd_value = hmac.new(pwd_seed,
                             (1).to_bytes(2, "little") + b"SAE Hunting and Pecking"
                             + prime_bytes + (P256_PRIME_LENGTH * 8).to_bytes(2, "little"),
                             hashlib.sha256).digest()
        x = int.from_bytes(pwd_value, "big")
        if x >= P256_PRIME:
            continue
        y_squared = curve_y_squared(x)
        if not is_quadratic_residue(y_squared):
            continue
        y = square_root(y_squared)
        if y & 1 != pwd_seed[-1] & 1:
            y = P256_PRIME - y
        return x, y
    return None


def derive_kck(pwe: Point, rand: int, our_commit: SaeCommit, ap_commit: SaeCommit) -> Optional[bytes]:
    """The key of both Confirms: hostap sae_derive_k_ecc() plus sae_derive_keys().
    None when the shared point is infinity."""
    ap_element = (ap_commit.element_x, ap_commit.element_y)
    shared = point_multiply(rand, point_add(point_multiply(ap_commit.scalar, pwe), ap_element))
    if shared is None:
        return None
    keyseed = hkdf_extract(bytes(HASH_LENGTH), shared[0].to_bytes(P256_PRIME_LENGTH, "big"))
    context = ((our_commit.scalar + ap_commit.scalar) % P256_ORDER).to_bytes(P256_PRIME_LENGTH, "big")
    return kdf_sha256(keyseed, b"SAE KCK and PMK", context, 512)[:HASH_LENGTH]


def derive_confirm(kck: bytes, send_confirm: int, sender: SaeCommit, receiver: SaeCommit) -> bytes:
    """The Confirm that ``sender`` sends: hostap sae_cn_confirm()."""
    data = send_confirm.to_bytes(2, "little")
    for commit in (sender, receiver):
        for value in (commit.scalar, commit.element_x, commit.element_y):
            data += value.to_bytes(P256_PRIME_LENGTH, "big")
    return hmac.new(kck, data, hashlib.sha256).digest()


def pwe_from_commit(mask: int, element: Point) -> Optional[Point]:
    """COMMIT-ELEMENT = inverse(mask * PWE) in hostap sae_derive_commit_element_ecc(),
    so PWE = -(mask^-1 * COMMIT-ELEMENT)."""
    return point_multiply(pow(mask, -1, P256_ORDER), point_negate(element))


def hunting_and_pecking_matches_x(password: bytes, mac_a: bytes, mac_b: bytes,
                                  pwe_x: int) -> bool:
    """True when a counter in 1..40 maps ``password`` to ``pwe_x``: the status-0 dictionary
    check, with no Legendre and no square root since equality on 256 bits settles it."""
    high, low = (mac_a, mac_b) if mac_a > mac_b else (mac_b, mac_a)
    mac_pair = high + low
    pwd_value_input = ((1).to_bytes(2, "little") + b"SAE Hunting and Pecking"
                       + P256_PRIME.to_bytes(P256_PRIME_LENGTH, "big")
                       + (P256_PRIME_LENGTH * 8).to_bytes(2, "little"))
    target = pwe_x.to_bytes(P256_PRIME_LENGTH, "big")
    for counter in range(1, HUNTING_AND_PECKING_ITERATIONS + 1):
        pwd_seed = hmac.new(mac_pair, password + bytes([counter]), hashlib.sha256).digest()
        if hmac.new(pwd_seed, pwd_value_input, hashlib.sha256).digest() == target:
            return True
    return False
