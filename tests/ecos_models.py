"""The (nonce, E-S1, E-S2) a vulnerable eCos enrollee derives from a seed, per rand() variant."""
from wifit3.crack import prng


def ecos_simple_model(seed: int) -> tuple[bytes, bytes, bytes]:
    nonce_head = bytes([seed >> 25])        # the seed's top 7 bits leak
    nonce_tail, state = prng._ecos_low_bytes(seed, 15)
    e_s1, state = prng._ecos_low_bytes(state, 16)
    e_s2, _ = prng._ecos_low_bytes(state, 16)
    return nonce_head + nonce_tail, e_s1, e_s2


def ecos_simplest_model(seed: int) -> tuple[bytes, bytes, bytes]:
    stream, _ = prng._ecos_stream(prng._ecos_simplest_advance, seed, 48)
    return stream[:16], stream[16:32], stream[32:]


def ecos_knuth_model(seed: int) -> tuple[bytes, bytes, bytes]:
    stream, _ = prng._ecos_stream(prng._ecos_knuth_advance, seed, 48)
    return stream[:16], stream[16:32], stream[32:]
