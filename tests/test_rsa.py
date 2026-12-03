"""RSA keys, hybrid encryption, and each planted weakness."""

from __future__ import annotations

import math
import random

from encryption_attack_review.attacks import (
    fermat_attack,
    gcd_attack,
    pollard_pm1_attack,
    pollard_rho_attack,
    small_exponent_attack,
    wiener_attack,
)
from encryption_attack_review.rsa import (
    generate_fermat_keypair,
    generate_keypair,
    generate_shared_prime_pair,
    generate_small_e_keypair,
    generate_small_factor_keypair,
    generate_smooth_pm1_keypair,
    generate_wiener_keypair,
    hybrid_decrypt,
    hybrid_encrypt,
    private_key_from_factors,
)


def test_hybrid_roundtrip_oaep():
    key = generate_keypair(1024, random.Random(1))
    blob = hybrid_encrypt(key.public(), b"FLAG{oaep}")
    assert hybrid_decrypt(blob, key) == b"FLAG{oaep}"


def test_hybrid_roundtrip_raw():
    key = generate_keypair(1024, random.Random(2))
    blob = hybrid_encrypt(key.public(), b"FLAG{raw}", raw=True)
    assert hybrid_decrypt(blob, key) == b"FLAG{raw}"


def test_tiny_key_rejects_oaep():
    key = generate_keypair(256, random.Random(3))
    try:
        hybrid_encrypt(key.public(), b"x")
    except ValueError:
        pass
    else:  # pragma: no cover
        raise AssertionError("expected ValueError for undersized OAEP modulus")


def test_shared_prime_is_visible_in_gcd():
    a, b = generate_shared_prime_pair(512, random.Random(4))
    factor = gcd_attack(a.n, [b.n])
    assert factor in (a.p, a.q)


def test_fermat_keypair_is_weak():
    key = generate_fermat_keypair(512, random.Random(5))
    assert fermat_attack(key.n) == key.factors()


def test_wiener_keypair_is_weak():
    key = generate_wiener_keypair(512, random.Random(6))
    assert key.d < math.isqrt(math.isqrt(key.n)) // 3
    assert wiener_attack(key.n, key.e) == key.factors()


def test_smooth_keypair_falls_to_pm1():
    key = generate_smooth_pm1_keypair(512, random.Random(7), bound=10_000)
    assert pollard_pm1_attack(key.n, bounds=(10_000,)) == key.factors()


def test_small_factor_falls_to_rho():
    key = generate_small_factor_keypair(1024, random.Random(8), factor_bits=24)
    assert pollard_rho_attack(key.n) == key.factors()


def test_small_exponent_cube_root():
    key = generate_small_e_keypair(1024, random.Random(9), e=3)
    blob = hybrid_encrypt(key.public(), b"FLAG{cube}", raw=True)
    import base64

    ciphertext = int.from_bytes(base64.b64decode(blob["wrapped_key"]), "big")
    secret = small_exponent_attack(ciphertext, 3)
    assert secret is not None
    assert len(secret) == 32


def test_recovered_key_decrypts():
    key = generate_fermat_keypair(1024, random.Random(10))
    blob = hybrid_encrypt(key.public(), b"FLAG{recovered}")
    recovered = private_key_from_factors(*fermat_attack(key.n), e=key.e)
    assert hybrid_decrypt(blob, recovered) == b"FLAG{recovered}"
