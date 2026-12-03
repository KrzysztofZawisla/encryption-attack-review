"""Protocol-level RSA attacks: no factoring anywhere."""

from __future__ import annotations

import random

from encryption_attack_review.rsa import generate_keypair
from encryption_attack_review.rsa_protocol import common_modulus, franklin_reiter, hastad_broadcast


def test_hastad_broadcast() -> None:
    rng = random.Random(1)
    message = rng.getrandbits(100)
    keys = [generate_keypair(512, rng) for _ in range(3)]
    ciphertexts = [pow(message, 3, key.n) for key in keys]
    assert hastad_broadcast(ciphertexts, [key.n for key in keys], 3) == message


def test_hastad_returns_none_with_too_few_moduli() -> None:
    try:
        hastad_broadcast([1, 2], [3, 5], 3)
    except ValueError:
        pass
    else:  # pragma: no cover
        raise AssertionError("expected ValueError for too few moduli")


def test_common_modulus() -> None:
    rng = random.Random(2)
    key = generate_keypair(512, rng)
    message = rng.getrandbits(200)
    first = pow(message, 17, key.n)
    second = pow(message, 65537, key.n)
    assert common_modulus(first, 17, second, 65537, key.n) == message


def test_franklin_reiter() -> None:
    rng = random.Random(3)
    key = generate_keypair(512, rng)
    base = rng.getrandbits(150)
    alpha, beta = 7, 11
    linked = alpha * base + beta
    recovered = franklin_reiter(
        key.n, 3, pow(base, 3, key.n), pow(linked, 3, key.n), alpha, beta
    )
    assert recovered == base
