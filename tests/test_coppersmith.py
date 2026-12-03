"""Coppersmith: the stereotyped-message attack on unpadded RSA."""

from __future__ import annotations

import random

from encryption_attack_review.coppersmith import (
    coppersmith_univariate,
    lll_reduce,
    partial_key_exposure,
    partial_plaintext_attack,
    stereotyped_message,
    stereotyped_message_attack,
)
from encryption_attack_review.rsa import generate_small_e_keypair


def test_lll_preserves_the_lattice() -> None:
    rng = random.Random(1)
    basis = [[rng.randrange(1, 60) for _ in range(5)] for _ in range(5)]

    def det(matrix: list[list[int]]) -> int:
        from fractions import Fraction

        n = len(matrix)
        values = [[Fraction(x) for x in row] for row in matrix]
        result = Fraction(1)
        for col in range(n):
            pivot = next((r for r in range(col, n) if values[r][col] != 0), None)
            assert pivot is not None
            if pivot != col:
                values[col], values[pivot] = values[pivot], values[col]
                result = -result
            result *= values[col][col]
            for row in range(col + 1, n):
                factor = values[row][col] / values[col][col]
                values[row] = [values[row][c] - factor * values[col][c] for c in range(n)]
        return int(result)

    gram = lambda m: [[sum(a * b for a, b in zip(m[i], m[j])) for j in range(len(m))] for i in range(len(m))]
    assert det(gram(basis)) == det(gram(lll_reduce(basis)))


def test_stereotyped_message_roundtrip() -> None:
    assert stereotyped_message(b"AB", 0x0102, 2) == int.from_bytes(b"AB\x01\x02", "big")


def test_recovers_small_unknown_suffix() -> None:
    rng = random.Random(2026)
    key = generate_small_e_keypair(1024, rng, e=3)
    prefix = b"FLAG{"
    secret = rng.getrandbits(64)
    message = prefix + secret.to_bytes(8, "big")
    ciphertext = pow(int.from_bytes(message, "big"), 3, key.n)

    root, result = stereotyped_message_attack(key.n, 3, ciphertext, prefix, 8)
    assert root == secret
    assert result.lattice_dimension > 0


def test_wrong_prefix_does_not_produce_the_secret() -> None:
    rng = random.Random(7)
    key = generate_small_e_keypair(512, rng, e=3)
    secret = rng.getrandbits(32)
    message = b"FLAG{" + secret.to_bytes(4, "big")
    ciphertext = pow(int.from_bytes(message, "big"), 3, key.n)

    root, _ = stereotyped_message_attack(key.n, 3, ciphertext, b"XXXX{", 4)
    assert root != secret


def test_partial_key_exposure_recovers_a_factor() -> None:
    from encryption_attack_review.rsa import generate_keypair

    rng = random.Random(4)
    key = generate_keypair(512, rng)
    prime = max(key.p, key.q)
    unknown = 80
    recovered, result = partial_key_exposure(key.n, prime >> unknown, unknown)
    assert recovered == prime
    assert result.lattice_dimension > 0


def test_partial_plaintext_recovers_the_message() -> None:
    """Knowing the low bits of m is enough once k > n*(1-1/e)."""
    from encryption_attack_review.rsa import generate_keypair

    rng = random.Random(5)
    key = generate_keypair(256, rng)
    message = rng.randrange(2, key.n - 1)
    known_bits = 210  # > 256*(2/3) = 170.7
    recovered, result = partial_plaintext_attack(
        key.n, 3, pow(message, 3, key.n), message & ((1 << known_bits) - 1), known_bits
    )
    assert recovered == message
    assert result is not None and result.lattice_dimension > 0


def test_coppersmith_needs_a_monic_polynomial() -> None:
    try:
        coppersmith_univariate([1, 2], 101, 10)
    except ValueError:
        pass
    else:  # pragma: no cover
        raise AssertionError("expected ValueError for a non-monic polynomial")
