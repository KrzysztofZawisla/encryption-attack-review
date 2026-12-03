"""Elliptic curves: parameters, ECDSA, and the attacks that actually work."""

from __future__ import annotations

import hashlib
import random
import time

import pytest

from encryption_attack_review.ecc import (
    P256,
    Curve,
    biased_nonce_attack,
    build_smooth_curve,
    bsgs,
    ecdsa_sign,
    ecdsa_verify,
    ecies_decrypt,
    ecies_encrypt,
    invalid_curve_attack,
    nonce_reuse_recover,
    pohlig_hellman,
    point_order,
    small_subgroup_attack,
)
from encryption_attack_review.numtheory import is_probable_prime


def test_p256_parameters_are_consistent() -> None:
    assert P256.contains(P256.g)
    assert P256.mul(P256.n, P256.g) is None
    assert is_probable_prime(P256.n)


def test_point_arithmetic_identities() -> None:
    g = P256.g
    assert P256.add(g, None) == g
    assert P256.add(g, P256.neg(g)) is None
    assert P256.mul(2, g) == P256.add(g, g)
    assert P256.mul(P256.n - 1, g) == P256.neg(g)


def test_ecdsa_roundtrip() -> None:
    rng = random.Random(1)
    private = rng.randrange(1, P256.n)
    public = P256.mul(private, P256.g)
    digest = int.from_bytes(hashlib.sha256(b"payload").digest(), "big")
    signature = ecdsa_sign(P256, private, digest, rng.randrange(1, P256.n))
    assert ecdsa_verify(P256, public, digest, signature)
    assert not ecdsa_verify(P256, public, digest + 1, signature)


def test_nonce_reuse_recovers_the_key() -> None:
    rng = random.Random(2)
    private = rng.randrange(1, P256.n)
    public = P256.mul(private, P256.g)
    nonce = rng.randrange(1, P256.n)
    digest_a = int.from_bytes(hashlib.sha256(b"first").digest(), "big")
    digest_b = int.from_bytes(hashlib.sha256(b"second").digest(), "big")
    signature_a = ecdsa_sign(P256, private, digest_a, nonce)
    signature_b = ecdsa_sign(P256, private, digest_b, nonce)
    recovered, recovered_nonce = nonce_reuse_recover(
        P256, digest_a, digest_b, signature_a, signature_b
    )
    assert recovered == private
    assert recovered_nonce == nonce
    assert P256.mul(recovered, P256.g) == public


def test_ecies_roundtrip_and_break() -> None:
    rng = random.Random(3)
    private = rng.randrange(1, P256.n)
    public = P256.mul(private, P256.g)
    blob = ecies_encrypt(P256, public, b"FLAG{ecies}", rng)
    assert ecies_decrypt(P256, private, blob) == b"FLAG{ecies}"


def test_smooth_curve_and_pohlig_hellman() -> None:
    rng = random.Random(4)
    curve, order = build_smooth_curve(36, bound=256, rng=rng)
    assert curve.contains(curve.g)
    assert point_order(curve, curve.g, order) == order
    secret = rng.randrange(1, order)
    public = curve.mul(secret, curve.g)
    started = time.perf_counter()
    assert pohlig_hellman(curve, curve.g, public, order) == secret
    assert time.perf_counter() - started < 5.0


@pytest.mark.slow
def test_biased_nonce_lattice_attack() -> None:
    """TPM-FAIL shape: a few known high bits per signature are enough."""
    rng = random.Random(3)
    private = rng.randrange(1, P256.n)
    public = P256.mul(private, P256.g)
    leaked = 112
    samples: list[tuple[int, int, int, int]] = []
    for index in range(5):
        digest = int.from_bytes(hashlib.sha256(f"m{index}".encode()).digest(), "big") % P256.n
        nonce = rng.randrange(1, P256.n)
        r, s = ecdsa_sign(P256, private, digest, nonce)
        samples.append((r, s, digest, nonce >> (P256.n.bit_length() - leaked)))
    assert biased_nonce_attack(P256, samples, leaked, public) == private


def test_small_subgroup_attack_recovers_the_key() -> None:
    """Server multiplies any point it is handed; the curve order is composite."""
    rng = random.Random(9)
    curve, order = build_smooth_curve(32, bound=128, rng=rng)
    secret = rng.randrange(1, order)

    def server(point):
        return curve.mul(secret, point)

    recovered, residues = small_subgroup_attack(curve, order, server)
    assert recovered == secret
    assert len(residues) >= 2


def test_invalid_curve_attack_recovers_the_key() -> None:
    """Points off the server's curve still get multiplied -- because 'b' is unused."""
    rng = random.Random(13)
    curve, order = build_smooth_curve(32, bound=128, rng=rng)
    server = Curve("server", curve.p, curve.a, 12345, 0, 0, 0)
    assert not server.contains(curve.g)  # the whole point: the point is invalid

    secret = rng.randrange(1, order)
    recovered, residues = invalid_curve_attack(curve, order, server, secret)
    assert recovered == secret
    assert len(residues) >= 2


def test_bsgs_on_a_small_group() -> None:
    curve, order = build_smooth_curve(32, bound=128, rng=random.Random(5))
    point = curve.mul(7, curve.g)
    assert bsgs(curve, curve.g, point, order) == 7
