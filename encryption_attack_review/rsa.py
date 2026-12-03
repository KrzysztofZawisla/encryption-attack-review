"""RSA keys, including deliberately weak ones, plus hybrid encryption.

The ``generate_*`` functions are the point of the repository: each one plants a
single, well-documented key-generation flaw, so the corresponding classical
attack has something real to find.  Nothing here attacks RSA the primitive --
every broken key is broken because of how it was built.
"""

from __future__ import annotations

import base64
import math
import random
import secrets
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .numtheory import (
    is_probable_prime,
    modinv,
    next_prime,
    primes_upto,
    random_prime,
)

__all__ = [
    "DEFAULT_E",
    "PrivateKey",
    "PublicKey",
    "generate_fermat_keypair",
    "generate_keypair",
    "generate_shared_prime_pair",
    "generate_small_e_keypair",
    "generate_small_factor_keypair",
    "generate_smooth_pm1_keypair",
    "generate_wiener_keypair",
    "hybrid_decrypt",
    "hybrid_encrypt",
    "private_key_from_factors",
    "decrypt_with_dek",
]

DEFAULT_E = 65537
_DEK_BYTES = 32
_NONCE_BYTES = 12
_OAEP = asym_padding.OAEP(
    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


# --------------------------------------------------------------------------- #
# Key objects
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class PublicKey:
    n: int
    e: int = DEFAULT_E

    @property
    def size_bits(self) -> int:
        return self.n.bit_length()

    def to_dict(self) -> dict[str, Any]:
        return {"n": hex(self.n), "e": self.e}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PublicKey":
        return cls(n=int(data["n"], 16), e=int(data["e"]))


@dataclass(frozen=True)
class PrivateKey:
    """A semiprime RSA key, stored as its two factors plus the public exponent."""

    p: int
    q: int
    e: int = DEFAULT_E

    @property
    def n(self) -> int:
        return self.p * self.q

    @property
    def phi(self) -> int:
        return (self.p - 1) * (self.q - 1)

    @property
    def d(self) -> int:
        return modinv(self.e, self.phi)

    @property
    def size_bits(self) -> int:
        return self.n.bit_length()

    def public(self) -> PublicKey:
        return PublicKey(self.n, self.e)

    def factors(self) -> tuple[int, int]:
        return (min(self.p, self.q), max(self.p, self.q))


def private_key_from_factors(p: int, q: int, e: int = DEFAULT_E) -> PrivateKey:
    """Build a :class:`PrivateKey` from recovered factors."""
    if p * q <= 1:
        raise ValueError("degenerate factors")
    return PrivateKey(p=p, q=q, e=e)


# --------------------------------------------------------------------------- #
# Weak key generation
# --------------------------------------------------------------------------- #

def _rng(rng: random.Random | None) -> random.Random:
    return rng if rng is not None else random.SystemRandom()  # type: ignore[return-value]


def _coprime_to_e(p: int, q: int, e: int) -> bool:
    return math.gcd(e, (p - 1) * (q - 1)) == 1


def generate_keypair(
    bits: int = 2048,
    rng: random.Random | None = None,
    e: int = DEFAULT_E,
) -> PrivateKey:
    """A well-formed RSA key: random primes, no known structural weakness."""
    rng = _rng(rng)
    while True:
        p = random_prime(bits // 2, rng)
        q = random_prime(bits - bits // 2, rng)
        if p == q:
            continue
        if not _coprime_to_e(p, q, e):
            continue
        return PrivateKey(p=p, q=q, e=e)


def generate_shared_prime_pair(
    bits: int = 2048,
    rng: random.Random | None = None,
    e: int = DEFAULT_E,
) -> tuple[PrivateKey, PrivateKey]:
    """Two key pairs that accidentally share a prime -- the classic RNG failure.

    ``gcd(n1, n2)`` recovers ``p`` instantly, at any key size.  This is exactly
    the flaw behind the 2012 "Mining Your Ps and Qs" scan, which factored tens
    of thousands of live TLS and SSH keys.
    """
    rng = _rng(rng)
    while True:
        p = random_prime(bits // 2, rng)
        q1 = random_prime(bits // 2, rng)
        q2 = random_prime(bits // 2, rng)
        if len({p, q1, q2}) != 3:
            continue
        if not (_coprime_to_e(p, q1, e) and _coprime_to_e(p, q2, e)):
            continue
        return PrivateKey(p=p, q=q1, e=e), PrivateKey(p=p, q=q2, e=e)


def generate_fermat_keypair(
    bits: int = 1024,
    rng: random.Random | None = None,
    delta_bits: int = 24,
    e: int = DEFAULT_E,
) -> PrivateKey:
    """``q`` is the next prime after ``p + delta``: Fermat's method converges fast.

    The gap stays invisible from the public key -- ``n`` looks perfectly random
    -- but ``(p+q)/2`` is within ``delta**2 / (8*sqrt(n))`` of ``sqrt(n)``.
    """
    rng = _rng(rng)
    while True:
        p = random_prime(bits // 2, rng)
        delta = rng.randrange(1, 1 << delta_bits) | 1
        q = next_prime(p + delta)
        if q == p or not _coprime_to_e(p, q, e):
            continue
        return PrivateKey(p=p, q=q, e=e)


def generate_wiener_keypair(
    bits: int = 2048,
    rng: random.Random | None = None,
) -> PrivateKey:
    """Small private exponent (``d < n**0.25 / 3``), breakable by continued fractions.

    ``e`` is then derived from ``d`` and the totient, which is how a careless
    implementation might "optimise" decryption.
    """
    rng = _rng(rng)
    p = random_prime(bits // 2, rng)
    q = random_prime(bits // 2, rng)
    phi = (p - 1) * (q - 1)
    d_bits = max(16, bits // 4 - 8)
    while True:
        d = rng.getrandbits(d_bits) | 1 | (1 << (d_bits - 1))
        if d <= 1 or math.gcd(d, phi) != 1:
            continue
        e = modinv(d, phi)
        if 1 < e < phi:
            return PrivateKey(p=p, q=q, e=e)


def _smooth_prime(
    bits: int,
    bound: int,
    rng: random.Random,
    max_attempts: int = 200_000,
) -> int:
    """A prime ``p`` of ``bits`` bits whose ``p - 1`` is ``bound``-smooth.

    The product is kept *squarefree*: Pollard's ``p-1`` only supplies each small
    prime up to ``floor(log_p bound)``, so a repeated large factor in ``p-1``
    would silently make the attack fail.
    """
    pool = primes_upto(bound)
    if not pool:
        raise ValueError("bound too small")
    # p = product + 1 keeps the bit length of `product`, so aim at `bits`.
    target = bits
    for _ in range(max_attempts):
        product = 1
        used: set[int] = set()
        while product.bit_length() < target:
            prime = rng.choice(pool)
            if prime in used:
                continue
            used.add(prime)
            product *= prime
        if product.bit_length() != target:
            continue
        candidate = product + 1
        if candidate.bit_length() == bits and is_probable_prime(candidate, rounds=16, rng=rng):
            return candidate
    raise RuntimeError(f"could not find a {bits}-bit {bound}-smooth prime")


def generate_smooth_pm1_keypair(
    bits: int = 1024,
    rng: random.Random | None = None,
    bound: int = 50_000,
    e: int = DEFAULT_E,
) -> PrivateKey:
    """One prime has a fully smooth ``p - 1``: Pollard's ``p-1`` walks straight in."""
    rng = _rng(rng)
    while True:
        p = _smooth_prime(bits // 2, bound, rng)
        q = random_prime(bits - bits // 2, rng)
        if p == q or not _coprime_to_e(p, q, e):
            continue
        return PrivateKey(p=p, q=q, e=e)


def _safe_prime(bits: int, rng: random.Random) -> int:
    """A prime ``p`` with ``p = 2q + 1`` and ``q`` prime.

    ``p - 1`` is then ``2 * q``, which is *not* smooth -- that is exactly what
    makes rho, rather than Pollard ``p-1``, the right tool for this flaw.
    """
    while True:
        q = random_prime(bits - 1, rng)
        p = 2 * q + 1
        if p.bit_length() == bits and is_probable_prime(p, rounds=32, rng=rng):
            return p


def generate_small_factor_keypair(
    bits: int = 2048,
    rng: random.Random | None = None,
    factor_bits: int = 32,
    e: int = DEFAULT_E,
) -> PrivateKey:
    """A tiny prime factor smuggled into an otherwise 2048-bit modulus.

    A single bad ``getrandbits`` call in a key generator is enough to produce
    this; Pollard's rho then factors ``n`` in about a second.
    """
    rng = _rng(rng)
    p = _safe_prime(factor_bits, rng)
    q = random_prime(bits - factor_bits, rng)
    if not _coprime_to_e(p, q, e):
        return generate_small_factor_keypair(bits, rng, factor_bits, e)
    return PrivateKey(p=p, q=q, e=e)


def generate_small_e_keypair(
    bits: int = 2048,
    rng: random.Random | None = None,
    e: int = 3,
) -> PrivateKey:
    """Legitimate primes but ``e = 3``: only dangerous when used without padding."""
    rng = _rng(rng)
    while True:
        p = random_prime(bits // 2, rng)
        q = random_prime(bits - bits // 2, rng)
        if p == q or (p - 1) % e == 0 or (q - 1) % e == 0:
            continue
        return PrivateKey(p=p, q=q, e=e)


# --------------------------------------------------------------------------- #
# Hybrid encryption: RSA wraps an AES-256-GCM data key
# --------------------------------------------------------------------------- #

def _crypto_public(key: PublicKey) -> rsa.RSAPublicKey:
    return rsa.RSAPublicNumbers(key.e, key.n).public_key()


def _crypto_private(key: PrivateKey) -> rsa.RSAPrivateKey:
    p = max(key.p, key.q)
    q = min(key.p, key.q)
    d = modinv(key.e, (p - 1) * (q - 1))
    numbers = rsa.RSAPrivateNumbers(
        p=p,
        q=q,
        d=d,
        dmp1=d % (p - 1),
        dmq1=d % (q - 1),
        iqmp=modinv(q, p),
        public_numbers=rsa.RSAPublicNumbers(key.e, p * q),
    )
    return numbers.private_key()


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def decrypt_with_dek(blob: dict[str, Any], dek: bytes) -> bytes:
    """Decrypt the payload once the data key is known (used by the small-e attack)."""
    return AESGCM(dek).decrypt(_unb64(blob["nonce"]), _unb64(blob["ciphertext"]), None)


def hybrid_encrypt(key: PublicKey, message: bytes, *, raw: bool = False) -> dict[str, Any]:
    """Encrypt ``message`` under ``key``.

    ``raw=True`` skips RSA padding (textbook RSA).  That is a protocol bug, and
    it is what makes the small-exponent challenge recoverable with a cube root.
    """
    dek = secrets.token_bytes(_DEK_BYTES)
    nonce = secrets.token_bytes(_NONCE_BYTES)
    ciphertext = AESGCM(dek).encrypt(nonce, message, None)

    if raw:
        width = (key.n.bit_length() + 7) // 8
        wrapped = pow(int.from_bytes(dek, "big"), key.e, key.n).to_bytes(width, "big")
        wrapping = "RSA-RAW"
    else:
        if key.n.bit_length() < 800:
            raise ValueError(
                "modulus too small for RSA-OAEP-SHA256 "
                f"({key.n.bit_length()} bits; need >= 800) -- use raw=True for toy keys"
            )
        wrapped = _crypto_public(key).encrypt(dek, _OAEP)
        wrapping = "RSA-OAEP-SHA256"

    return {
        "version": 1,
        "kek": key.to_dict(),
        "wrapping": wrapping,
        "wrapped_key": _b64(wrapped),
        "dek": "AES-256-GCM",
        "nonce": _b64(nonce),
        "ciphertext": _b64(ciphertext),
    }


def hybrid_decrypt(blob: dict[str, Any], key: PrivateKey) -> bytes:
    """Inverse of :func:`hybrid_encrypt`; accepts a recovered or original key."""
    n = int(blob["kek"]["n"], 16)
    if n != key.n:
        raise ValueError("this private key does not match the challenge modulus")
    wrapped = _unb64(blob["wrapped_key"])

    if blob["wrapping"] == "RSA-RAW":
        m = pow(int.from_bytes(wrapped, "big"), key.d, key.n)
        dek = m.to_bytes(_DEK_BYTES, "big")
    elif blob["wrapping"] == "RSA-OAEP-SHA256":
        dek = _crypto_private(key).decrypt(wrapped, _OAEP)
    else:
        raise ValueError(f"unsupported wrapping scheme: {blob['wrapping']!r}")

    return AESGCM(dek).decrypt(_unb64(blob["nonce"]), _unb64(blob["ciphertext"]), None)
