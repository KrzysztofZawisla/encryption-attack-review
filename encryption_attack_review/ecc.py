"""Elliptic-curve arithmetic, ECDSA, ECDH, and the attacks that actually work.

The second half of the "AI broke RSA and elliptic curves" question.  On curves
nothing here is exotic: the realistic breaks are nonce reuse (the PS3, the
Android Bitcoin wallets) and smooth group orders.  Breaking ECDLP on a
well-chosen 256-bit curve remains as out of reach as factoring RSA-2048 --
and that is exactly the point.
"""

from __future__ import annotations

import base64
import hashlib
import math
import random
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .numtheory import is_probable_prime, primes_upto

__all__ = [
    "Curve",
    "P256",
    "biased_nonce_attack",
    "bsgs",
    "build_smooth_curve",
    "ecdsa_sign",
    "ecdsa_verify",
    "ecies_decrypt",
    "ecies_encrypt",
    "invalid_curve_attack",
    "nonce_reuse_recover",
    "pohlig_hellman",
    "point_order",
    "small_subgroup_attack",
]

Point = tuple[int, int] | None  # None is the point at infinity


@dataclass(frozen=True)
class Curve:
    """Short Weierstrass curve ``y^2 = x^3 + a*x + b`` over GF(p)."""

    name: str
    p: int
    a: int
    b: int
    gx: int
    gy: int
    n: int
    h: int = 1

    # -- basics --------------------------------------------------------------

    @property
    def g(self) -> Point:
        return (self.gx, self.gy)

    def contains(self, point: Point) -> bool:
        if point is None:
            return True
        x, y = point
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def neg(self, point: Point) -> Point:
        if point is None:
            return None
        x, y = point
        return (x, (-y) % self.p)

    def add(self, p1: Point, p2: Point) -> Point:
        if p1 is None:
            return p2
        if p2 is None:
            return p1
        x1, y1 = p1
        x2, y2 = p2
        if x1 == x2 and (y1 + y2) % self.p == 0:
            return None
        if p1 == p2:
            slope = (3 * x1 * x1 + self.a) * pow(2 * y1, -1, self.p) % self.p
        else:
            slope = (y2 - y1) * pow(x2 - x1, -1, self.p) % self.p
        x3 = (slope * slope - x1 - x2) % self.p
        y3 = (slope * (x1 - x3) - y1) % self.p
        return (x3, y3)

    def mul(self, k: int, point: Point) -> Point:
        if k < 0:
            return self.mul(-k, self.neg(point))
        result: Point = None
        addend = point
        while k:
            if k & 1:
                result = self.add(result, addend)
            addend = self.add(addend, addend)
            k >>= 1
        return result


#: NIST P-256 (secp256r1).  Validated in the test suite by ``n*G == O``.
P256 = Curve(
    name="P-256",
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    h=1,
)


# --------------------------------------------------------------------------- #
# ECDLP: baby-step giant-step and Pohlig-Hellman
# --------------------------------------------------------------------------- #

def bsgs(curve: Curve, base: Point, target: Point, order: int) -> int | None:
    """Solve ``k*base = target`` in ``O(sqrt(order))`` time and memory."""
    if target is None:
        return 0
    m = math.isqrt(order) + 1
    table: dict[Point, int] = {}
    current: Point = None
    for j in range(m):
        table.setdefault(current, j)
        current = curve.add(current, base)
    step = curve.mul(m, base)
    gamma = target
    for i in range(m):
        if gamma in table:
            return (i * m + table[gamma]) % order
        gamma = curve.add(gamma, curve.neg(step))
    return None


def point_order(curve: Curve, point: Point, group_order: int) -> int:
    """Exact order of ``point`` given a multiple of it."""
    order = group_order
    for prime in sorted({q for q in _factor_distinct(group_order)}):
        while order % prime == 0 and curve.mul(order // prime, point) is None:
            order //= prime
    return order


def _factor_distinct(value: int) -> list[int]:
    factors: list[int] = []
    remaining = value
    for prime in primes_upto(1 << 16):
        if prime * prime > remaining:
            break
        if remaining % prime == 0:
            factors.append(prime)
            while remaining % prime == 0:
                remaining //= prime
    if remaining > 1:
        factors.append(remaining)
    return factors


def pohlig_hellman(
    curve: Curve,
    base: Point,
    target: Point,
    group_order: int,
) -> int | None:
    """Solve the DLP when the group order is smooth."""
    factors = _factor_distinct(group_order)
    residues: list[int] = []
    moduli: list[int] = []
    for prime in factors:
        exponent = 0
        reduced = group_order
        while reduced % prime == 0:
            reduced //= prime
            exponent += 1
        sub_order = prime ** exponent
        projection = group_order // sub_order
        sub_base = curve.mul(projection, base)
        sub_target = curve.mul(projection, target)
        digit = bsgs(curve, sub_base, sub_target, sub_order)
        if digit is None:
            return None
        residues.append(digit)
        moduli.append(sub_order)
    result = 0
    total = 1
    for residue, modulus in zip(residues, moduli):
        while result % modulus != residue:
            result += total
        total *= modulus
    return result % total


# --------------------------------------------------------------------------- #
# ECDSA
# --------------------------------------------------------------------------- #

def ecdsa_sign(curve: Curve, private: int, digest: int, nonce: int) -> tuple[int, int]:
    """Sign ``digest`` with an explicit nonce -- the nonce *is* the weakness here."""
    point = curve.mul(nonce, curve.g)
    if point is None:
        raise ValueError("degenerate nonce")
    r = point[0] % curve.n
    s = pow(nonce, -1, curve.n) * (digest + r * private) % curve.n
    return r, s


def ecdsa_verify(curve: Curve, public: Point, digest: int, signature: tuple[int, int]) -> bool:
    r, s = signature
    if not (0 < r < curve.n and 0 < s < curve.n):
        return False
    w = pow(s, -1, curve.n)
    u1 = digest * w % curve.n
    u2 = r * w % curve.n
    point = curve.add(curve.mul(u1, curve.g), curve.mul(u2, public))
    return point is not None and point[0] % curve.n == r


def small_subgroup_attack(
    curve: Curve,
    order: int,
    oracle,
    factor_bound: int = 1 << 20,
) -> tuple[int | None, list[tuple[int, int]]]:
    """Recover the key from a server that multiplies unvalidated points.

    The server uses a curve whose order is *composite* (here smooth) and never
    checks that the peer's point lies in the prime-order subgroup.  The
    attacker sends points of small order, reads back ``d*P``, solves the tiny
    discrete logarithms and CRT-combines them into ``d``.

    ``oracle`` is the server: it takes a point and returns ``d * point``.
    Returns the key and the list of ``(modulus, residue)`` pairs.
    """
    from .numtheory import crt, primes_upto

    prime_powers: list[int] = []
    remaining = order
    for prime in primes_upto(factor_bound):
        if prime * prime > remaining:
            break
        if remaining % prime == 0:
            power = 1
            while remaining % prime == 0:
                remaining //= prime
                power *= prime
            prime_powers.append(power)
    if remaining > 1:
        prime_powers.append(remaining)

    residues: list[int] = []
    moduli: list[int] = []
    for prime_power in prime_powers:
        point = curve.mul(order // prime_power, curve.g)
        if point is None:
            continue
        image = oracle(point)
        digit = bsgs(curve, point, image, prime_power)
        if digit is None:
            return None, list(zip(moduli, residues))
        residues.append(digit)
        moduli.append(prime_power)

    if not residues:
        return None, []
    value, _modulus = crt(residues, moduli)
    return value % order, list(zip(moduli, residues))


def invalid_curve_attack(
    attacker_curve: Curve,
    order: int,
    server_curve: Curve,
    secret: int,
    factor_bound: int = 1 << 20,
) -> tuple[int | None, list[tuple[int, int]]]:
    """Attack a server that multiplies points without checking the curve.

    ``attacker_curve`` shares the field and the ``a`` coefficient with the
    server's curve but has a different ``b``, so its points are *not* on the
    server curve.  The group law only ever uses ``a`` and ``p`` -- so the
    server happily computes ``secret * P`` in the attacker's group, and the
    smooth-order subgroups hand back the key through CRT.

    This is the ``invalid curve`` family: the vulnerability is a missing
    ``is_on_curve`` check in the peer's point parsing, nothing more.
    """
    if attacker_curve.p != server_curve.p or attacker_curve.a != server_curve.a:
        raise ValueError("both curves must share the field and the 'a' coefficient")
    if server_curve.contains(attacker_curve.g):
        raise ValueError("the attacker's generator is on the server curve -- the flaw does not apply")
    return small_subgroup_attack(
        attacker_curve,
        order,
        lambda point: server_curve.mul(secret, point),
        factor_bound,
    )


def nonce_reuse_recover(
    curve: Curve,
    digest_a: int,
    digest_b: int,
    signature_a: tuple[int, int],
    signature_b: tuple[int, int],
) -> tuple[int, int]:
    """Recover ``(private, nonce)`` from two signatures that share a nonce.

    ``k = (z1 - z2) / (s1 - s2)`` and ``d = (s1*k - z1) / r`` modulo ``n``.
    This is the attack that broke the PlayStation 3 and several Bitcoin wallets.
    """
    r1, s1 = signature_a
    r2, s2 = signature_b
    if r1 != r2:
        raise ValueError("signatures do not share a nonce (r differs)")
    nonce = (digest_a - digest_b) * pow(s1 - s2, -1, curve.n) % curve.n
    private = (s1 * nonce - digest_a) * pow(r1, -1, curve.n) % curve.n
    return private, nonce


def biased_nonce_attack(
    curve: Curve,
    samples: list[tuple[int, int, int, int]],
    leaked_bits: int,
    public: Point | None = None,
) -> int | None:
    """Recover the key when the top ``leaked_bits`` of every nonce are known.

    ``samples`` are ``(r, s, z, k_prefix)``: the known leading bits of ``k``.
    Each sample gives ``b_i = u_i + t_i*d (mod n)`` with ``0 <= b_i < 2^(n-L)``;
    the hidden-number-problem lattice below turns those bounds into a key.

    This is the TPM-FAIL / ``lattice attack on ECDSA`` family: no nonce reuse,
    just a leak of a few high bits per signature.
    """
    from .coppersmith import lll_reduce

    n = curve.n
    width = n.bit_length()
    unknown_bits = width - leaked_bits
    bound = 1 << unknown_bits
    weight = n // bound
    if weight < 2:
        raise ValueError("leaked_bits too large for a useful lattice")

    ts: list[int] = []
    us: list[int] = []
    for r, s, z, prefix in samples:
        inverse = pow(s, -1, n)
        known = prefix << unknown_bits
        ts.append(r * inverse % n)
        us.append((z * inverse - known) % n)

    count = len(samples)
    rows: list[list[int]] = []
    for i in range(count):
        row = [0] * (count + 1)
        row[i] = n * weight
        rows.append(row)
    rows.append([t * weight for t in ts] + [1])
    rows.append([u * weight for u in us] + [0])

    reduced = lll_reduce(rows)

    candidates: list[int] = []
    for row in reduced:
        value = abs(row[-1]) % n
        if value and value not in candidates:
            candidates.append(value)
        if value and n - value not in candidates:
            candidates.append(n - value)

    if public is None:
        return candidates[0] if candidates else None
    for candidate in candidates:
        if curve.mul(candidate, curve.g) == public:
            return candidate
    return None


# --------------------------------------------------------------------------- #
# ECIES: ephemeral ECDH + AES-256-GCM
# --------------------------------------------------------------------------- #

def _derive_key(curve: Curve, shared: Point) -> bytes:
    if shared is None:
        raise ValueError("degenerate shared point")
    x = shared[0].to_bytes((curve.p.bit_length() + 7) // 8, "big")
    return hashlib.sha256(b"encryption-attack-review-ecies" + x).digest()


def ecies_encrypt(curve: Curve, public: Point, message: bytes, rng: random.Random) -> dict[str, object]:
    ephemeral = rng.randrange(1, curve.n)
    ephemeral_public = curve.mul(ephemeral, curve.g)
    shared = curve.mul(ephemeral, public)
    key = _derive_key(curve, shared)
    nonce = bytes(rng.getrandbits(8) for _ in range(12))
    ciphertext = AESGCM(key).encrypt(nonce, message, None)
    return {
        "curve": curve.name,
        "ephemeral_public": list(ephemeral_public),
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
    }


def ecies_decrypt(curve: Curve, private: int, blob: dict[str, object]) -> bytes:
    ephemeral_public = tuple(blob["ephemeral_public"])
    shared = curve.mul(private, ephemeral_public)
    key = _derive_key(curve, shared)
    nonce = base64.b64decode(blob["nonce"])
    ciphertext = base64.b64decode(blob["ciphertext"])
    return AESGCM(key).decrypt(nonce, ciphertext, None)


# --------------------------------------------------------------------------- #
# A deliberately smooth curve for the toy rung
# --------------------------------------------------------------------------- #

def build_smooth_curve(
    bits: int = 40,
    bound: int = 1024,
    rng: random.Random | None = None,
) -> tuple[Curve, int]:
    """Supersingular ``y^2 = x^3 + x`` over ``p = 3 mod 4`` with ``p+1`` smooth.

    For ``p = 3 (mod 4)`` this curve has exactly ``p + 1`` points, so the group
    order is known without point counting -- and we build ``p`` so that ``p + 1``
    is a product of small primes.  Pohlig-Hellman then solves any DLP on it.
    """
    rng = rng or random.Random()
    pool = primes_upto(bound)
    while True:
        product = 4
        while product.bit_length() < bits:
            product *= rng.choice(pool)
        if product.bit_length() != bits:
            continue
        p = product - 1
        if p % 4 != 3 or not is_probable_prime(p, rounds=16, rng=rng):
            continue
        # Find a point on y^2 = x^3 + x (a = 1, b = 0).  Prefer one whose order
        # is close to the group order -- a lucky small subgroup would make the
        # toy curve useless for the Pohlig-Hellman demonstration.
        best: tuple[Curve, int] | None = None
        for x in range(1, 200):
            rhs = (x * x * x + x) % p
            y = pow(rhs, (p + 1) // 4, p)
            if y * y % p != rhs:
                continue
            candidate = Curve("toy-smooth", p, 1, 0, x, y, p + 1, 1)
            candidate_order = point_order(candidate, candidate.g, p + 1)
            if best is None or candidate_order > best[1]:
                best = (candidate, candidate_order)
            if candidate_order.bit_length() >= bits - 2:
                return candidate, candidate_order
        if best is not None:
            return best
