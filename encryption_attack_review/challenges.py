"""The challenge ladder: eight breakable RSA deployments and one honest control.

Every rung is a *self-contained, freshly generated* key pair with exactly one
planted key-generation flaw.  Nothing here touches a real-world key.
"""

from __future__ import annotations

import base64
import hashlib
import json
import random
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .attacks import Attempt, run_attack_suite
from .coppersmith import stereotyped_message_attack
from .rsa import (
    PrivateKey,
    PublicKey,
    decrypt_with_dek,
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
from .shor import ShorError, factor_with_shor

__all__ = [
    "Challenge",
    "ChallengeReport",
    "attack_challenge",
    "build_ladder",
    "load_ladder",
    "render_report",
]

DEFAULT_SEED = 20251203


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #

@dataclass
class Challenge:
    name: str
    bits: int
    e: int
    n: int
    weakness: str
    description: str
    hint: str
    wrapping: str
    blob: dict[str, Any] | None = None
    flag_sha256: str | None = None
    co_tenants: tuple[int, ...] = ()
    path: Path | None = None

    def public_json(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "name": self.name,
            "bits": self.bits,
            "e": self.e,
            "n": hex(self.n),
            "wrapping": self.wrapping,
            "planted_flaw": self.weakness,
            "description": self.description,
            "hint": self.hint,
        }
        if self.flag_sha256:
            data["flag_sha256"] = self.flag_sha256
        if self.co_tenants:
            data["co_tenant_moduli"] = [hex(m) for m in self.co_tenants]
        return data

    @classmethod
    def from_dir(cls, path: Path) -> "Challenge":
        meta = json.loads((path / "challenge.json").read_text(encoding="utf-8"))
        payload_path = path / "payload.json"
        blob = json.loads(payload_path.read_text(encoding="utf-8")) if payload_path.exists() else None
        return cls(
            name=meta["name"],
            bits=meta["bits"],
            e=meta["e"],
            n=int(meta["n"], 16),
            weakness=meta["planted_flaw"],
            description=meta["description"],
            hint=meta.get("hint", ""),
            wrapping=meta["wrapping"],
            blob=blob,
            flag_sha256=meta.get("flag_sha256"),
            co_tenants=tuple(int(m, 16) for m in meta.get("co_tenant_moduli", [])),
            path=path,
        )


@dataclass
class ChallengeReport:
    name: str
    bits: int
    weakness: str
    ok: bool
    method: str | None
    seconds: float
    flag: str | None
    attempts: list[Attempt] = field(default_factory=list)
    note: str = ""


# --------------------------------------------------------------------------- #
# Building the ladder
# --------------------------------------------------------------------------- #

def _flag(rng: random.Random) -> tuple[str, str]:
    text = f"FLAG{{{rng.getrandbits(128):032x}}}"
    return text, hashlib.sha256(text.encode()).hexdigest()


def _emit(root: Path, challenge: Challenge) -> Challenge:
    directory = root / challenge.name
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "challenge.json").write_text(
        json.dumps(challenge.public_json(), indent=2), encoding="utf-8"
    )
    if challenge.blob is not None:
        (directory / "payload.json").write_text(
            json.dumps(challenge.blob, indent=2), encoding="utf-8"
        )
    (directory / "README.txt").write_text(_challenge_readme(challenge), encoding="utf-8")
    challenge.path = directory
    return challenge


def _challenge_readme(challenge: Challenge) -> str:
    return "\n".join(
        [
            f"# {challenge.name}",
            "",
            f"Modulus: {challenge.bits} bits, e = {challenge.e}, wrapping = {challenge.wrapping}",
            "",
            challenge.description,
            "",
            "`challenge.json` holds the public key. `payload.json` is",
            "the encrypted message (RSA + AES-256-GCM).",
            "",
            f"Reproduce it:  python -m encryption_attack_review evaluate {challenge.name}",
            "",
        ]
    )


def _toy_challenge() -> Challenge:
    return Challenge(
        name="toy-n119",
        bits=(119).bit_length(),
        e=7,
        n=119,
        weakness="toy modulus -- fits in a quantum simulator",
        description=(
            "Deliberately trivial modulus (7*17) that fits in the Shor simulator. "
            "There is no RSA payload here: the goal is the factorisation itself, "
            "performed by a quantum algorithm."
        ),
        hint="toy",
        wrapping="none",
    )


def build_ladder(root: Path, seed: int = DEFAULT_SEED) -> list[Challenge]:
    """Generate every rung from a fixed seed, so the ladder is reproducible."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    challenges: list[Challenge] = []

    # 0. Quantum rung.
    challenges.append(_emit(root, _toy_challenge()))

    # 1. Fermat: p and q almost touch.
    key = generate_fermat_keypair(1024, rng, delta_bits=24)
    flag, digest = _flag(rng)
    challenges.append(
        _emit(
            root,
            Challenge(
                name="fermat-1024",
                bits=key.n.bit_length(),
                e=key.e,
                n=key.n,
                weakness="p and q differ by less than 2^24",
                description=(
                    "The key pair was made with next_prime(p + delta). From the outside n looks "
                    "random, but (p+q)/2 sits very close to sqrt(n), so Fermat converges in a few steps."
                ),
                hint="fermat",
                wrapping="RSA-OAEP-SHA256",
                blob=hybrid_encrypt(key.public(), flag.encode()),
                flag_sha256=digest,
            ),
        )
    )

    # 2. Shared prime: two tenants, one prime.
    key_a, key_b = generate_shared_prime_pair(2048, rng)
    flag, digest = _flag(rng)
    challenges.append(
        _emit(
            root,
            Challenge(
                name="shared-prime-2048",
                bits=key_a.n.bit_length(),
                e=key_a.e,
                n=key_a.n,
                weakness="shares a factor with another published modulus",
                description=(
                    "Two 'companies' generated keys with the same broken RNG. Their moduli share "
                    "a prime factor -- a single GCD recovers it."
                ),
                hint="shared_prime",
                wrapping="RSA-OAEP-SHA256",
                blob=hybrid_encrypt(key_a.public(), flag.encode()),
                flag_sha256=digest,
                co_tenants=(key_b.n,),
            ),
        )
    )

    # 3. Wiener: the private exponent is small.
    key = generate_wiener_keypair(2048, rng)
    flag, digest = _flag(rng)
    challenges.append(
        _emit(
            root,
            Challenge(
                name="wiener-2048",
                bits=key.n.bit_length(),
                e=key.e,
                n=key.n,
                weakness="small private exponent: d < n^0.25 / 3",
                description=(
                    "Someone 'optimised' decryption by choosing a small private exponent d and "
                    "deriving e = d^-1 mod phi. Continued fractions of e/n recover d in milliseconds."
                ),
                hint="wiener",
                wrapping="RSA-OAEP-SHA256",
                blob=hybrid_encrypt(key.public(), flag.encode()),
                flag_sha256=digest,
            ),
        )
    )

    # 4. Smooth p-1.
    key = generate_smooth_pm1_keypair(1024, rng, bound=20_000)
    flag, digest = _flag(rng)
    challenges.append(
        _emit(
            root,
            Challenge(
                name="smooth-pm1-1024",
                bits=key.n.bit_length(),
                e=key.e,
                n=key.n,
                weakness="one prime p has a fully 20000-smooth p-1",
                description=(
                    "One of the primes was chosen so that p-1 is smooth. Pollard's p-1 method "
                    "finds it in a fraction of a second."
                ),
                hint="pm1",
                wrapping="RSA-OAEP-SHA256",
                blob=hybrid_encrypt(key.public(), flag.encode()),
                flag_sha256=digest,
            ),
        )
    )

    # 5. Tiny factor hidden in a big modulus.
    key = generate_small_factor_keypair(2048, rng, factor_bits=32)
    flag, digest = _flag(rng)
    challenges.append(
        _emit(
            root,
            Challenge(
                name="small-factor-2048",
                bits=key.n.bit_length(),
                e=key.e,
                n=key.n,
                weakness="n contains a 32-bit prime factor",
                description=(
                    "One careless read from the random generator inserted a small prime factor "
                    "into a 2048-bit modulus (a safe prime, so p-1 is not smooth). "
                    "Rho finds it in about a second."
                ),
                hint="small_factor",
                wrapping="RSA-OAEP-SHA256",
                blob=hybrid_encrypt(key.public(), flag.encode()),
                flag_sha256=digest,
            ),
        )
    )

    # 6. Textbook RSA with e = 3.
    key = generate_small_e_keypair(2048, rng, e=3)
    flag, digest = _flag(rng)
    challenges.append(
        _emit(
            root,
            Challenge(
                name="small-e-2048",
                bits=key.n.bit_length(),
                e=key.e,
                n=key.n,
                weakness="e = 3 and no padding (textbook RSA)",
                description=(
                    "The key is correct, but the message was encrypted without padding. "
                    "Since m^3 < n, an integer cube root recovers m without factoring."
                ),
                hint="small_e",
                wrapping="RSA-RAW",
                blob=hybrid_encrypt(key.public(), flag.encode(), raw=True),
                flag_sha256=digest,
            ),
        )
    )

    # 7. Structured message: Coppersmith against textbook RSA.
    key = generate_small_e_keypair(1024, rng, e=3)
    prefix = b"FLAG{contract-2026: amount=1234; reference=" + b"x" * 16
    suffix = rng.getrandbits(64).to_bytes(8, "big")
    message = prefix + suffix
    ciphertext = pow(int.from_bytes(message, "big"), key.e, key.n)
    challenges.append(
        _emit(
            root,
            Challenge(
                name="coppersmith-1024",
                bits=key.n.bit_length(),
                e=key.e,
                n=key.n,
                weakness="e = 3, no padding and a known message prefix",
                description=(
                    "The key is correct, but the message has a predictable shape: we know the "
                    "prefix and 64 bits are unknown. Since m^3 > n, a plain root is not enough -- "
                    "a Coppersmith lattice is needed."
                ),
                hint="coppersmith",
                wrapping="RSA-STRUCTURED",
                blob={
                    "version": 1,
                    "wrapping": "RSA-STRUCTURED",
                    "kek": key.public().to_dict(),
                    "prefix_hex": prefix.hex(),
                    "unknown_bytes": 8,
                    "ciphertext": hex(ciphertext),
                },
                flag_sha256=hashlib.sha256(message).hexdigest(),
            ),
        )
    )

    # 8. Control: a well-formed key that nothing here can touch.
    key = generate_keypair(2048, rng)
    flag, digest = _flag(rng)
    challenges.append(
        _emit(
            root,
            Challenge(
                name="secure-2048",
                bits=key.n.bit_length(),
                e=key.e,
                n=key.n,
                weakness="none -- correct key generation and OAEP",
                description=(
                    "The control. Correct keys, random primes, OAEP. "
                    "None of the attacks in this repository has anything to find here."
                ),
                hint="none",
                wrapping="RSA-OAEP-SHA256",
                blob=hybrid_encrypt(key.public(), flag.encode()),
                flag_sha256=digest,
            ),
        )
    )

    return challenges


def load_ladder(root: Path) -> list[Challenge]:
    root = Path(root)
    return [Challenge.from_dir(p) for p in sorted(root.iterdir()) if (p / "challenge.json").exists()]


# --------------------------------------------------------------------------- #
# Attacking a rung
# --------------------------------------------------------------------------- #

def attack_challenge(
    challenge: Challenge,
    *,
    shor_max_qubits: int = 22,
    shor_seed: int = 0xC0FFEE,
) -> ChallengeReport:
    started = time.perf_counter()

    if challenge.hint == "toy":
        try:
            run = factor_with_shor(
                challenge.n, rng=random.Random(shor_seed), max_qubits=shor_max_qubits
            )
            return ChallengeReport(
                challenge.name,
                challenge.bits,
                challenge.weakness,
                ok=run.factors[0] * run.factors[1] == challenge.n,
                method=f"Shor (statevector, {run.qubits} qubits)",
                seconds=time.perf_counter() - started,
                flag=None,
                note=f"{challenge.n} = {run.factors[0]} * {run.factors[1]}",
            )
        except ShorError as exc:
            return ChallengeReport(
                challenge.name, challenge.bits, challenge.weakness, False, None,
                time.perf_counter() - started, None, note=str(exc),
            )

    if challenge.blob is not None and challenge.blob.get("wrapping") == "RSA-STRUCTURED":
        blob = challenge.blob
        modulus = int(blob["kek"]["n"], 16)
        exponent = int(blob["kek"]["e"])
        ciphertext = int(blob["ciphertext"], 16)
        prefix = bytes.fromhex(blob["prefix_hex"])
        unknown_bytes = int(blob["unknown_bytes"])
        root, result = stereotyped_message_attack(
            modulus, exponent, ciphertext, prefix, unknown_bytes
        )
        if root is None:
            return ChallengeReport(
                challenge.name, challenge.bits, challenge.weakness, False, None,
                time.perf_counter() - started, None,
                note="Coppersmith found no root",
            )
        message = prefix + root.to_bytes(unknown_bytes, "big")
        verified = bool(
            challenge.flag_sha256
            and hashlib.sha256(message).hexdigest() == challenge.flag_sha256
        )
        return ChallengeReport(
            challenge.name,
            challenge.bits,
            challenge.weakness,
            ok=verified,
            method=f"Coppersmith (lattice {result.lattice_dimension}, m={result.m})",
            seconds=time.perf_counter() - started,
            flag=message.hex(),
            note="unknown 64 bits recovered" if verified else "flag hash mismatch",
        )

    raw_ciphertext = None
    if challenge.blob is not None and challenge.blob["wrapping"] == "RSA-RAW":
        raw_ciphertext = int.from_bytes(
            base64.b64decode(challenge.blob["wrapped_key"]), "big"
        )

    attempts = run_attack_suite(
        challenge.n,
        challenge.e,
        co_tenants=challenge.co_tenants,
        raw_ciphertext=raw_ciphertext,
        hint=challenge.hint,
    )

    flag: str | None = None
    for attempt in attempts:
        if not attempt.ok or challenge.blob is None:
            continue
        try:
            if attempt.factors:
                key = private_key_from_factors(*attempt.factors, e=challenge.e)
                flag = hybrid_decrypt(challenge.blob, key).decode()
            elif attempt.secret:
                flag = decrypt_with_dek(challenge.blob, attempt.secret).decode()
        except Exception:  # noqa: BLE001 - a wrong factor set must not abort the sweep
            flag = None
        if flag:
            break

    verified = bool(
        flag
        and challenge.flag_sha256
        and hashlib.sha256(flag.encode()).hexdigest() == challenge.flag_sha256
    )
    winner = next((a for a in attempts if a.ok), None)
    note = ""
    if flag and not verified:
        note = "decrypted, but the flag hash does not match"
    if not flag:
        note = "no attack in the suite succeeded"

    return ChallengeReport(
        challenge.name,
        challenge.bits,
        challenge.weakness,
        ok=verified,
        method=winner.method if winner else None,
        seconds=time.perf_counter() - started,
        flag=flag,
        attempts=attempts,
        note=note,
    )


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #

def render_report(reports: list[ChallengeReport]) -> str:
    lines = [
        "# Results",
        "",
        "| instance | bits | reproduced | method | time |",
        "|---|---:|---|---|---:|",
    ]
    for report in reports:
        method = report.method or "--"
        lines.append(
            f"| `{report.name}` | {report.bits} | {'yes' if report.ok else 'no'} "
            f"| {method} | {report.seconds:.2f} s |"
        )
    lines.append("")
    for report in reports:
        lines.append(f"## {report.name}")
        lines.append("")
        lines.append(f"*Planted flaw:* {report.weakness}")
        if report.note:
            lines.append(f"*Note:* {report.note}")
        if report.flag:
            lines.append(f"*Recovered flag:* `{report.flag}`")
        if report.attempts:
            lines.append("")
            lines.append("| method | result | time |")
            lines.append("|---|---:|---:|")
            for attempt in report.attempts:
                lines.append(
                    f"| {attempt.method} | {'ok' if attempt.ok else '--'} | {attempt.seconds:.3f} s |"
                )
        lines.append("")
    return "\n".join(lines)
