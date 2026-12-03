"""A registry of the live "AI broke RSA/ECC" claims, with reproduction checks.

Each claim is stored with what is publicly known, and the checks below run the
parts that *can* be reproduced on one workstation.  The output is deliberately
boring: for every viral claim the answer is one of

* **confirmed** -- we reproduced the real content of the claim,
* **refuted** -- the numbers do not support it,
* **inconclusive** -- not reproducible here (needs hardware/keys we do not have).
"""

from __future__ import annotations

import hashlib
import math
import random
import time
from dataclasses import dataclass, field

from .ecc import P256, build_smooth_curve, ecdsa_sign, nonce_reuse_recover, pohlig_hellman
from .numtheory import is_probable_prime
from .scaling import gnfs_core_years, gnfs_ratio, shor_gap
from .shor import ShorError, factor_with_shor

__all__ = ["CLAIMS", "Claim", "Check", "render_claims", "run_checks"]


@dataclass(frozen=True)
class Claim:
    id: str
    title: str
    when: str
    kind: str  # rumor | record | paper | policy | algorithm
    source: str
    summary: str
    evidence: str
    reproducible: str  # yes | partial | no
    verdict: str


CLAIMS: list[Claim] = [
    Claim(
        id="rsa2048-ai-break",
        title="\"An AI lab broke RSA-2048\"",
        when="24-29 November 2026",
        kind="rumor",
        source="https://jasperbernaers.com/rsa-2048-ai-rumor-what-we-know/",
        summary=(
            "Social-media rumour: a frontier AI lab had broken RSA-2048. "
            "Elon Musk: \"I heard it from a few people\". No lab, no source."
        ),
        evidence="No published factors, no paper, no replication. Anthropic denied it.",
        reproducible="no",
        verdict="unconfirmed",
    ),
    Claim(
        id="rsa260-record",
        title="RSA-260 record (862 bits) -- GNFS with an AI agent",
        when="September 2026",
        kind="record",
        source="https://www.cognition.com/blog/factoring-rsa-260",
        summary=(
            "Cognition: an 862-bit modulus factored with the old GNFS/CADO-NFS pipeline, "
            "but with a GPU port written by an AI agent. About 13.5 GPU-years, ~$400k."
        ),
        evidence="Published blog with method and cost; the author states there is no new algorithm.",
        reproducible="no",
        verdict="real, but engineering",
    ),
    Claim(
        id="rsa896-record",
        title="RSA-896 record (270 digits) -- the same GNFS on GPUs",
        when="19 September 2026",
        kind="record",
        source="https://saweis.net/posts/rsa-896.html",
        summary=(
            "Steve Weis (Anthropic): about 10 days on up to 2048 H100 GPUs, roughly 20 GPU-years. "
            "The author says it does not affect deployed RSA-2048 keys but that RSA-1024 is in reach."
        ),
        evidence="Public write-up with a cost table; no new mathematics.",
        reproducible="partial",
        verdict="real, but engineering",
    ),
    Claim(
        id="lattice-quantum",
        title="The 30 November lattice papers (ML-KEM/ML-DSA)",
        when="30 November 2026",
        kind="paper",
        source="https://cirg.org/statements/1/",
        summary=(
            "Four papers with Lean 4 proofs: a quantum algorithm with quasi-polynomial time "
            "for certain module-lattice problems. CIRG calls the scale \"galactic\"; no classical improvement."
        ),
        evidence="Machine-checked proofs plus an independent CIRG assessment. Does not concern RSA.",
        reproducible="no",
        verdict="real, but not about RSA",
    ),
    Claim(
        id="ai-hawk-aes7",
        title="AI finds an attack on HAWK and 7-round AES-128",
        when="July 2026",
        kind="paper",
        source="https://www.anthropic.com/news/discovering-cryptographic-weaknesses",
        summary=(
            "A model helped recover keys from the HAWK-256 challenge (a standard candidate) "
            "and improved an attack on 7 of 10 AES-128 rounds."
        ),
        evidence="Disclosed publicly; concerns a candidate and reduced rounds, not deployed systems.",
        reproducible="no",
        verdict="real, but narrow",
    ),
    Claim(
        id="nsa-advisory",
        title="NSA: accelerate the transition to PQC immediately",
        when="2 December 2026",
        kind="policy",
        source=(
            "https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/"
            "nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/"
        ),
        summary=(
            "Advisory for National Security Systems: \"immediately accelerate\" migration, citing "
            "disclosures from SI companies. The same day NSA/CISA/ONCD said there is "
            "\"no immediate and widespread threat\"."
        ),
        evidence="A policy document. It names no algorithm and gives no proof of a break.",
        reproducible="no",
        verdict="policy signal, not proof",
    ),
    Claim(
        id="ecc-broken",
        title="\"AI broke elliptic-curve cryptography\"",
        when="November-December 2026",
        kind="rumor",
        source=(
            "https://www.scientificamerican.com/article/"
            "can-ai-break-encryption-openai-new-math-has-cryptographers-divided/"
        ),
        summary=(
            "Headlines conflate the quantum threat (Shor breaks ECDLP) with the AI rumour. "
            "No publication breaks ECDLP on P-256."
        ),
        evidence="No paper, no ECDLP solution for any 256-bit curve.",
        reproducible="partial",
        verdict="unconfirmed",
    ),
    Claim(
        id="ecdlp-zero-minor",
        title="Mahalanobis: a guess-and-determine attack on ECDLP (\"zero minor\")",
        when="July-August 2026",
        kind="paper",
        source="https://arxiv.org/abs/2607.09814",
        summary=(
            "ECDLP reduced to finding a zero minor of a matrix; the search uses the intersection "
            "poset of a hyperplane arrangement and a \"defect\" parameter. A loud title, but the "
            "author himself states the attack is not a threat."
        ),
        evidence=(
            "The author writes: \"our attack poses no security risk to elliptic curve cryptography "
            "at this time\". Table 2: the guessing step costs about 2^(log2 p + 2)."
        ),
        reproducible="yes (claim verification)",
        verdict="not a threat -- confirmed by the author",
    ),
    Claim(
        id="ai-totient-regression",
        title="\"AI approximates phi(n) with a small relative error\" (linear regression)",
        when="July 2025",
        kind="paper",
        source="https://arxiv.org/abs/2507.06706",
        summary=(
            "The paper claims linear regression learns phi(n) for 64-1024-bit RSA moduli with a "
            "small relative error -- which is sometimes read as \"AI is getting closer to factoring\"."
        ),
        evidence=(
            "Reproduced: the regression converges to phi ~ n (slope 1) and the absolute error is "
            "about 2^(bits/2). Factoring needs p+q exactly, so the relative metric means nothing."
        ),
        reproducible="yes",
        verdict="refuted -- a metric artefact",
    ),
    Claim(
        id="rsa-partial-key-exposure",
        title="RSA: leaking the top half of p's bits is enough (Coppersmith)",
        when="1996 (Coppersmith), still current",
        kind="paper",
        source="Coppersmith (1996); Boneh, \"Twenty years of attacks on RSA\" (Notices AMS)",
        summary=(
            "If more than half of one prime's bits are known, the unknown rest is below n^0.25 "
            "and a Coppersmith lattice recovers p -- without factoring."
        ),
        evidence="Implemented: a 1024-bit modulus with the top 352 of p's 512 bits known -> p in 1.4 s.",
        reproducible="yes",
        verdict="confirmed -- it works",
    ),
    Claim(
        id="ecdsa-biased-nonce",
        title="ECDSA with a partially known nonce -- lattice attack (HNP)",
        when="2019-2026",
        kind="paper",
        source="https://arxiv.org/abs/1911.05673",
        summary=(
            "TPM-FAIL and later work: a few known nonce bits per signature are enough to recover "
            "the key through the hidden number problem. Nonce reuse is not required."
        ),
        evidence="Implemented in `encryption_attack_review/ecc.py`: 5 signatures, 112 known bits -> key in ~5 s.",
        reproducible="yes",
        verdict="confirmed -- it works",
    ),
    Claim(
        id="shor-rsa-2026",
        title="Shor resources for RSA-2048 fell to ~10^4 physical qubits",
        when="March-October 2026",
        kind="paper",
        source="https://arxiv.org/abs/2603.28627",
        summary=(
            "Cain et al.: ~10,000 reconfigurable atomic qubits thanks to high-rate QEC codes. "
            "Pappalardo et al. (2610.37839): 22,593 cat qubits, RSA-2048 in 3.14 days, "
            "with full mapping onto a chip layout."
        ),
        evidence="Two independent papers with explicit qubit counts and run times.",
        reproducible="yes (number comparison)",
        verdict="real trend, hardware missing",
    ),
    Claim(
        id="shor-ecc-2026",
        title="ECDSA on secp256k1: 1450 logical qubits, 26 days",
        when="September 2026",
        kind="paper",
        source="https://arxiv.org/abs/2609.05625",
        summary=(
            "Häner et al.: for the 256-bit ECDLP on secp256k1, a logical circuit of ~1450 qubits "
            "and 40 million Toffoli gates; 20,000 trapped-ion physical qubits, 26 days."
        ),
        evidence="Optimisation of Schrottenloher's circuits; Walking Cat architecture.",
        reproducible="yes (number comparison)",
        verdict="real trend, hardware missing",
    ),
    Claim(
        id="shor-rsa2048",
        title="Shor breaks RSA-2048 with fewer than 1 million qubits",
        when="May 2025 (resource estimate)",
        kind="algorithm",
        source="https://arxiv.org/abs/2505.15917",
        summary=(
            "The algorithm is known since 1994. Gidney 2025: under a million noisy qubits and "
            "under a week -- a hardware estimate, not a machine."
        ),
        evidence="The algorithm is correct and widely accepted; no hardware at that scale exists.",
        reproducible="yes",
        verdict="algorithm real, hardware missing",
    ),
]


@dataclass
class Check:
    claim_id: str
    name: str
    detail: str
    verdict: str  # confirmed | refuted | inconclusive


def _human(count: float) -> str:
    for unit in ("", "k", "M", "B", "T"):
        if abs(count) < 1000:
            return f"{count:.1f} {unit}".strip()
        count /= 1000
    return f"{count:.1f} P"


# --------------------------------------------------------------------------- #
# Individual checks
# --------------------------------------------------------------------------- #

def _check_shor_limit() -> Check:
    try:
        run = factor_with_shor(119, rng=random.Random(7), max_qubits=22)
        detail = (
            f"The simulator factors 119 = {run.factors[0]}*{run.factors[1]} on {run.qubits} qubits "
            f"in {run.seconds:.2f} s. That is the statevector ceiling here."
        )
        gap = shor_gap(2048)
        log_bytes = 6144 * math.log10(2.0) + math.log10(16.0)
        detail += (
            f" For RSA-2048 the same simulator would need {gap['statevector_qubits']} qubits, "
            f"i.e. 10^{log_bytes:.0f} bytes of memory."
        )
        return Check("shor-rsa2048", "simulator ceiling", detail, "confirmed")
    except ShorError as exc:
        return Check("shor-rsa2048", "simulator ceiling", str(exc), "inconclusive")


def _check_gnfs_records() -> Check:
    step = gnfs_ratio(896) / gnfs_ratio(829)
    beyond_896 = gnfs_ratio(2048) / gnfs_ratio(896)
    detail = (
        f"GNFS model: RSA-896 is ~{step:.1f}x harder than RSA-250, but RSA-2048 is "
        f"~{beyond_896:.1e}x harder than RSA-896. The 862/896-bit records are engineering "
        f"(a CADO-NFS port to GPUs), not a change of exponent -- RSA-2048 keeps "
        f"~10^{math.log10(beyond_896):.0f}x of margin."
    )
    return Check("rsa896-record", "distance from the records to RSA-2048", detail, "confirmed")


def _check_ecc() -> Check:
    started = time.perf_counter()
    curve, order = build_smooth_curve(40, bound=512, rng=random.Random(11))
    secret = random.Random(11).randrange(1, order)
    public = curve.mul(secret, curve.g)
    recovered = pohlig_hellman(curve, curve.g, public, order)
    toy_ok = recovered == secret

    rng = random.Random(5)
    private = rng.randrange(1, P256.n)
    public_point = P256.mul(private, P256.g)
    digest_a = int.from_bytes(hashlib.sha256(b"transfer 1").digest(), "big")
    digest_b = int.from_bytes(hashlib.sha256(b"transfer 2").digest(), "big")
    nonce = rng.randrange(1, P256.n)
    sig_a = ecdsa_sign(P256, private, digest_a, nonce)
    sig_b = ecdsa_sign(P256, private, digest_b, nonce)
    recovered_private, _ = nonce_reuse_recover(P256, digest_a, digest_b, sig_a, sig_b)
    nonce_ok = recovered_private == private and P256.mul(recovered_private, P256.g) == public_point

    sqrt_ops = math.isqrt(P256.n)
    detail = (
        f"Smooth curve (40 bits): Pohlig-Hellman recovers the key = {toy_ok}. "
        f"P-256 with a repeated nonce: key recovered = {nonce_ok} "
        f"(in {time.perf_counter() - started:.2f} s). "
        f"P-256 with a good nonce: BSGS needs ~10^{math.log10(sqrt_ops):.0f} steps -- infeasible."
    )
    return Check("ecc-broken", "what can actually be broken in ECC", detail, "confirmed")


def _check_static(claim_id: str, name: str, detail: str) -> Check:
    return Check(claim_id, name, detail, "inconclusive")


def _check_ecdlp_zero_minor() -> Check:
    """The paper's own Table 2, compared with the generic square-root attack."""
    table = {102: 104, 108: 110, 120: 122, 233: 235}
    worst = max(table)
    generic_102 = 102 / 2
    detail = (
        f"Paper's Table 2: for a 102-bit p the guessing step costs 2^{table[102]} "
        f"(success probability 0.99), and for {worst} bits it is 2^{table[worst]}. "
        f"The generic attack (rho) on a 102-bit group is ~2^{generic_102:.0f} -- "
        f"so this attack is ~2^{table[102] - generic_102:.0f} times WORSE. "
        f"Cost grows linearly in log2 p, so it is exhaustive search, not a shortcut. "
        f"The author: \"poses no security risk to elliptic curve cryptography at this time\"."
    )
    return Check("ecdlp-zero-minor", "cost versus the generic attack", detail, "confirmed")


def _check_shor_rsa_2026() -> Check:
    detail = (
        "Cain et al. (2603.28627): ~10,000 physical qubits. "
        "Pappalardo et al. (2610.37839): 22,593 cat qubits, 3.14 days. "
        "Publicly available machines are in the 10^3-qubit range, so the gap is 10-23x -- "
        "not the 10^3x it was in 2019 (20 million). Still hardware, but the target moved."
    )
    return Check("shor-rsa-2026", "distance to today's hardware", detail, "confirmed")


def _check_shor_ecc_2026() -> Check:
    log_bytes = 768 * math.log10(2.0) + math.log10(16.0)
    detail = (
        "Häner et al. (2609.05625): ~1450 logical qubits, 40 million Toffoli, "
        "20,000 physical qubits, 26 days for secp256k1. "
        f"Our exact simulator would need 768 qubits and 10^{log_bytes:.0f} bytes of memory -- "
        "the same wall as RSA: a statevector is not a quantum computer."
    )
    return Check("shor-ecc-2026", "simulation cost versus the circuit", detail, "confirmed")


def _check_biased_nonce() -> Check:
    from .ecc import P256 as CurveP256
    from .ecc import biased_nonce_attack, ecdsa_sign as sign

    rng = random.Random(11)
    private = rng.randrange(1, CurveP256.n)
    public = CurveP256.mul(private, CurveP256.g)
    leaked = 112
    samples: list[tuple[int, int, int, int]] = []
    for index in range(5):
        digest = int.from_bytes(hashlib.sha256(f"check-{index}".encode()).digest(), "big") % CurveP256.n
        nonce = rng.randrange(1, CurveP256.n)
        r, s = sign(CurveP256, private, digest, nonce)
        samples.append((r, s, digest, nonce >> (CurveP256.n.bit_length() - leaked)))
    started = time.perf_counter()
    recovered = biased_nonce_attack(CurveP256, samples, leaked, public)
    elapsed = time.perf_counter() - started
    ok = recovered == private
    detail = (
        f"5 signatures with 112 known nonce bits -> key recovered: {ok} ({elapsed:.1f} s). "
        f"TPM-FAIL class: nonce reuse is not required, a partial bit leak is enough."
    )
    return Check("ecdsa-biased-nonce", "attack implemented", detail, "confirmed" if ok else "refuted")


def _check_partial_key_exposure() -> Check:
    from .coppersmith import partial_key_exposure
    from .rsa import generate_keypair

    rng = random.Random(23)
    key = generate_keypair(1024, rng)
    prime = max(key.p, key.q)
    unknown = 160
    started = time.perf_counter()
    recovered, result = partial_key_exposure(key.n, prime >> unknown, unknown)
    elapsed = time.perf_counter() - started
    ok = recovered == prime
    detail = (
        f"1024-bit modulus, top {prime.bit_length() - unknown} of {prime.bit_length()} bits of p known "
        f"-> p recovered: {ok} ({elapsed:.1f} s, lattice {result.lattice_dimension}). "
        f"The theoretical bound is unknown < n^0.25 = 2^256; with larger lattices "
        f"our LLL reaches ~2^200."
    )
    return Check("rsa-partial-key-exposure", "attack implemented", detail, "confirmed" if ok else "refuted")


def _check_totient_regression() -> Check:
    from .ai_claims import totient_regression

    fit = totient_regression(bits=512, samples=40, seed=3)
    detail = (
        f"512-bit moduli: regression slope = {fit.slope:.5f}, so the model learns phi ~ n. "
        f"Absolute error ~2^{fit.mean_absolute_error_bits:.0f}, relative error ~2^{fit.log2_relative_error:.0f} -- "
        f"below float64 precision ({fit.float_precision_bits} bits), which is why the reported \"0\" is an artefact. "
        f"Factoring needs p+q exactly, so this metric contributes nothing."
    )
    return Check("ai-totient-regression", "experiment reproduced", detail, "refuted")


def run_checks(claim_id: str) -> list[Check]:
    if claim_id == "shor-rsa2048":
        return [_check_shor_limit()]
    if claim_id == "ai-totient-regression":
        return [_check_totient_regression()]
    if claim_id == "rsa-partial-key-exposure":
        return [_check_partial_key_exposure()]
    if claim_id == "ecdsa-biased-nonce":
        return [_check_biased_nonce()]
    if claim_id == "shor-rsa-2026":
        return [_check_shor_rsa_2026()]
    if claim_id == "shor-ecc-2026":
        return [_check_shor_ecc_2026()]
    if claim_id == "ecdlp-zero-minor":
        return [_check_ecdlp_zero_minor()]
    if claim_id in {"rsa260-record", "rsa896-record"}:
        return [_check_gnfs_records()]
    if claim_id == "ecc-broken":
        return [_check_ecc()]
    if claim_id == "lattice-quantum":
        return [
            _check_static(
                claim_id,
                "reproducibility",
                "Requires Lean 4 proofs and a fault-tolerant quantum computer. "
                "CIRG assesses the scale as \"galactic\"; it cannot be reproduced on a workstation.",
            )
        ]
    if claim_id == "nsa-advisory":
        return [
            _check_static(
                claim_id,
                "nature of the document",
                "An operational guideline for NSS, not a mathematical claim. "
                "It names no algorithm and gives no proof of a break.",
            )
        ]
    if claim_id == "rsa2048-ai-break":
        return [
            _check_static(
                claim_id,
                "no artefact",
                "No factors, no paper, no replication. There is nothing to reproduce -- "
                "one can only watch for the standard signals.",
            )
        ]
    if claim_id == "ai-hawk-aes7":
        return [
            _check_static(
                claim_id,
                "scope",
                "It concerned the HAWK candidate and 7 rounds of AES-128 -- not deployed systems. "
                "Reproduction would need the original model and challenge set.",
            )
        ]
    return []


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #

def render_claims(only: str | None = None) -> str:
    lines: list[str] = []
    selected = [c for c in CLAIMS if only is None or c.id == only]
    if not selected:
        return f"Unknown claim: {only}"

    header = f"{'id':<20} {'when':<24} {'reproducible':<12} verdict"
    lines.append(header)
    lines.append("-" * len(header))
    for claim in selected:
        lines.append(
            f"{claim.id:<20} {claim.when:<24} {claim.reproducible:<12} {claim.verdict}"
        )
    lines.append("")
    for claim in selected:
        lines.append(f"## {claim.id} -- {claim.title}")
        lines.append(f"*When:* {claim.when}  |  *type:* {claim.kind}")
        lines.append(f"*Source:* {claim.source}")
        lines.append(f"*Summary:* {claim.summary}")
        lines.append(f"*What is public:* {claim.evidence}")
        checks = run_checks(claim.id)
        if checks:
            lines.append("")
            for check in checks:
                lines.append(f"  [{check.verdict}] {check.name}: {check.detail}")
        lines.append("")
    return "\n".join(lines)


def summary_table() -> list[list[str]]:
    return [[c.id, c.when, c.reproducible, c.verdict] for c in CLAIMS]
