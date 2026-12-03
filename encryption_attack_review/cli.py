"""Command line interface: ``python -m encryption_attack_review <command>``."""

from __future__ import annotations

import argparse
import hashlib
import random
import shutil
import sys
import time
from pathlib import Path

from .challenges import (
    DEFAULT_SEED,
    ChallengeReport,
    attack_challenge,
    build_ladder,
    load_ladder,
    render_report,
)
from .claims import CLAIMS, render_claims, run_checks
from .coppersmith import partial_key_exposure, stereotyped_message_attack
from .ecc import (
    P256,
    biased_nonce_attack,
    build_smooth_curve,
    ecdsa_sign,
    ecies_decrypt,
    ecies_encrypt,
    nonce_reuse_recover,
    pohlig_hellman,
)
from .estimate import render_estimates
from .oracles import lsb_oracle_attack
from .rsa import generate_keypair, generate_small_e_keypair
from .rsa_protocol import common_modulus, franklin_reiter, hastad_broadcast
from .scaling import gnfs_core_years, gnfs_ratio, benchmark_rho, rho_exponent_fit
from .shor import ShorError, ShorSimulator, classical_order, factor_with_shor
from .survey import DIGEST_PATH, load_or_fetch, render_survey


# --------------------------------------------------------------------------- #
# Pretty printing
# --------------------------------------------------------------------------- #

def _table(headers: list[str], rows: list[list[str]], align: str | None = None) -> str:
    align = align or "l" + "r" * (len(headers) - 1)
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    lines = []
    for row in [headers, *rows]:
        cells = []
        for i, cell in enumerate(row):
            cells.append(cell.rjust(widths[i]) if align[i] == "r" else cell.ljust(widths[i]))
        lines.append("  ".join(cells))
    lines.insert(1, "  ".join("-" * w for w in widths))
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #

def cmd_init(args: argparse.Namespace) -> int:
    root = Path(args.dir)
    if root.exists() and any(root.iterdir()):
        if not args.force:
            print(f"{root} already contains test instances; use --force to regenerate.")
            return 1
        shutil.rmtree(root)
    started = time.perf_counter()
    ladder = build_ladder(root, seed=args.seed)
    print(f"Built {len(ladder)} test instances in {time.perf_counter() - started:.1f}s -> {root}")
    for challenge in ladder:
        print(f"  {challenge.name:<20} {challenge.bits:>5} bit   e={challenge.e}")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    ladder = load_ladder(Path(args.dir))
    if not ladder:
        print(f"No instances in {args.dir}. Run: python -m encryption_attack_review init")
        return 1
    rows = [
        [
            c.name,
            str(c.bits),
            str(c.e) if c.e < 10**6 else f"{c.e.bit_length()}-bit e",
            c.wrapping,
            c.weakness,
        ]
        for c in ladder
    ]
    print(_table(["name", "bits", "e", "wrapping", "planted flaw"], rows))
    return 0


def cmd_attack(args: argparse.Namespace) -> int:
    ladder = load_ladder(Path(args.dir))
    if not ladder:
        print(f"No instances in {args.dir}. Run: python -m encryption_attack_review init")
        return 1

    if args.names:
        wanted = set(args.names)
        selected = [c for c in ladder if c.name in wanted]
        missing = wanted - {c.name for c in selected}
        if missing:
            print(f"Unknown instance(s): {', '.join(sorted(missing))}")
            return 1
    else:
        selected = ladder

    reports: list[ChallengeReport] = []
    for challenge in selected:
        report = attack_challenge(
            challenge,
            shor_max_qubits=args.max_qubits,
            shor_seed=args.shor_seed,
        )
        reports.append(report)
        status = "reproduced" if report.ok else "not reproduced"
        method = report.method or "--"
        print(f"[{status:^14}] {report.name:<20} {report.seconds:7.2f}s  {method}")
        if report.flag:
            print(f"           {report.flag}")

    print()
    rows = [
        [r.name, str(r.bits), "yes" if r.ok else "no", r.method or "--", f"{r.seconds:.2f}s"]
        for r in reports
    ]
    print(_table(["instance", "bits", "reproduced", "method", "time"], rows))

    if args.report:
        target = Path(args.report)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(render_report(reports) + "\n", encoding="utf-8")
        print(f"\nReport written to {target}")

    # Exit non-zero only if something that *should reproduce* did not.
    expected = {c.name for c in selected if c.hint != "none"}
    failures = [r.name for r in reports if not r.ok and r.name in expected]
    return 1 if failures else 0


def cmd_shor(args: argparse.Namespace) -> int:
    n = args.n
    try:
        run = factor_with_shor(
            n,
            rng=random.Random(args.seed),
            max_qubits=args.max_qubits,
            attempts=args.attempts,
        )
    except ShorError as exc:
        print(f"error: {exc}")
        return 1

    print(f"n              = {n}")
    print(f"factors        = {run.factors[0]} x {run.factors[1]}")
    print(f"qubits         = {run.qubits}  ({run.work_qubits} work + {run.counting_qubits} counting)")
    print(f"attempts       = {len(run.attempts)}")
    print(f"wall clock     = {run.seconds:.2f}s")
    print()
    print(_table(
        ["#", "a", "y", "phase", "convergent", "r", "note"],
        [
            [
                str(e["attempt"]),
                str(e["a"]),
                str(e.get("y", "-")),
                f"{e['phase']:.4f}" if e.get("phase") is not None else "-",
                e.get("convergent", "-"),
                str(e.get("r", "-")),
                e.get("note", "factor" if e.get("factor") else ""),
            ]
            for e in run.attempts
        ],
    ))

    if args.plot:
        success = next((e for e in run.attempts if e.get("factor")), run.attempts[-1])
        a = success["a"]
        sim = ShorSimulator(n, max_qubits=args.max_qubits)
        sim.run(a, random.Random(args.seed))
        _plot_distribution(n, a, sim, Path(args.plot), classical_order(a, n))
        print(f"\nDistribution plot -> {args.plot}")
    return 0


def _plot_distribution(n: int, a: int, sim: ShorSimulator, path: Path, r: int | None) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np

    probs = sim.probabilities()
    path.parent.mkdir(parents=True, exist_ok=True)
    fig, ax = plt.subplots(figsize=(11, 4.2), dpi=140)
    ax.vlines(np.arange(len(probs)), 0, probs, linewidth=0.6, color="#3b6ea5")
    ax.set_xlabel("measured counting register value  y")
    ax.set_ylabel("P(y)")
    title = f"Shor(n={n}), a={a}"
    if r:
        title += f", true order r={r}"
    ax.set_title(title)
    if r:
        m = len(probs)
        peaks = [k * m // r for k in range(r) if k * m // r < m]
        for peak in peaks:
            ax.axvline(peak, color="#c0392b", linewidth=0.8, linestyle="--", alpha=0.55)
    ax.margins(x=0)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def cmd_estimate(args: argparse.Namespace) -> int:
    print(render_estimates())
    return 0


def cmd_claims(args: argparse.Namespace) -> int:
    print(render_claims(args.id))
    return 0


def cmd_reproduce(args: argparse.Namespace) -> int:
    selected = [c for c in CLAIMS if args.id is None or c.id == args.id]
    if not selected:
        print(f"Unknown claim: {args.id}")
        return 1
    counts = {"confirmed": 0, "refuted": 0, "inconclusive": 0, "partial": 0}
    for claim in selected:
        print(f"\n=== {claim.id} — {claim.title}")
        print(f"    type: {claim.kind} | reproducible: {claim.reproducible} | verdict: {claim.verdict}")
        checks = run_checks(claim.id)
        if not checks:
            print("    no automated check for this claim")
        for check in checks:
            counts[check.verdict] = counts.get(check.verdict, 0) + 1
            print(f"    [{check.verdict}] {check.name}")
            print(f"      {check.detail}")
    print("\nSummary:", ", ".join(f"{k}={v}" for k, v in counts.items() if v))
    return 0


def cmd_ecc(args: argparse.Namespace) -> int:
    rng = random.Random(args.seed)

    print("1) Smooth-order curve — Pohlig-Hellman")
    curve, order = build_smooth_curve(args.bits, bound=512, rng=rng)
    secret = rng.randrange(1, order)
    public = curve.mul(secret, curve.g)
    started = time.perf_counter()
    recovered = pohlig_hellman(curve, curve.g, public, order)
    elapsed = time.perf_counter() - started
    print(f"   p = {curve.p.bit_length()} bits, order = {order.bit_length()} bits, smooth")
    print(f"   key recovered: {recovered == secret}  ({elapsed * 1000:.1f} ms)")

    print("\n2) P-256 + repeated nonce in ECDSA — signature attack")
    private = rng.randrange(1, P256.n)
    public_point = P256.mul(private, P256.g)
    flag = b"FLAG{ecc_nonce_reuse_works}"
    blob = ecies_encrypt(P256, public_point, flag, rng)
    digest_a = int.from_bytes(hashlib.sha256(b"przelew 100").digest(), "big")
    digest_b = int.from_bytes(hashlib.sha256(b"przelew 900").digest(), "big")
    nonce = rng.randrange(1, P256.n)
    sig_a = ecdsa_sign(P256, private, digest_a, nonce)
    sig_b = ecdsa_sign(P256, private, digest_b, nonce)
    started = time.perf_counter()
    recovered_private, recovered_nonce = nonce_reuse_recover(P256, digest_a, digest_b, sig_a, sig_b)
    elapsed = time.perf_counter() - started
    plaintext = ecies_decrypt(P256, recovered_private, blob)
    print(f"   private key recovered: {recovered_private == private}  ({elapsed * 1000:.1f} ms)")
    print(f"   decrypted message: {plaintext.decode()}")

    print("\n3) P-256 with a good nonce — control case")
    print(f"   ECDLP on P-256: BSGS needs ~2^{P256.n.bit_length() // 2} steps, about 10^{P256.n.bit_length() // 2 * 0.301:.0f} operations")
    print("   That is as hard as guessing an AES-128 key. Not feasible.")

    if args.hnp:
        print("\n4) P-256 + partially known nonce (HNP lattice attack)")
        hnp_rng = random.Random(args.seed + 1)
        secret = hnp_rng.randrange(1, P256.n)
        public_point = P256.mul(secret, P256.g)
        leaked = args.leaked
        samples: list[tuple[int, int, int, int]] = []
        for index in range(args.samples):
            digest = int.from_bytes(hashlib.sha256(f"tx-{index}".encode()).digest(), "big") % P256.n
            nonce = hnp_rng.randrange(1, P256.n)
            r, s = ecdsa_sign(P256, secret, digest, nonce)
            samples.append((r, s, digest, nonce >> (P256.n.bit_length() - leaked)))
        started = time.perf_counter()
        recovered_hnp = biased_nonce_attack(P256, samples, leaked, public_point)
        elapsed = time.perf_counter() - started
        print(f"   {args.samples} signatures, {leaked} known nonce bits each")
        print(f"   key recovered: {recovered_hnp == secret}  ({elapsed:.1f} s)")
        print("   This is the TPM-FAIL family: a few leaked bits per signature are enough.")
    return 0


def cmd_bench(args: argparse.Namespace) -> int:
    print("Pollard rho — measuring the slope (theory: 0.5, i.e. sqrt(p))")
    measurements = benchmark_rho(sizes=(24, 28, 32, 36), repeats=2)
    rows = [
        [str(m.factor_bits), f"{m.seconds:.3f} s", f"~2^{m.factor_bits // 2} steps (theory)"]
        for m in measurements
    ]
    print(_table(["factor bits", "mean time", "expected cost"], rows))
    print(f"\nFitted exponent (log2 time per bit): {rho_exponent_fit(measurements):.2f} — theory: 0.50")

    print("\nGNFS model (L[1/3, 1.923]), calibrated on RSA-250 = 2700 core-years")
    bits = (829, 862, 896, 1024, 2048, 3072, 4096)
    rows = [[str(b), f"{gnfs_ratio(b):.2e}", f"{gnfs_core_years(b):.2e}"] for b in bits]
    print(_table(["bits", "relative to RSA-250", "core-years"], rows))
    return 0


def cmd_arxiv(args: argparse.Namespace) -> int:
    papers = load_or_fetch(refresh=args.refresh, max_results=args.max_results)
    if not papers:
        print("No cache and no network — nothing to render.")
        return 1
    DIGEST_PATH.parent.mkdir(parents=True, exist_ok=True)
    DIGEST_PATH.write_text(render_survey(papers), encoding="utf-8")
    print(f"{len(papers)} papers -> {DIGEST_PATH}")
    return 0


def cmd_coppersmith(args: argparse.Namespace) -> int:
    rng = random.Random(args.seed)
    key = generate_small_e_keypair(args.bits, rng, e=3)
    prefix = b"FLAG{"
    secret = rng.getrandbits(8 * args.unknown)
    message = prefix + secret.to_bytes(args.unknown, "big")
    ciphertext = pow(int.from_bytes(message, "big"), 3, key.n)

    print(f"modulus        = {key.n.bit_length()} bits, e = 3, no padding")
    print(f"message        = {prefix.decode()}… (known) || {args.unknown} B (unknown)")
    started = time.perf_counter()
    root, result = stereotyped_message_attack(
        key.n, 3, ciphertext, prefix, args.unknown, m=args.m, t=1
    )
    elapsed = time.perf_counter() - started
    print(f"lattice        = {result.lattice_dimension} vectors, m = {result.m}")
    print(f"unknown bits   = {8 * args.unknown}")
    print(f"recovered      = {root == secret}  ({elapsed:.2f} s)")
    if root is not None:
        print(f"recovered suffix (hex): {root.to_bytes(args.unknown, 'big').hex()}")
    return 0 if root == secret else 1


def cmd_pke(args: argparse.Namespace) -> int:
    rng = random.Random(args.seed)
    key = generate_keypair(args.bits, rng)
    prime = max(key.p, key.q)
    unknown = args.unknown
    prefix = prime >> unknown
    known_bits = prime.bit_length() - unknown

    print(f"modulus        = {key.n.bit_length()} bits")
    print(f"factor p       = {prime.bit_length()} bits, top {known_bits} known, {unknown} unknown")
    started = time.perf_counter()
    recovered, result = partial_key_exposure(key.n, prefix, unknown)
    elapsed = time.perf_counter() - started
    print(f"lattice        = {result.lattice_dimension} vectors, beta={0.5}")
    print(f"recovered p    = {recovered == prime}  ({elapsed:.2f} s)")
    print("Theory: knowing more than half of p is enough (unknown bits < n^0.25).")
    return 0 if recovered == prime else 1


def cmd_protocol(args: argparse.Namespace) -> int:
    rng = random.Random(args.seed)

    print("1) Hastad broadcast — the same message to 3 recipients, e = 3")
    message = rng.getrandbits(120)
    keys = [generate_keypair(1024, rng) for _ in range(3)]
    ciphertexts = [pow(message, 3, key.n) for key in keys]
    recovered = hastad_broadcast(ciphertexts, [key.n for key in keys], 3)
    print(f"   message recovered: {recovered == message}")

    print("\n2) Common modulus — one modulus, two exponents")
    key = keys[0]
    secret = rng.getrandbits(500)
    first, second = pow(secret, 17, key.n), pow(secret, 65537, key.n)
    print(f"   message recovered: {common_modulus(first, 17, second, 65537, key.n) == secret}")

    print("\n3) Franklin-Reiter — two affinely related messages, e = 3")
    base = rng.getrandbits(400)
    alpha, beta = 7, 11
    linked = alpha * base + beta
    print(
        "   message recovered: "
        f"{franklin_reiter(key.n, 3, pow(base, 3, key.n), pow(linked, 3, key.n), alpha, beta) == base}"
    )
    print("\nAll three work without factoring — these are protocol bugs, not key bugs.")
    return 0


def cmd_oracle(args: argparse.Namespace) -> int:
    rng = random.Random(args.seed)
    key = generate_keypair(256, rng)
    message = rng.randrange(2, key.n - 1)
    ciphertext = pow(message, key.e, key.n)
    private = key.d
    calls = 0

    def oracle(value: int) -> int:
        nonlocal calls
        calls += 1
        return pow(value, private, key.n) & 1

    started = time.perf_counter()
    result = lsb_oracle_attack(key.n, key.e, ciphertext, oracle)
    elapsed = time.perf_counter() - started

    print(f"modulus       = {key.n.bit_length()} bits")
    print(f"oracle        = 1 bit (lsb of the decryption)")
    print(f"queries       = {result.queries}")
    print(f"message recovered = {result.value == message}  ({elapsed:.2f} s)")
    print("One bit per query is enough — the core of Bleichenbacher and Manger attacks.")
    return 0 if result.value == message else 1


def cmd_gnfs(args: argparse.Namespace) -> int:
    from .gnfs import available, factor_with_cado

    number = int(args.number, 0)
    if not available():
        print("CADO-NFS not found.")
        print("Install it:  bash scripts/build_cado.sh   (no root required)")
        return 1

    started = time.perf_counter()
    try:
        result = factor_with_cado(number, timeout=args.timeout)
    except (RuntimeError, ValueError) as exc:
        print(f"Cannot measure this number: {exc}")
        return 1
    elapsed = time.perf_counter() - started

    print(f"n        = {number}")
    print(f"factors  = {' * '.join(str(f) for f in result.factors)}")
    print(f"measured = {result.seconds:.2f} s  (wall clock {elapsed:.2f} s)")
    print("This is a measurement, not the GNFS model from `bench --gnfs`.")
    return 0


SAGE_DEMO = """
print("version:", version())
E = EllipticCurve(GF(1009), [1, 0])
print("order_GF1009_y2_x3_plus_x:", E.cardinality())

p = 101
found = None
for a in range(1, 60):
    for b in range(1, 60):
        try:
            C = EllipticCurve(GF(p), [a, b])
        except Exception:
            continue
        if C.cardinality() == p:
            found = (a, b)
            break
    if found:
        break
print("anomalous_curve_over_101:", found)
if found:
    C = EllipticCurve(GF(p), [found[0], found[1]])
    P = C.random_point()
    d = int(ZZ.random_element(2, p))
    Q = d * P
    print("smart_discrete_log_ok:", int(Q.log(P)) == d)
"""


def cmd_sage(args: argparse.Namespace) -> int:
    from .sage import available, run_sage

    if not available():
        print("SageMath not available.")
        print("Fetch the image:  docker pull sagemath/sagemath:latest")
        return 1

    print(run_sage(SAGE_DEMO, timeout=args.timeout))
    print("Point counting and anomalous-curve logs come from Sage;")
    print("the repository's own ECC methods stay in `ecc`.")
    return 0


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="encryption_attack_review",
        description="Reproducibility testbed for published RSA/ECC cryptanalytic methods (self-generated instances only).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="generate the test instances")
    init.add_argument("--dir", default="challenges")
    init.add_argument("--seed", type=int, default=DEFAULT_SEED)
    init.add_argument("--force", action="store_true")
    init.set_defaults(func=cmd_init)

    ls = sub.add_parser("list", help="list the generated test instances")
    ls.add_argument("--dir", default="challenges")
    ls.set_defaults(func=cmd_list)

    attack = sub.add_parser(
        "evaluate",
        aliases=["attack"],
        help="run the published methods against the generated test instances",
    )
    attack.add_argument("names", nargs="*", help="instance names (default: all)")
    attack.add_argument("--dir", default="challenges")
    attack.add_argument("--report", default="results/report.md")
    attack.add_argument("--max-qubits", type=int, default=22)
    attack.add_argument("--shor-seed", type=int, default=0xC0FFEE)
    attack.set_defaults(func=cmd_attack)

    shor = sub.add_parser("shor", help="factor a number with the quantum simulator")
    shor.add_argument("n", type=int)
    shor.add_argument("--max-qubits", type=int, default=22)
    shor.add_argument("--attempts", type=int, default=24)
    shor.add_argument("--seed", type=int, default=7)
    shor.add_argument("--plot", default=None)
    shor.set_defaults(func=cmd_shor)

    estimate = sub.add_parser("estimate", help="what RSA-2048 would actually cost")
    estimate.set_defaults(func=cmd_estimate)

    claims = sub.add_parser("claims", help="registry of live claims about RSA/ECC breaks")
    claims.add_argument("id", nargs="?", default=None)
    claims.set_defaults(func=cmd_claims)

    reproduce = sub.add_parser("reproduce", help="attempt to reproduce each claim")
    reproduce.add_argument("id", nargs="?", default=None)
    reproduce.set_defaults(func=cmd_reproduce)

    ecc = sub.add_parser("ecc", help="implemented methods on elliptic curves")
    ecc.add_argument("--bits", type=int, default=40)
    ecc.add_argument("--seed", type=int, default=11)
    ecc.add_argument("--hnp", action="store_true", help="also run the biased-nonce lattice attack")
    ecc.add_argument("--samples", type=int, default=5)
    ecc.add_argument("--leaked", type=int, default=112)
    ecc.set_defaults(func=cmd_ecc)

    bench = sub.add_parser("bench", help="measure attack scaling")
    bench.set_defaults(func=cmd_bench)

    arxiv = sub.add_parser("arxiv", help="arXiv survey of RSA/ECC attack methods")
    arxiv.add_argument("--refresh", action="store_true", help="hit the arXiv API again")
    arxiv.add_argument("--max-results", type=int, default=30)
    arxiv.set_defaults(func=cmd_arxiv)

    coppersmith = sub.add_parser("coppersmith", help="recover a short unknown suffix of an RSA message")
    coppersmith.add_argument("--bits", type=int, default=1024)
    coppersmith.add_argument("--unknown", type=int, default=8, help="bytes of unknown suffix")
    coppersmith.add_argument("--m", type=int, default=1, help="lattice parameter (1 is enough below n^(1/e))")
    coppersmith.add_argument("--seed", type=int, default=42)
    coppersmith.set_defaults(func=cmd_coppersmith)

    pke = sub.add_parser("pke", help="partial key exposure: recover a factor from known bits of p")
    pke.add_argument("--bits", type=int, default=1024)
    pke.add_argument("--unknown", type=int, default=160, help="unknown low bits of p")
    pke.add_argument("--seed", type=int, default=42)
    pke.set_defaults(func=cmd_pke)

    protocol = sub.add_parser("protocol", help="Hastad, common modulus and Franklin-Reiter demos")
    protocol.add_argument("--seed", type=int, default=42)
    protocol.set_defaults(func=cmd_protocol)

    oracle = sub.add_parser("oracle", help="LSB oracle attack: one leaked bit decrypts")
    oracle.add_argument("--seed", type=int, default=42)
    oracle.set_defaults(func=cmd_oracle)

    gnfs = sub.add_parser("gnfs", help="measure GNFS with CADO-NFS (external tool)")
    gnfs.add_argument("number", help="integer to factor, decimal or 0x-prefixed")
    gnfs.add_argument("--timeout", type=float, default=1800.0, help="seconds before giving up")
    gnfs.set_defaults(func=cmd_gnfs)

    sage = sub.add_parser("sage", help="point counting and anomalous curves via SageMath (Docker)")
    sage.add_argument("--timeout", type=float, default=600.0, help="seconds before giving up")
    sage.set_defaults(func=cmd_sage)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
