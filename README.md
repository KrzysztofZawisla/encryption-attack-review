# encryption-attack-review

**A reproducibility testbed for published cryptanalytic methods on RSA and elliptic curves.**

The Python package is `encryption_attack_review` (Encryption Attack Review); every command below runs as
`python -m encryption_attack_review ...` from the repository root.

Each module under `encryption_attack_review/` re-implements a method from the literature; each test
instance is a key or curve generated locally so that the published condition holds. The
question this repository asks is not *"can RSA be broken"* but *"do these papers
reproduce, under controlled conditions, and what do they actually cost"*.

- [research/PAPERS.md](research/PAPERS.md) -- every implemented method with its source
- [research/METHODS.md](research/METHODS.md) -- the full catalogue, implemented or not
- [research/REPORT.md](research/REPORT.md) -- what reproduced, what did not, and why

## What this is, and what it is not

It **is**:

- an implementation of published attacks (Wiener, Coppersmith, Hastad, Franklin-Reiter,
  Pollard, Pohlig-Hellman, HNP, invalid curve, Shor, ...),
- a set of generated instances with one documented flaw each, so a method can be checked
  against known ground truth,
- a measurement harness: timings, scaling exponents, and resource comparisons.

It is **not**:

- a tool that takes an external key, certificate or ciphertext,
- a claim that any deployed system is broken,
- a benchmark of "AI versus cryptography" -- the claim registry exists precisely to
  separate such claims from evidence.

## Quick start

```powershell
python -m encryption_attack_review init          # generate the test instances (deterministic from a seed)
python -m encryption_attack_review evaluate      # run the implemented methods; writes results/report.md
python -m encryption_attack_review shor 119 --plot results/shor_119.png
python -m encryption_attack_review pke           # partial key exposure
python -m encryption_attack_review coppersmith   # stereotyped message
python -m encryption_attack_review protocol      # Hastad, common modulus, Franklin-Reiter
python -m encryption_attack_review oracle        # LSB oracle
python -m encryption_attack_review ecc --hnp      # nonce reuse, HNP, smooth order, invalid curve
python -m encryption_attack_review claims        # the claim registry
python -m encryption_attack_review reproduce     # attempt to reproduce each claim
python -m encryption_attack_review bench         # measured scaling
python -m encryption_attack_review gnfs 1234567891   # measure GNFS with CADO-NFS, if installed
python -m encryption_attack_review sage         # point counting / anomalous curves via SageMath (Docker)
python -m encryption_attack_review arxiv         # arXiv survey digest
```

`attack` remains as an alias of `evaluate` for continuity.

Requirements: Python 3.11+ and three runtime packages -- `numpy`, `cryptography`,
`sympy` (`matplotlib` additionally for `--plot`).

No packaging step is needed: run `python -m encryption_attack_review` from the
repository root, or add the checkout to `PYTHONPATH` and call it from anywhere.
`pip install .` also works; it only adds the `encryption_attack_review` console
script.

External tools (optional -- everything else runs without them):

- **CADO-NFS** -- turns GNFS from a model into a measurement. Build it with
  `bash scripts/build_cado.sh` (m4 + GMP + MPFR + CADO, no root needed), or install a
  distribution package and put `cado-nfs.py` on `PATH`. Powers `gnfs N`.
- **SageMath** -- point counting and anomalous-curve discrete logs, used through the
  official Docker image `sagemath/sagemath:latest` (`docker pull`). Powers `sage`.
- **fpylll / flatter** -- fast LLL/BKZ. Without it, partial key exposure stops at ~200
  unknown bits and Boneh-Durfee is out of reach; our exact LLL over `Fraction` covers
  everything else.

Each tool is detected at runtime; when absent, the corresponding command says so and the
rest of the repository is unaffected.

See [AGENTS.md](AGENTS.md) for the repository conventions.

## What the instances look like

Nine instances, each generated from a fixed seed with exactly one planted flaw; `secure-2048`
is the control where no implemented method applies.

```
instance           bits  reproduced  method                           time
coppersmith-1024   1024  yes         Coppersmith (lattice 4, m=1)     1.04 s
fermat-1024        1023  yes         Fermat (p ~ q)                   0.04 s
shared-prime-2048  2048  yes         shared prime (gcd)               0.05 s
wiener-2048        2048  yes         Wiener (small d)                 0.05 s
smooth-pm1-1024    1023  yes         Pollard p-1 (smooth p-1)         0.70 s
small-e-2048       2048  yes         integer 3rd root                 2.06 s
small-factor-2048  2048  yes         Pollard rho (small factor)       3.28 s
toy-n119              7  yes         Shor (21 qubits)                 0.29 s
secure-2048        2047  no          --                               2.07 s
```

Times come from `python -m encryption_attack_review evaluate` and vary slightly between
runs.

The flaw is documented per instance (see `research/report.md` after a run): a shared
factor, a small private exponent, a close `p` and `q`, a smooth `p-1`, a small factor, a
missing padding, or a predictable message shape.

## Reproducing individual papers

```powershell
python -m encryption_attack_review coppersmith   # Coppersmith 1996, stereotyped messages
python -m encryption_attack_review pke           # Coppersmith 1996 / Boneh-Durfee-Frankel 1998
python -m encryption_attack_review protocol      # Hastad 1988; Franklin-Reiter 1993; common modulus
python -m encryption_attack_review oracle        # Ben-Or-Chor-Shamir 1983 (one leaked bit)
python -m encryption_attack_review ecc --hnp     # Boneh-Venkatesan 1996; TPM-FAIL 2020
```

**Coppersmith** recovers a short unknown suffix in 0.8-1.3 s; the cost depends on the known
prefix length, so the implementation starts from the smallest lattice (`m=1`) and widens
only if needed.

**Partial key exposure** recovers a factor from the top 352 of `p`'s 512 bits in ~1 s
(lattice with `beta = 0.5`), without factoring.

**Partial plaintext exposure** needs the low `k > n(1-1/e)` bits; measured boundary on a
256-bit modulus with `e=3`: `k=170` fails, `k=210` succeeds in 0.6 s.

**Protocol methods** recover the plaintext with no factoring at all; the LSB oracle
decrypts in `log2(n)` queries from a single leaked bit.

## Shor simulation

The simulator is literal: it builds the permutation `|y> -> |a*y mod n>`, applies it under
each counting qubit, runs a real inverse QFT and measures. The period comes out of a
continued fraction.

```
n        = 119
factors  = 7 x 17
qubits   = 21  (7 work + 14 counting)
a=43, y=14336, phase=0.875, convergent 7/8, r=8  ->  gcd(43^4-1, 119) = 7
```

`results/shor_119.png` shows eight sharp peaks at multiples of `2^t / r = 2048` -- exactly
where theory puts them.

**Ceiling:** `3L` qubits and `2^(3L)` amplitudes. For RSA-2048 that is 6144 qubits and
`10^1851` bytes -- the reason a statevector simulator cannot stand in for a machine.

## ECC methods

```
1) Smooth-order curve -- Pohlig-Hellman:      key recovered in 4.2 ms
2) P-256 + repeated nonce:                    key recovered in 0.03 s
3) P-256 with a good nonce:                   BSGS needs ~10^39 operations -- infeasible
4) P-256 + partially known nonce (HNP):       5 signatures, 112 known bits -> 4.5 s
```

Plus **invalid curve** and **small subgroup**, both reproducing the published mechanisms
on toy curves built for that purpose.

## Scaling measurements

Pollard rho, time versus factor size (fit in `log2`):

```
factor bits   mean time   expected cost
24            0.001 s     ~2^12 steps
28            0.008 s     ~2^14 steps
32            0.016 s     ~2^16 steps
36            0.047 s     ~2^18 steps

fitted exponent: 0.45   (theory: 0.50, i.e. sqrt(p))
```

GNFS model (`L[1/3, 1.923]`), calibrated on RSA-250 = 2700 core-years:

```
bits    relative to RSA-250   core-years
829     1.0                   2.7e3
896     6.7                   1.8e4
1024    2.0e2                 5.4e5
2048    2.3e11                6.3e14
```

Measured with CADO-NFS on this machine (`python -m encryption_attack_review gnfs N`):

```
40-digit semiprime    43.4 s
34-digit semiprime    32.0 s
24-digit semiprime    18.4 s
```

These are measurements of the real tool, not the model above.

## Claim registry

Fourteen claims from the 2026 news cycle, each with a source and a check:

```
9 confirmed   1 refuted   4 inconclusive
```

`python -m encryption_attack_review reproduce` runs what can be checked on a workstation and states
explicitly what cannot. The distinction it enforces: **a policy signal is not a
mathematical proof**, and **engineering is not a new algorithm**.

## Structure

```
encryption_attack_review/
  numtheory.py     arithmetic, primes, continued fractions, rho, p-1, Fermat
  rsa.py           key generation (including flawed keys) + hybrid RSA-OAEP + AES-GCM
  attacks.py       the classical method suite
  coppersmith.py   small roots (exact LLL over fractions)
  rsa_protocol.py  Hastad, common modulus, Franklin-Reiter
  oracles.py       chosen-ciphertext (LSB oracle) methods
  challenges.py    instance ladder: build, reproduce, report
  shor.py          exact statevector simulator
  ecc.py           curves, ECDSA, ECDH, BSGS, Pohlig-Hellman, invalid curve
  scaling.py       cost models and measurements
  claims.py        claim registry + reproduction checks
  ai_claims.py     falsification harness for AI-flavoured claims
  arxiv.py         arXiv API client (no dependencies)
  survey.py        literature survey and digest
  estimate.py      published resource estimates
  cli.py           python -m encryption_attack_review ...
tests/             79 tests, ~63 s
research/          papers, methods, report, survey
challenges/        generated instances (gitignored), reproducible from a seed
results/           reports and plots (gitignored)
```

## Tests

```powershell
python -m pytest -q
# 79 passed in ~63s
```

The tests check `n*G = O` for P-256, every method against the instance built for it, and
that `secure-2048` **reproduces nothing** -- the negative control.

## Secret scanning

```powershell
python scripts/scan_secrets.py
```

Runs [gitleaks](https://github.com/gitleaks/gitleaks) over both the git history and the
working tree, with findings redacted so a report can be shared safely. Exit code is 0 when
clean, 1 on findings, 2 when gitleaks is missing. `--report results/gitleaks.json` writes a
JSON report per pass; `--no-history` or `--history-only` narrows the scan.

## Scope and ethics

- Every instance is generated locally from a fixed seed; no external key, certificate or
  ciphertext is accepted.
- The repository exists to check published methods, not to attack systems.
- The Shor simulator is mathematics on a CPU, not a quantum computer.
- Numbers for large-scale Shor and GNFS come from the literature; they are cited, not
  measured here.

## References

- Shor, *Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms* (1994)
- Gidney, *How to factor 2048 bit RSA integers with less than a million noisy qubits* (2025) -- [arXiv:2505.15917](https://arxiv.org/abs/2505.15917)
- Regev, *An Efficient Quantum Factoring Algorithm* (2023) -- [arXiv:2308.06572](https://arxiv.org/abs/2308.06572)
- Coppersmith, *Finding a small root of a univariate modular equation* (1996)
- Wiener, *Cryptanalysis of short RSA secret exponents* (1990)
- Boneh & Venkatesan, *Hardness of computing the most significant bits of secret keys* (1996)
- Moghimi et al., *TPM-FAIL: TPM meets Timing and Lattice Attacks* (2019) -- [arXiv:1911.05673](https://arxiv.org/abs/1911.05673)
- CIRG, *Initial Assessment of Anthropic's Findings on Lattice Cryptography* (2026) -- [cirg.org](https://cirg.org/statements/1/)
