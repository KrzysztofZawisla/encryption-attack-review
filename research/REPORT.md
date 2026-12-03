# Report: what reproduces, what does not, and what it costs

*Status: 3 December 2026. A synthesis of the reproduction work in this repository:
611 papers surveyed, 14 registry claims, 22 methods implemented and tested on
locally generated instances (21 in-repo, plus CADO-NFS for GNFS).*

---

## 1. Why this exists

The question behind this repository: **which published attacks on RSA and elliptic curves
reproduce under controlled conditions, and what do they cost**. The answer has three
layers:

1. **the mathematics** holds (GNFS for RSA, `O(sqrt(n))` for ECDLP),
2. **the implementations** fail regularly and quickly,
3. **quantum** changes the mathematics but has no hardware.

This report separates those layers with numbers. Every method described here is
implemented in `encryption_attack_review/` and mapped to its source in `PAPERS.md`.

---

## 2. What reproduces today -- measured

### RSA (9 instances, 8 reproduced)

| instance | mechanism | time |
|---|---|---|
| `shared-prime-2048` | shared factor, GCD | 0.05 s |
| `wiener-2048` | small `d`, continued fractions | 0.05 s |
| `fermat-1024` | `p` close to `q`, difference of squares | 0.04 s |
| `smooth-pm1-1024` | smooth `p-1` | 0.70 s |
| `coppersmith-1024` | stereotyped message, lattice | 1.04 s |
| `small-e-2048` | `e=3`, no padding, integer root | 2.06 s |
| `small-factor-2048` | 32-bit factor, rho | 3.28 s |
| `toy-n119` | Shor, 21 qubits | 0.29 s |
| `secure-2048` | **control** | reproduces nothing |

Additionally **partial key exposure**: the top 352 of `p`'s 512 bits known -> factor in 1.06 s.

### ECC (5 implementation-level methods)

| method | condition | result |
|---|---|---|
| nonce reuse | two signatures, same `k` | key in 0.03 s |
| biased nonce (HNP) | 112 known `k` bits x 5 signatures | key in 4.5 s |
| Pohlig-Hellman | smooth group order | key in 4 ms (40 bits) |
| small subgroup | no point-order check | key via CRT |
| invalid curve | no `is_on_curve` check | key via CRT, 6 subgroups |

**Common denominator:** every one of these needs a mistake in the key, the protocol or
the implementation. Not one breaks the mathematics.

---

## 3. What is missing -- and why

| direction | status |
|---|---|
| a new classical factoring algorithm | **does not exist**; 611 papers contain not even a pre-claim |
| breaking ECDLP on P-256 | **does not exist**; the only candidate (Mahalanobis, "zero minor") states "no security risk" itself |
| GNFS on RSA-2048 | out of reach: `2.3*10^11 x` the cost of RSA-250, about `6*10^14` core-years |
| RSA-260/896 records | real, but 1993 GNFS on GPUs -- RSA-2048 stays `10^10x` away |

**Measured scaling:** Pollard rho grows with exponent **0.45** (theory: 0.50) -- the
implementation behaves like the algorithm, not like a speed-up.

---

## 4. Quantum -- the only real threat to the mathematics

| paper | claim |
|---|---|
| Gidney 2025 | RSA-2048: **< 1 million** noisy qubits, < 1 week |
| Cain et al. 2026 | **~10,000** reconfigurable atomic qubits |
| Pappalardo et al. 2026 | **22,593** cat qubits, **3.14 days** |
| Häner et al. 2026 | 256-bit ECDLP on secp256k1: **1450** logical, **20,000** physical, **26 days** |

Trend: 20 million (2019) -> 1 million (2025) -> 10^4 (2026). Still hardware that does not
exist, but the gap fell from "10^4x too much" to "10-23x".

**Our simulator** (exact statevector) factors 119 = 7*17 on 21 qubits. For RSA-2048 it
would need 6144 qubits and `10^1851` bytes -- which is why simulation never replaces a
machine.

---

## 5. Claim registry: 14 entries

- **9 confirmed** (with numbers): the RSA-260/896 records, "zero minor" (harmless), biased
  nonce, PKE, the 2025/2026 quantum resources, the simulator ceiling, what ECC really
  lets you reproduce.
- **1 refuted**: the linear regression "learning phi(n)" -- a metric artefact (relative
  error below float precision, absolute error ~2^(bits/2)).
- **4 inconclusive** (no artefact or no hardware): the RSA-2048 rumour, the lattice
  papers, HAWK/7-round AES, the NSA advisory.

The distinction the registry enforces: **a policy signal is not a mathematical proof**,
and **engineering is not a new algorithm**.

---

## 6. External tools and what they add

| tool | what it adds | status |
|---|---|---|
| **CADO-NFS** | GNFS becomes a measurement instead of a model: 24-digit 18.4 s, 34-digit 32.0 s, 40-digit 43.4 s. Bigger runs are a question of time | optional, `scripts/build_cado.sh` |
| **SageMath** | point counting and anomalous-curve discrete logs; MOV/Smart wrappers are not written yet | optional, Docker image |
| **gmpy2** | faster big-integer arithmetic | installed as a dependency of nothing; `numtheory` still uses plain Python ints |
| **fpylll / flatter** | Boneh-Durfee and partial key exposure beyond ~200 unknown bits | not available as a wheel for every platform; conda-forge is the practical route |

What the tools changed: the GNFS figures above are measurements of the real tool rather
than a model, and point counting no longer needs hand-built toy curves.

What they did **not** change: PKE stops at ~200 unknown bits, Coppersmith needs 1024-bit
keys, HNP works on P-256, invalid curve and small subgroup stay at toy scale. Those need
`fpylll`, not CADO.

---

## 7. Three conclusions

1. **There is no mathematical shortcut.** RSA and ECC fall because of mistakes: a bad RNG,
   close factors, missing padding, a repeated or partially known nonce, a missing point
   check. All of those are in this repository, with timings.
2. **Quantum is a migration question, not an attack.** The algorithm is known since 1994,
   the hardware cost fell 1000x in a year, but the machine does not exist. The answer is
   PQC and hybrids, not panic.
3. **The main risk is keys, not algorithms.** Every reproduced RSA instance and every ECC
   method in this repository is a usage error -- exactly like the real incidents (PS3,
   Bitcoin wallets, Polygon MEV, TPM-FAIL).

---

*Every method runs only on instances generated locally for the demonstration. The
repository accepts no external key, certificate or ciphertext.*
