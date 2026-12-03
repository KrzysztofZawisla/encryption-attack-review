# How RSA and ECC get broken -- a map from arXiv

*Status: 3 December 2026. Source: 611 unique papers from 29 arXiv API queries
(`python scripts/survey.py --refresh`). Full list in `ARXIV_SURVEY.md`, cache in
`arxiv_cache.json`.*

## How to read this map

Every attack family is described by three numbers that must be kept apart:

1. **complexity** -- does it change the exponent or the constant,
2. **scale** -- what it was demonstrated on (toy / record / theory),
3. **reproducibility here** -- can it be checked on this machine.

Headlines conflate the three. Below they are separated.

---

## 1. RSA, classical

**The only real tool is GNFS.** Everything else (Coppersmith, padding attacks,
side-channels) works on *implementations*, not on the problem.

| direction | what arXiv says | assessment |
|---|---|---|
| GNFS / QS on GPUs | **CUDA-MPQS**: a GPU-resident self-initialising quadratic sieve, **RSA-155** factored ([2610.07126](https://arxiv.org/abs/2610.07126)) | engineering, not mathematics |
| Coppersmith / small roots | classic; useful against implementation bugs (small `e`, partial keys) | works, but on bugs |
| "cyclic structure of generators mod p" | **2603.09345**: factoring RSA is **equivalent** to computing `T(p)` -- but under an **unproven assumption** about primes of the form `2^i N^j + 1` | not actionable: a conditional equivalence, not an algorithm |
| Bleichenbacher | **2611.20277**: a bit-by-bit oracle attack given partial message knowledge | implementation-level |

**Conclusion:** no new exponent. Records grow because of GPUs and automation, not
mathematics.

---

## 2. RSA, quantum -- here the trend is real and fast

2026 produced a series of papers that **cut resource estimates** -- the most interesting
part of this survey.

| paper | claim |
|---|---|
| [2603.28627](https://arxiv.org/abs/2603.28627) Cain et al. | Shor feasible with **~10,000 reconfigurable atomic qubits** |
| [2610.37839](https://arxiv.org/abs/2610.37839) Pappalardo et al. | Shor on cat qubits: **22,593 qubits, RSA-2048 in 3.14 days**, mapped onto a chip |
| [2611.08907](https://arxiv.org/abs/2611.08907) Sharma, Lau | **fewer Toffoli gates** via shared lookups |
| [2610.06733](https://arxiv.org/abs/2610.06733) Van Kirk, Gidney | **streaming Regev** -- removes its main drawback (memory) |
| [2604.06319](https://arxiv.org/abs/2604.06319) Mundada et al. | heterogeneous architectures: **138x fewer physical qubits** |
| [2607.14082](https://arxiv.org/abs/2607.14082) Zhang et al. | Shor for RSA-2048 and P-256 **formalised in Lean** by agents |

**What it means:** the algorithm is known since 1994, and resource engineering went from
"20 million qubits / 8 h" (Gidney-Ekera 2019) through "< 1 million / a week" (Gidney 2025)
to "~10^4-2*10^4 qubits" in 2026. Still **hardware that does not exist** -- but the target
now sounds like engineering, not physics.

---

## 3. ECC, classical

Generic attacks: `O(sqrt(n))` (rho, BSGS). Structural: Pohlig-Hellman (smooth order),
MOV (small embedding degree), Smart (anomalous curves), Gaudry/Diem index calculus.

| direction | what arXiv says | assessment |
|---|---|---|
| **"guess and determine"** | [2607.09814](https://arxiv.org/abs/2607.09814) Mahalanobis: ECDLP reduced to finding a **zero minor** of a matrix | **verified: not a threat.** The author writes "poses no security risk"; Table 2 gives 2^104 for a 102-bit p (rho: 2^51). Cost grows linearly in log2 p -> exhaustive search |
| ECDSA nonce | [2611.18449](https://arxiv.org/abs/2611.18449) and [2611.37502](https://arxiv.org/abs/2611.37502): the `A*` assumption for deterministic ECDSA (RFC 6979) | real, but needs an implementation weakness |
| nonce collisions in the wild | [2605.21498](https://arxiv.org/abs/2605.21498): nonce collisions **compromise Polygon MEV searchers** | confirms: usage breaks, not mathematics |

**Conclusion:** no paper solves ECDLP on P-256. The only reproducible breaks are usage
errors (nonces), exactly as in `encryption_attack_review ecc`.

---

## 4. ECC, quantum

| paper | claim |
|---|---|
| [2609.05625](https://arxiv.org/abs/2609.05625) Häner et al. | **256-bit ECDLP on secp256k1**: ~1450 logical qubits, 40 million Toffoli, **20,000 physical qubits, 26 days** (trapped ion) |
| [2609.09582](https://arxiv.org/abs/2609.09582) Long et al. | **ECDSA.Fail** -- an open leaderboard for point-addition optimisation, humans + agents |
| [2609.28882](https://arxiv.org/abs/2609.28882) | record-and-replay arithmetic for secp256k1 |
| [2606.02235](https://arxiv.org/abs/2606.02235) Schrottenloher | optimised point-addition circuits |
| [2603.28846](https://arxiv.org/abs/2603.28846) Babbush et al. | resources for cryptocurrencies + migration strategy |

**Methodological curiosity:** ECDSA.Fail is "open autoresearch" -- a public leaderboard
with evaluator verification. That is exactly the mechanism the RSA rumour lacked: **a
cheap, independent verifier**.

---

## 5. What can be reproduced in this repository

| claim | reproducible? | missing |
|---|---|---|
| ECDSA nonce reuse / collisions | **yes, already implemented** | -- |
| Pohlig-Hellman on a smooth order | **yes, already implemented** | -- |
| Shor for small N | **yes, already implemented** (to 21 qubits) | -- |
| Coppersmith (small roots, stereotyped messages) | **yes, implemented** | -- |
| "zero minor" by Mahalanobis | **partially** | an implementation + a test on 20-40-bit curves |
| GNFS on small numbers | **yes, measured** | `CADO-NFS` (built locally) -- 24-40 digit numbers factor in 18-43 s |
| Quantum resource estimates (10^4-2*10^4 qubits) | **no** | a circuit simulator + QEC models |
| RSA-155/260/896 records | **no** | GPU-years |

---

## 6. External tools and what they add

1. **CADO-NFS** -- turns GNFS measurements on: 24-40 digit numbers factor in 18-43 s.
   Build it with `scripts/build_cado.sh` (no root required) or install a distribution
   package. The 60-90 digit target is a matter of running time, not of setup.
2. **SageMath** -- point counting and anomalous-curve discrete logs, used through the
   official Docker image `sagemath/sagemath:latest`. MOV/Smart wrappers are still to write.
3. **gmpy2** -- faster big-integer arithmetic; `numtheory.py` currently uses plain Python
   integers, so this is optional.
4. **fplll / fpylll** -- fast LLL/BKZ. Without it, PKE stops at ~200 unknown bits and
   Boneh-Durfee is out of reach; conda-forge is the practical route.

Optional: **qiskit** -- only for noisy circuits; the exact statevector simulator is
enough to verify the algorithm.

---

## 7. What arXiv does *not* contain

- **A new classical factoring algorithm.** A targeted sweep of 128 papers from the
  `algorithms` theme ("polynomial time", "subexponential", "improved complexity") produced
  two candidates and zero breakthroughs:
  - [2611.34242](https://arxiv.org/abs/2611.34242) "Deterministic integer factorization
    from abundance decisions" -- an **equivalence**: if deciding abundance were in P, so
    would factoring. It gives no algorithm for abundance.
  - [2507.07055](https://arxiv.org/abs/2507.07055) "Integer Factorization: Another
    perspective" -- a reformulation (L1 spaces, matrices) with no new complexity.
- **An ECDLP break on P-256/secp256k1.** There are algorithm claims (Mahalanobis), but no
  demonstration on real parameters.
- **A public RSA-2048 break.** Independently confirmed by the rumour analysis.

---

## 8. AI and RSA/ECC -- a negative result

Of 611 papers (79 under `AI-cryptanalysis`), only five titles connect AI with
RSA/ECC/factoring:

| paper | claim | verdict |
|---|---|---|
| [2507.06706](https://arxiv.org/abs/2507.06706) | linear regression "approximates phi(n)" | **refuted** -- the regression learns phi ~ n, absolute error ~2^(bits/2); factoring needs p+q exactly |
| [2607.14082](https://arxiv.org/abs/2607.14082) | Shor formalised in Lean | verification, not an attack |
| 3 side-channel papers | defences against ML attacks | not about breaking RSA/ECC |

The newest work says the same. [2612.00760](https://arxiv.org/abs/2612.00760) ("Post-AI
Cryptography", 1 December 2026) lists the 2026 AI results -- the HAWK withdrawal, the
7-round AES-128 improvement, quasi-polynomial quantum algorithms for small lattices --
and states plainly that **none of them threatens a deployed standard**.

**Conclusion:** AI did not break RSA or ECC. It changed two things: the speed at which
attacks on *reduced* variants are found, and the cost of engineering (GPU ports,
formalisation, circuit optimisation). That is real, but it is not breaking mathematics.

---

## 9. Post-quantum crypto -- where the attention moved

The survey was extended with **116 papers** under `PQC-attacks`:

| family | attack status | examples |
|---|---|---|
| **lattices** (ML-KEM, ML-DSA) | no break of the standard; attacks on reduced parameters, decoding failures, side-channels | [2407.06942](https://arxiv.org/abs/2407.06942) (Kyber), [2408.00882](https://arxiv.org/abs/2408.00882) |
| **isogenies** (SIDH/SIKE) | **classically broken in 2022** (Castryck-Decru); further work on class group actions | [2406.10440](https://arxiv.org/abs/2406.10440) |
| **code-based** (McEliece) | ISD improvements, attacks on variants | [2408.16458](https://arxiv.org/abs/2408.16458) |
| **hash-based** | no known structural attacks | -- |
| **NTRU** | attacks on weak parameters | [2311.17022](https://arxiv.org/abs/2311.17022) |

**Conclusion:** the only family with a full classical break is isogenies (SIKE, 2022) --
but that does not affect deployed standards, because ML-KEM and ML-DSA are lattice-based.
Cryptoanalysis has moved: **not RSA/ECC, but PQC**.
