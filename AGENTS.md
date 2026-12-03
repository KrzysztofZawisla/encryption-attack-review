# AGENTS.md

Rules for anyone — human or agent — working in this repository.

## What this repository is

A **reproducibility testbed**: each module implements a published cryptanalytic method,
and each generated instance is built so the published condition holds. Work here means
"does the paper reproduce, and at what cost", not "find a way into a real system".

- Every instance is generated locally from a fixed seed. Never add code that accepts an
  external key, certificate or ciphertext.
- Every implemented method needs a source in `research/PAPERS.md` and a test proving it
  reproduces on the instance built for it.
- Keep the negative control (`secure-2048`) passing: it must reproduce nothing.

## Language

- **Code is written in English.** Identifiers, comments, docstrings, log/CLI
  messages, error messages and test names are all English.
- **Documentation is written in English.** `README.md`, `AGENTS.md`,
  everything under `research/` and `docs/` (if present), and any generated
  report is English.
- **Commit messages and pull-request descriptions are English.**
- Do not introduce text in any other language into the repository, including
  user-facing strings emitted by the CLI.

## Code conventions

- Python 3.11+, standard library first; the only third-party runtime
  dependencies are `numpy`, `sympy` and `cryptography`.
- Every attack lives in a module under `encryption_attack_review/`, is reachable from
  `python -m encryption_attack_review`, and has at least one test that demonstrates it on a
  deliberately weak key.
- Never attack a key that was not generated locally for the demonstration.
  The repository exists to show *why* broken keys break, not to attack systems.
- Measurements in documentation must come from a run that can be reproduced
  with `python -m pytest` or a documented CLI invocation.

## Verification

- `python -m pytest -q` must pass before a change is considered done.
- Claims about the literature go through `encryption_attack_review/claims.py`: a claim needs a
  source and a check (or an explicit "not reproducible here" verdict).
- Performance numbers quoted in docs should name the command that produced
  them.
