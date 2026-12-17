# Contributing

Thanks for looking. `redirectible` is small and strict: every change keeps the
full gate green and preserves the zero-false-positive guarantee.

## Setup

```bash
python -m pip install -e ".[dev]"
```

Python 3.11+. The browser (L3) check is optional:
`pip install -e ".[browser]" && playwright install chromium`.

## The gate (run before every commit)

```bash
ruff check .
mypy --strict src tests
pytest -q
redirectible bench --min-recall 0.875 --max-fp 0
```

These are exactly the CI steps (`.github/workflows/ci.yml`). The bench step is a
regression gate: the build fails if recall drops below the baseline or any
finding appears on a safe endpoint.

## Adding a validator idiom

A validator idiom is a flawed same-site check seen in real code.

1. Add the predicate to the differential panel (`src/redirectible/differential/`).
2. Add a vulnerable lab endpoint that uses it, plus — if it is meant to be
   correct — a hardened/safe counterpart, in `src/redirectible/lab/`.
3. Record it in `src/redirectible/lab/manifest.py` with its expected verdict and
   a known-working bypass payload (for a vulnerable row).
4. `tests/test_lab.py` asserts the bypass fires and that safe endpoints resist
   the whole payload set; extend it.

## Adding a mutator (payload primitive)

1. Add the primitive to the mutation grammar (`src/redirectible/engine/` /
   mutators) so it composes with the existing ones.
2. Cover it in `tests/test_mutators.py`.
3. If it enables a new bypass class, add a lab endpoint and manifest row so the
   benchmark measures it.

## Rules of the road

- **Never weaken a control to raise recall.** A payload that only reaches L0/L1
  is detected, not confirmed; that is honest and intended.
- **Never fabricate a benchmark number.** Competitor numbers come from running
  `benchmark/compare/` yourself; the shipped table only contains measured
  figures.
- Keep `mypy --strict` clean (the package has no `py.typed`, so run the whole
  tree — `mypy --strict src tests` — not a single file).
- If a change moves the benchmark, regenerate it (`redirectible bench`) and
  commit the updated `benchmark/results/` and README table in the same commit so
  they never drift.
