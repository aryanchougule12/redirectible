# Comparing redirectible against other scanners

These numbers are **not shipped pre-filled**, on purpose. This sandbox has no
network and cannot install or run the other tools, so inventing their results
would be dishonest. Instead this directory gives you everything needed to run
the comparison yourself on a networked machine, against the *same* ground-truth
lab, and to drop the numbers into a template.

The comparison is apples-to-apples because every tool is pointed at the same 26
endpoints whose true labels are known (`src/redirectible/lab/manifest.py`).

## 1. Serve the lab

In one terminal, from the repo root:

```bash
pip install -e ".[dev]"
redirectible lab serve --port 8080        # 16 vulnerable + 10 safe endpoints
```

The endpoint list (path + parameter) is printed by:

```bash
python -m benchmark.compare.endpoints > endpoints.txt   # URLs with param=FUZZ
```

## 2. Run redirectible (the baseline these rows compare against)

```bash
redirectible bench            # our real numbers -> ../results/results.json
```

## 3. Run each competitor

Each adapter under `adapters/` has the exact command and how to read its output.
None of them run here; they need the tool installed and network access.

- `adapters/openredirex.sh` — OpenRedireX (payload fuzzer).
- `adapters/oralyzer.sh` — Oralyzer (open-redirect / CRLF scanner).

For each tool: count a *true positive* as a reported finding on one of the 16
`/vuln/` endpoints, a *false positive* as any finding on a `/safe/` endpoint, and
compute recall = TP / 16.

## 4. Fill in the template

Copy `results.template.json` to `results.json` here and fill in the measured
numbers. Then the README comparison table can cite real figures for every row.
Until then the README shows our measured numbers and marks competitor rows
"run locally — see `benchmark/compare/`".

## Why redirectible should do well here

The lab is built from real validator idioms that wordlist fuzzers tend to miss
(a payload only fires if it defeats the *specific* check), and every redirectible
finding is confirmed out-of-band by a canary nonce, so its false-positive rate
on the safe endpoints is structurally zero. That is the claim to verify, not to
take on faith — which is the whole point of shipping the lab and this harness.
