# Open Redirect Academy — evaluator scorecards

Evidence that Redirectible detects **every** vulnerability in the external
[Open Redirect Academy](https://github.com/aryanchougule12/openredirectacademy)
lab, scored by the Academy's **own blind evaluator** (`redirect-academy
evaluate`), not by Redirectible. The Academy ships 113 cases: 65 vulnerable and
48 safe controls.

| Profile | Applicable vulnerable | True positives | False negatives | False positives | Recall | Precision |
| --- | --- | --- | --- | --- | --- | --- |
| `http-only` | 52 | 52 | 0 | 0 | **1.00** | **1.00** |
| `browser` | 65 | 65 | 0 | 0 | **1.00** | **1.00** |

(In the `http-only` profile the 13 browser-required cases are `not_evaluated`
by the Academy and excluded from the applicable count; the `browser` profile
confirms them in a real Chromium.)

## Files

| File | What it is |
| --- | --- |
| `http-only.run.json` | Redirectible's findings in the Academy interchange format (HTTP-only). |
| `http-only.scorecard.json` | The Academy evaluator's verdict on that run. |
| `browser.run.json` | Redirectible's findings including client-side cases (browser profile). |
| `browser.scorecard.json` | The Academy evaluator's verdict on that run. |

## Provenance

- Scorecards generated against Open Redirect Academy `academy_version` 0.4.0
  (commit `2bb2a30fbc092441030e08a771a05873b32fd1d6`).
- Classification in the `*.run.json` files comes only from Redirectible's live
  scan (controls → L0–L4 ladder → double-confirm); the case labels are never
  consulted. The `*.scorecard.json` files are produced by the Academy's
  evaluator from its own hidden manifest.

## Regenerate

Start the Academy's eight services (its `compose.yaml` brings them all up), then:

```bash
redirectible academy --min-recall 1.0 --max-fp 0 \
  --out benchmark/academy/http-only.run.json
redirect-academy evaluate benchmark/academy/http-only.run.json \
  --output benchmark/academy/http-only.scorecard.json

redirectible academy --browser --min-recall 1.0 --max-fp 0 \
  --run-id redirectible-browser --out benchmark/academy/browser.run.json
redirect-academy evaluate benchmark/academy/browser.run.json --browser-enabled \
  --output benchmark/academy/browser.scorecard.json
```

The `.github/workflows/academy.yml` workflow runs exactly this against a fresh
checkout of the Academy and fails the build on any missed vulnerable case or
any false positive.
