#!/usr/bin/env python3
"""Fail CI unless an Academy evaluator scorecard is a clean sweep.

Reads the scorecard JSON that ``redirect-academy evaluate`` writes and exits
non-zero if any applicable vulnerable case was missed or any safe control was
confirmed (a false positive). Used by ``.github/workflows/academy.yml`` as the
authoritative gate, scored by the Academy's own evaluator rather than by
Redirectible.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: assert_scorecard.py <scorecard.json>", file=sys.stderr)
        return 2
    report = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    overall = report["overall"]
    profile = report.get("profile", "?")
    tp = overall["true_positives"]
    fn = overall["false_negatives"]
    fp = overall["false_positives"]
    applicable = overall["vulnerable_applicable"]
    recall = overall["confirmed_recall"]
    precision = overall["confirmed_precision"]

    print(
        f"[{profile}] applicable={applicable} TP={tp} FN={fn} FP={fp} "
        f"recall={recall} precision={precision}"
    )

    failures = []
    if fp > 0:
        failures.append(f"{fp} false positive(s) on safe controls")
    if fn > 0:
        failures.append(f"{fn} missed vulnerable case(s)")
    if applicable > 0 and recall < 1.0:
        failures.append(f"recall {recall} < 1.0")
    if failures:
        print("ACADEMY SCORECARD FAILED: " + "; ".join(failures), file=sys.stderr)
        return 1
    print(f"[{profile}] clean sweep: {tp}/{applicable}, 0 false positives.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
