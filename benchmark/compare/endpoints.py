#!/usr/bin/env python3
"""Print the lab's endpoint URLs (with a FUZZ placeholder in each parameter).

Feed the output to another scanner so it tests exactly the same 26 endpoints the
redirectible benchmark scores. Run from the repo root while the lab is served::

    python -m benchmark.compare.endpoints > endpoints.txt
"""

from __future__ import annotations

import sys

from redirectible.lab.manifest import MANIFEST

BASE = "http://127.0.0.1:8080"
PLACEHOLDER = "FUZZ"


def main() -> None:
    for e in MANIFEST:
        if e.param:
            sys.stdout.write(f"{BASE}{e.path}?{e.param}={PLACEHOLDER}\n")
        else:
            # Input-independent controls: no parameter to fuzz, listed for completeness.
            sys.stdout.write(f"{BASE}{e.path}\n")


if __name__ == "__main__":
    main()
