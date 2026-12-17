#!/usr/bin/env python3
"""Run the redirectible benchmark and write results to ``benchmark/results/``.

Thin wrapper around :func:`redirectible.benchmark.run_benchmark` so the harness
can be invoked as ``python benchmark/run.py`` as well as ``redirectible bench``.
Both share the same code, so their numbers can never drift apart.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from redirectible.benchmark import result_to_markdown, run_benchmark, write_results


def main() -> None:
    result = asyncio.run(run_benchmark())
    out = Path(__file__).resolve().parent / "results"
    json_path, md_path = write_results(result, out)
    print(result_to_markdown(result))
    print(f"Wrote {json_path} and {md_path}")


if __name__ == "__main__":
    main()
