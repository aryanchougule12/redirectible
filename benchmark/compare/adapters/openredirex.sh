#!/usr/bin/env bash
# Adapter: run OpenRedireX against the redirectible lab.
#
# This is a STUB. It is not run in the redirectible sandbox (no network, tool
# not installed). Run it on a networked machine with OpenRedireX installed.
#
# OpenRedireX is a payload fuzzer: it takes a URL with a FUZZ placeholder and a
# payload list. Point it at each lab endpoint's parameter and collect which
# endpoints it reports as redirecting off-site.
#
# Prereqs:
#   git clone https://github.com/devanshbatham/OpenRedireX && cd OpenRedireX
#   pip install -r requirements.txt
#
# Usage (from repo root, with `redirectible lab serve` running on :8080):
#   python -m benchmark.compare.endpoints > /tmp/endpoints.txt   # URLs w/ param=FUZZ
#   ./openredirex.py -u /tmp/endpoints.txt --keyword FUZZ -p payloads.txt
#
# Scoring: a hit on a /vuln/ path = true positive; a hit on /safe/ = false
# positive; recall = true_positives / 16. Record in ../results.json.
set -euo pipefail
echo "STUB: install OpenRedireX and run on a networked machine. See comments above."
exit 2
