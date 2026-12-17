#!/usr/bin/env bash
# Adapter: run Oralyzer against the redirectible lab.
#
# This is a STUB. It is not run in the redirectible sandbox (no network, tool
# not installed). Run it on a networked machine with Oralyzer installed.
#
# Oralyzer scans a single URL for open redirect / CRLF. Run it once per lab
# endpoint and record whether it flags a redirect.
#
# Prereqs:
#   git clone https://github.com/r0075h3ll/Oralyzer && cd Oralyzer
#   pip install -r requirements.txt
#
# Usage (from repo root, with `redirectible lab serve` running on :8080):
#   while read -r url; do python3 oralyzer.py -u "$url"; done < /tmp/endpoints.txt
#
# Scoring: a flag on a /vuln/ path = true positive; a flag on /safe/ = false
# positive; recall = true_positives / 16. Record in ../results.json.
set -euo pipefail
echo "STUB: install Oralyzer and run on a networked machine. See comments above."
exit 2
