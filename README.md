# redirectible

A parser-differential open redirect detection framework.

An open redirect exists because two URL parsers disagree: the parser an
application uses to *validate* a destination, and the parser a browser uses to
*navigate* to it. `redirectible` models that disagreement directly. Candidate
redirect values are run through a panel of real-world validators and a
browser-truth resolver; a payload that many validators accept but the browser
sends off-site is a near-certain bypass.

This repository is an authorized security-testing tool. Use it only against
targets you own or are explicitly permitted to test.

## Status

Step 1: scaffold + differential parser engine. See `src/redirectible/differential/`.

## Install

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
```

## Develop

```bash
ruff check .
mypy
pytest
```
