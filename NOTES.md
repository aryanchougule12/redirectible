# Engineering notes

## Step 1 — differential parser engine

Scope of the browser-truth resolver is exactly the transforms listed in
`browser.py`'s docstring, each pinned by a test. We do not claim byte-exact
WHATWG conformance; we claim the modelled transforms match real browsers on the
pinned corpus.

### Two findings from the checkpoint review

1. **`trusted.com.evil.com` does not fool `urlparse_netloc_endswith`.**
   The Step-1 brief's per-case annotation listed it as fooling
   `startswith/substring/netloc_endswith`. Computed literally, the netloc is
   `trusted.com.evil.com`, which ends in `evil.com`, not `trusted.com`, so
   `netloc.endswith("trusted.com")` is `False` and correctly rejects it. The
   validators it actually fools are `startswith_scheme_host`,
   `substring_contains_host`, `regex_subdomain` and `decode_once_startswith`.
   The `endswith("trusted.com")` bug is instead fooled by the lookalike
   `nottrusted.com`. Tests assert the computed truth.

2. **`//evil.com` and the 10th validator ("the validator fix").**
   As first shipped (9 validators), `//evil.com` was cross-site but fooled 0 of
   them — `denylist_double_slash` blocks `//` and the allowlists don't match —
   so it was an unscored control. Step 2's brief calls for protocol-relative to
   be a scored bypass ("`//evil.example` after the validator fix"), so a 10th
   idiom was added: `denylist_scheme_separator` emulating `if "://" in url:
   block()`. A protocol-relative URL carries no `://`, so this very common
   guard lets it through. `//evil.com` now fools exactly that validator
   (`disagreement_score == 1`). `test_scheme_relative_is_a_scored_bypass` pins
   it.

### Robust validators kept on purpose

`urlparse_netloc_eq` (exact netloc match) and `urlparse_hostname_endswith`
(`.trusted.com` dotted suffix) are not fooled by any pinned payload. They are
kept deliberately: a differential is only meaningful if the panel also contains
idioms that correctly reject a bypass. `test_validators.py` pins that both
reject the `@` userinfo bypass while admitting legitimate same-site URLs.

### Panel size

The brief's table has 9 idioms; the panel ships 10. The 10th,
`denylist_scheme_separator` (`if "://" in url: block()`), was added in Step 2
as "the validator fix" so protocol-relative URLs score as a bypass. All ten
map to redirect-guard code seen in the wild.

## Step 2 — mutation grammar + ranking

### Checkpoint: host validation in the resolver (browser-truth)

Reviewing the first top-15 ranked output, the top was dominated by
control-injected encoded variants (e.g. `https:%2F%2Ftrusted.com%00.evil`)
scoring 5, while the clean classics (`trusted.com@evil`, `trusted.com.evil`)
sat lower at 4. That was a scoring artifact: the Step 1 resolver treated *any*
non-empty host as navigable, so a host carrying an encoded NUL / slash / `@` /
space was wrongly reported as crossing. A real browser percent-decodes the host
and rejects a WHATWG *forbidden host code point*, navigating nowhere — so such a
payload is not a redirect at all.

Fix: `browser._host_is_navigable()` percent-decodes the host once and rejects an
empty host, any C0 control, and the forbidden set `" #/:<>?@[\]^|"`. Bracketed
IPv6 literals are exempt (different grammar). The base URL is controlled input
and skips validation. This dropped ~124 browser-rejected candidates from the
default queue (kept 176 -> 52), and the clean classics rose to positions 6-7.

### Why the encoded-slash `@` variants legitimately rank above the clean `@`

`https://trusted.com@evil` carries a literal `//`, so all three denylists
(`denylist_double_slash`, `denylist_scheme_and_slashes`,
`denylist_scheme_separator`) block it; it only fools the 4 allowlist-style
idioms -> score 4. `https:%2f%2ftrusted.com@evil` has no literal `//` or `://`,
so it evades those three denylists *and* fools `substring_contains_host` +
`decode_once_startswith` -> score 5, yet the browser still lands on `evil`
(no literal authority delimiter -> the whole thing parses as authority, `@`
splits userinfo). Ranking it first is the thesis in action: against a target
whose guard is a denylist, the encoded-slash form is the stronger first probe.
This is not over-weighting encoding — it is a genuinely larger parser
disagreement, and it is pinned by `test_rank.py`.

### Residual-`%` hosts (double-encoded) left in, by design

Double-encoded payloads (`trusted.com%2540evil`, `%252f%252f...`) decode once to
a host that still contains `%`, which most browsers won't resolve in DNS. They
are kept at the ranking stage because they are real validator disagreements
(a decode-twice or substring guard is fooled); whether a given target decodes
twice is exactly what the L1-L4 verification ladder (Steps 3-4) settles. The
pre-send ranker should not assume decode depth and silently drop them.

---

## Step 3 — Ground-Truth Lab + OOB Canary Sink

Two offline FastAPI services plus a machine-readable manifest, so later steps
(especially the Step 6 benchmark) have *labelled* truth to score against.

### Lab (`redirectible.lab`) — 26 endpoints

Each endpoint is one validator idiom (mirroring the Step 2 PANEL) or one sink
mechanism. The manifest (`lab/manifest.py`) is the single source of truth:
`expected` ("vuln"/"safe"), the exact `bypass` payload, `bypass_class`,
`sink_type`, and `requires_header`. The lab app wires each path to the *same*
`Validator` object from the PANEL — the thing under test validates exactly as a
real app's idiom would, so a "vuln" label is earned, not asserted.

- **16 vuln endpoints**: 9 validator-idiom routes + 7 sink-mechanism routes
  (`location` 302, `refresh` header, `meta` refresh, `js` `location.href`,
  `chain` 3-hop, `authed` session-gated, `dangerous` `javascript:`).
- **10 safe endpoints**: exact-origin allowlist, relative-only, HMAC-signed
  target, correct `netloc==` check, hardened hostname-suffix, same-site sibling,
  scheme+host allowlist, plus three controls — `catch_all_offsite` (always
  off-site to a *fixed* partner, the baseline the Step 6 detector must NOT flag
  as attacker-controlled), `fixed_internal`, and `reject_all`.

### Why there is no `/vuln/netloc_eq`

`urlparse(url).netloc == "trusted.com"` is **robust**: no payload makes the
parsed netloc exactly equal the trusted host while the browser navigates
off-site (the `@`/`\`/encoded tricks all change `netloc`). So netloc_eq appears
only as `/safe/netloc_eq_correct`. This is the deliberate answer to the Step 3
checkpoint "does every PANEL validator have a matching vuln endpoint?": the 9
bypassable idioms do; netloc_eq is the one robust idiom and is labelled safe.
`hostname_endswith` *is* bypassable (backslash: `https://evil.example\.trusted.com`).

### httpx cannot represent a malformed `Location`

httpx's URL parser raises `InvalidURL` when a response's `Location` is an
encoded-slash (`https:%2f%2f...`), a backslash authority (`https:\evil`), or a
`javascript:` URL — **even with `follow_redirects=False`**, because it parses
the header eagerly. These are precisely the responses a vulnerable app emits.
So the lab tests drive the app through a minimal **raw-ASGI client**
(`tests/test_lab.py::asgi_get`) that sees the bytes a browser would. The canary
serves well-formed paths, so its tests use `httpx.ASGITransport` as normal —
which also proves the canary is embeddable/reachable by an ordinary client.
`sink_dangerous` returns an HTML `location.href` sink rather than a 302 for the
same reason (a `javascript:` `Location` can't round-trip), and is labelled
`sink_type: js`.

### Canary / OOB sink (`redirectible.canary`)

Path-based nonces (`secrets.token_hex(16)`), fully offline. `GET /<nonce>`
records a `CanaryHit` (nonce, UTC timestamp, source IP, UA, **Referer**, path,
query); `GET /_hits?nonce=` correlates. `/_hits` is registered *before* the
catch-all so it never self-registers; paths starting `_` → 404, never recorded.
Optional JSONL log via `create_sink_app(log_path=)`.

### Checkpoint results (re-verified, not remembered)

- Checkpoint 1: 9/9 bypassable PANEL validators have a vuln route; netloc_eq is
  the sole robust idiom, present as `/safe/netloc_eq_correct`. ✓
- Checkpoint 2: full Step 2 ranked queue (52 payloads, base `trusted.com`,
  canary `evil.example`) × 10 safe endpoints = **520 checks, 0 attacker
  off-site leaks**. ✓
- Lab self-consistency: **16/16** vuln endpoints fire off-site with their
  manifest bypass; benign same-site input never leaks; chain = 3 total
  redirects (2 internal + 1 external); `sink_authed` → 401 without session;
  `sink_dangerous` reflects `javascript:alert(1)` (dangerous scheme).
- Gate: ruff clean · mypy --strict 29 files · **137 pytest passed**.
