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

---

## Step 4 — Async probe engine + L0–L4 verification ladder

Turns Steps 1–3 into a scan loop: detect sinks → async probe + chain-resolve →
climb a confidence ladder → false-positive controls → emit `Finding`s.

### `detect/` (Part A)
`extract_targets(ProbeResponse) -> list[DetectedTarget]` reads all 5 surfaces:
`Location` (3xx only), `Refresh` (`0;url=`), meta-refresh (case-insensitive),
and JS sinks (`location.href/assign/replace`, `window/top.location`; regex
heuristic, documented). `ProbeResponse` is transport-neutral (lower-cased
headers) so the same detector serves ASGI and live httpx.

### `engine/probe.py` + `chain.py` (Part B)
`Fetcher` protocol; `AsgiFetcher` drives the lab/sink via **raw ASGI** (captures
raw header bytes) because `httpx` eagerly parses malformed `Location`
(`https:%2f…`, `https:\…`) and raises even with `follow_redirects=False`.
`HttpxFetcher` for live. `ProbeScheduler` = semaphore + per-host rate limit +
retry-with-jitter on transport errors only. `resolve_chain` follows
same-authority auto-follow hops (Location/Refresh/meta), stops at off-site /
dangerous / JS-not-followable / loop / max; verdict = final origin.

### `engine/verify.py` (Part C) — the ladder
`L0` param feeds sink (vs benign sentinel) · `L1` an entry surface resolves
(browser-truth) to the canary · `L2` chain's final origin == canary · `L3`
real headless browser lands on canary (`browser_verify.py`, guarded: no
Chromium → **SKIPPED**, never FAILED) · `L4` the canary sink independently
logged this probe's one-time nonce. **L2 vs L4**: L2 is *our* computation, L4
is an *independent* observation — only L4 is "proven". `canary_payload.py`
mints 6 nonce-carrying shapes (userinfo, fragment, single-slash,
protocol-relative, backslash, backslash-authority).

### `engine/controls.py` (Part D)
Baseline: probe each benign *shape* with **two markers**; a shape whose target
changes with the marker ⇒ input-driven. Any input-driven shape → INPUT_CONTROLLED;
shapes accepted but marker-constant → FIXED (suppress, the `catch_all_offsite`
case); nothing accepted → NO_SINK. Negative control: a benign same-site value
that still reaches the canary ⇒ detector misfiring → suppress. Double
confirmation (in scanner): re-verify every L2+ hit with a fresh nonce.

### `engine/finding.py` + `scanner.py` (Part E)
`Finding` (pydantic, frozen): target, param, payload, surface, chain[],
confidence_tier, fooled_validators, disagreement_score, canary_nonce/seen,
dangerous, severity, reproduced, stop_reason, timestamp. Severity: base = Medium;
auth/SSO param (`redirect_uri`, `RelayState`, `return`, `callback`, `state`) =
High; dangerous scheme **at a client-side (js) sink** = Critical (`javascript:`)
— a `javascript:` in a `Location` header is inert and does *not* escalate.
`scan_param`: baseline+negative → ranked nonce payloads (one fresh nonce per
shape + dangerous-scheme payloads) → verify concurrently → keep strongest by
(severity, tier) → double-confirm L2+ → emit. `scan()` sorts by severity then
confidence.

### Checkpoint results (re-verified against the live lab + canary)
- Full-lab scan: 12/16 vuln → **L4_OOB_PROVEN** (startswith, substring,
  regex_subdomain, decode_once, denylist_double_slash, denylist_protocol,
  denylist_http_prefix, sink_location/refresh/meta, sink_chain_3hop,
  sink_authed); **2 → L2** (netloc_endswith, hostname_endswith — authority-
  suffix idioms admit no clean nonce path); **sink_js → L1** (needs a browser
  to follow); **sink_dangerous → L0 + Critical** (`javascript:` XSS). 14
  confirmed (L2+). **All 10 safe endpoints silent.**
- L4 proof is real: canary JSONL logs the finding's nonce with Referer = the
  exact probe URL, e.g. `path "/<nonce>"`, `referer
  "http://lab.test/vuln/startswith?next=https%3A%2F%2Ftrusted.com%40evil.example%2F<nonce>"`.
- Controls: `catch_all_offsite` + `fixed_internal` → FIXED (suppressed);
  `reject_all` → NO_SINK; a misfiring stub is caught by the negative control;
  no negative-control misfire on any real endpoint.
- `sink_authed` yields nothing without the session header, L4 with it.
- L3 Playwright: package imports; **no Chromium binary in this sandbox**
  (`PLAYWRIGHT_DOWNLOAD_HOST=127.0.0.1:1`), so L3 reports SKIPPED by design.
- Gate: ruff clean · mypy --strict **39 files** · **171 pytest passed**.

## Step 5 — Discovery, evidence bundles, SARIF, scoped CLI

- **discovery/** — `param_wordlist.py` (36 curated redirect params) + `discover()`
  returning ranked `ParamCandidate`s (URL-valued > auth/SSO > present > wordlist).
  Clean provider seam for Step 7 passive sources.
- **report/** — per confirmed (L2+) finding a bundle
  `findings/<host+path>__<param>__<class>/` with poc.md, request.http,
  response.http, chain.json, repro.sh (+ canary_hit.json at L4, + screenshot.png
  only if a real browser ran). Aggregates: findings.json (all findings),
  report.sarif (SARIF 2.1.0, one result/finding, CWE-601/CWE-79 rules), rich
  console summary table. **Bundle dirname folds in the endpoint path** so two
  endpoints on one host never overwrite each other's evidence.
- **engine/scope.py** — `Scope` (bare host = exact; `*.domain` = apex+subs),
  `Scope.from_target` locks to the target host when no `--scope` file. `ScopedFetcher`
  wraps the scheduler and **refuses an off-scope host before the inner fetch runs**
  (never sent), logging every decision. Once-per-machine authorization ack stored
  under `$REDIRECTIBLE_CONFIG_DIR`/`~/.config/redirectible/authorized.json`.
- **cli.py** (typer, Annotated options) — `scan` (discovery or `--param`, `--scope`,
  `--rate`→per-host interval, `--concurrency`, `--canary local|<url>`,
  `--browser/--no-browser`, `--include-unscored`, `--max-candidates`,
  `--trusted-base`, `--authorized`, `--out`), `verify`, `canary serve`, `lab serve`,
  `bench` (Step 6 stub), `version`.
- **verify() made canary-base aware** (new `canary_base` kwarg, default `http://canary`
  preserves AsgiFetcher behaviour) so `--canary <url>` can follow a real deployed sink.
- `--trusted-base` sets the origin the target's validator trusts (defaults to the
  target's own origin); the lab trusts `trusted.com`, so scans/tests pass it.
- Exit codes: off-scope target → 2; authorization declined → 3.
- L3 Playwright still SKIPPED (Chromium binary absent; `--browser` bundle has no
  screenshot.png, finding stays L4 via canary).
- Gate: ruff clean · bare mypy **48 files** · **194 pytest passed** (171 + 23 new).

## Step 6 — benchmark harness, CI regression gate, docs

- **src/redirectible/benchmark.py** — the harness lives in the installed package
  so `redirectible bench` works after `pip install`; `benchmark/run.py` is a thin
  wrapper around it (shared code → numbers can't drift). Scans all 26 MANIFEST
  endpoints against counted lab+canary `AsgiFetcher`s (shared `no_delay`
  ProbeConfig). Confirmed = tier ≥ L2_CHAIN. Computes recall, FP, precision,
  per-tier, by-validator (best tier per idiom), and request counts. `.passed` =
  (false_positives == 0 and safe_findings_any_tier == 0). `write_results` emits
  `results.json` (sort_keys, deterministic) + `summary.md`. Uses `severity.name`
  (Severity is IntEnum, `.value` is int).
- **cli.py `bench`** — real now (was a stub): `--out`, `--min-recall` (default 0.0),
  `--max-fp` (default 0); runs harness, writes results, echoes markdown, regression
  gate (recall < min_recall OR fp > max_fp OR any safe finding → `REGRESSION: …`,
  exit 1).
- **benchmark/compare/** — honest competitor story: adapter STUBS (openredirex.sh,
  oralyzer.sh, `exit 2`), exact install/run instructions in README.md, empty
  results.template.json, `endpoints.py` (prints 26 lab URLs with `param=FUZZ`).
  **No fabricated competitor numbers** — this sandbox has no network.
- **.github/workflows/ci.yml** — matrix py3.11+3.12; install `.[dev]` → `ruff check .`
  → `mypy --strict src tests` → `pytest -q` → `redirectible bench --min-recall 0.875
  --max-fp 0`. Badges in README.
- **Docs** — README (thesis + trusted.com@evil.example diagram, 4 pillars, ASCII
  architecture, benchmark table embedded verbatim between `BENCHMARK:START/END`,
  ladder, quickstart, CLI table, Safety & authorization, honest limitations,
  roadmap), METHODOLOGY.md, CONTRIBUTING.md, SECURITY.md, LICENSE (MIT, Aryan
  Chougule 2026).
- **tests/test_benchmark.py** — makes the headline a tested claim: counts
  (26/16/10), recall ≥ 0.875 (14 confirmed), FP == 0 + precision 1.0 + passed,
  every idiom bypassed, deterministic, JSON schema, markdown reflects numbers.
  test_cli.py bench tests updated (runs+writes; gate fails at --min-recall 0.999).
- **Measured (deterministic):** Recall 14/16 = 88%, FP 0, safe findings 0,
  precision 100%, tiers L4:12 L2:2 L1:1 L0:1, target_requests 706, canary 70.
  2 unconfirmed = client-side JS sinks (need L3/Chromium, absent) — reported
  honestly, not inflated.
- **Gate (full tree): ruff clean · mypy --strict 50 files · 202 pytest passed ·
  bench exit 0.** README benchmark table == `redirectible bench` output exactly.

## Step 7 — Recon / Hunt mode (`redirectible hunt <domain>`)

One batch command: resolve+lock scope → discover (passive + active) → central
scope gate → candidate filter + template dedup → existing scan engine → one
report with a recon section above the findings table.

- **Scope (engine/scope.py):** `Scope.resolve(target, include_subdomains)` —
  apex→apex-only by default, `*.apex` with the flag; a subdomain is always
  locked to that host; PSL-aware (tldextract), so `evil-bbc.com` /
  `bbc.com.evil.com` are rejected. `query_domain` / `subdomains_in_scope` tell
  providers what to query. The orchestrator re-applies `scope.allows` to the
  whole union (hard invariant) — never trusts a source — and `ScopedFetcher` is
  the per-request backstop.
- **Passive (discovery/passive/):** wayback `w`, commoncrawl `cc`, urlscan,
  otx. Each is an async `UrlSource` over an `httpx.AsyncClient`, bounded pages,
  retry-with-jitter, drops off-scope at the source. NOT reachable from the
  sandbox → tested with respx mocks + recorded fixtures (tests/fixtures/).
- **Active (discovery/active/):** `crawl` (BFS, depth/max-urls, robots-aware,
  same-scope only), `sitemap` (robots `Sitemap:` + sitemap.xml, index
  recursion), `js` (mines `<script src>` for sink/URL literals). Drive the
  shared `ScopedFetcher(ProbeScheduler(fetcher))` so discovery + scan share one
  token bucket + scope gate. Lab extended with `/`, `/pages/more`, robots.txt,
  sitemap.xml, `/static/app.js`, and an off-host `evil.example` decoy.
- **Filter (discovery/filter.py):** keep if redirect-wordlist param OR
  url-shaped value (encoded forms too); auth/SSO params + endpoints float to
  top; template dedup (value placeholders + numeric/UUID path collapse).
  `select_candidates_with_stats` returns the pre-dedup pair count for the ratio.
- **Orchestrator (engine/hunt.py) + CLI (`hunt`):** `UrlSource` protocol is new
  and distinct from the param `DiscoveryProvider`. `run_hunt(...)` → `HuntResult`
  (recon + candidates + findings). Report gains `render_recon`.

**Offline lab hunt (crawl,sitemap,js):** 15 discovered → 9 candidates (25%
dedup) → 9 findings, 8 confirmed; auth params (RelayState, redirect_uri) at top
L4_OOB_PROVEN. **Scope lock:** seeded source with 3 off-scope/lookalike URLs →
scope_dropped=3, only the in-scope URL scanned, fetcher only touched
trusted.com. **Synthetic dedup:** 151 URLs → 3 candidates (98%). Bench
UNCHANGED (14/16=88%, FP0, 706). Gate: ruff clean · mypy --strict 68 files ·
245 pytest · bench exit 0.

## Step 8 — Streaming hunt pipeline

Batch hunt (`run_hunt`) runs stages to completion in sequence; `--stream`
(`run_hunt_stream`, engine/pipeline.py) runs them concurrently through bounded
queues so a URL is tested the moment a source yields it.

- **Shared primitives (engine/concurrency.py):** `HostRateLimiter` — one
  per-host token bucket (rate + burst, async `acquire`, per-host lock around the
  sleep so concurrent callers share the budget). `RateLimitedFetcher` wraps any
  `Fetcher` so discovery + scan share ONE limiter (ProbeScheduler's own
  per-host interval is set to 0 in the stream path — unified, not doubled).
  `SeenSet` — one live dedup set, namespaced keys (`("url", …)` exact at the
  scope stage, `("cand", template, param)` at the filter stage); single event
  loop → plain set, no lock.
- **filter.py refactor (behaviour-preserving):** extracted public `url_template`,
  `candidate_key`, `qualifying_params`, `rank_candidates`; `select_candidates_
  with_stats` now calls them, so batch and stream share one definition of what
  qualifies / how it dedups / how it ranks (the equivalence guarantee).
- **Pipeline (engine/pipeline.py):** stages = producers → scope+dedup →
  filter+rank (asyncio.PriorityQueue so auth/SSO tested first mid-stream) →
  scanner pool (`ParamScanner` protocol = just `scan_param`) → reporter
  (callback + accumulate). Completion by sentinel propagation: producers finish
  → 1 sentinel on raw_q → forwarded on cand_q → filter emits N sentinels on
  scan_q (one per worker, priority `1<<30` so sorted last) → each worker exits →
  1 sentinel on findings_q. No busy-wait. Backpressure via bounded queues.
  Central `scope.allows` re-applied per URL (same hard invariant as batch).
- **CLI:** `hunt --stream --workers N --queue-size Q`; live reporter prints each
  finding as it lands and writes its bundle incrementally; SIGINT →
  `shutdown` event → producers stop, in-flight drains, partial report valid.

**The invariant:** stream finds the exact same confirmed-finding set as batch.
`tests/test_pipeline.py` compares on vulnerability identity (template(target),
param, surface, severity, tier, dangerous) — payload carries a random nonce so
it can't be compared, and order is non-deterministic so it's a set. On the lab:
batch and stream both 15 discovered → 9 candidates → 8 confirmed, identical set
(exact targets identical too, since the lab's collapses are same-URL-from-two-
sources). Backpressure test (queue_size=1, slow scanner): peak production ran
≤12 ahead of scanning for n=40 (unbounded would be ~40). Shared-limiter test:
crawl+scan fetches obey burst + rate·t. Shared-dedup test: one scan_param call
for a URL from two sources. Shutdown test: endless source + mid-run
`shutdown.set()` → clean valid partial result.

Gate: ruff clean · mypy --strict 72 files · 259 pytest · bench UNCHANGED
(14/16=88%, FP0, 706 requests, exit 0).

## Expansion Part 1 — flexible input: stdin + targets file

`discovery/feed.py`: `StdinSource` (reads stdin, lazily, off the event loop via
`asyncio.to_thread` so a slow upstream never stalls scanners) and
`TargetsFileSource` (reads a file). Both are plain `UrlSource`s — they feed the
existing pipeline (scope gate, filter/rank, shared limiter, streaming) untouched.
`parse_feed_line` skips blanks/`#`-comments/non-URLs; a feed deliberately does
NOT scope-filter — it yields every valid URL and lets the one central scope gate
drop + count off-scope/look-alike lines (same pattern as `_RogueSource`), so
`scope_dropped` reflects piped-in off-scope input (never silently trusted).

CLI: `hunt --stdin` / `--targets-file PATH`; both compose with `--stream`. A feed
replaces discovery unless `--sources` is also given (you piped URLs in — don't
also crawl). Missing targets file → `BadParameter`.

Tests: `tests/test_feed.py` — parser units; feed-of-discovered-URLs == discovered
run (batch and stream, confirmed-set + recon equal); targets-file == stdin;
off-scope/look-alike dropped (`scope_dropped==2`, none scanned); bounded intake
under a flood (peak gap ≤12, all scanned). `tests/test_cli.py` — `--targets-file`
and `--stdin` (real stdin via CliRunner `input=`) run end-to-end against the lab;
missing file rejected.

Gate: ruff clean · mypy --strict 74 files · 268 pytest · bench UNCHANGED
(14/16=88%, FP0, exit 0). No new lab endpoints (I/O feature).
