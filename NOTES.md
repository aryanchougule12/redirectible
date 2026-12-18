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
real headless browser lands on the canary or observes the exact per-probe DOM
marker after a JavaScript-scheme value executes in a JS sink. A missing marker
is a failed check; unavailable Chromium is **SKIPPED**. `L4` the canary sink
independently logged this probe's one-time nonce. **L2 vs L4**: L2 is our computed chain
verdict; L4 independently proves a request reached the canary. For client-side
script execution, L3's exact DOM marker is separate browser evidence. `canary_payload.py`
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
dangerous, script_execution_candidate, script_execution_confirmed, severity,
reproduced, stop_reason, timestamp. Severity: base = Medium;
auth/SSO param (`redirect_uri`, `RelayState`, `return`, `callback`, `state`) =
High; a dangerous scheme at a JS sink remains an unconfirmed candidate until
Playwright observes its unique DOM marker. Only browser-confirmed execution is
Critical (`javascript:`); a `javascript:` in a `Location` header is inert and
does *not* escalate.
`scan_param`: baseline+negative → ranked nonce payloads (one fresh nonce per
shape + dangerous-scheme marker payload) → verify concurrently → keep strongest
by (severity, tier) → double-confirm L2+ redirects and browser-confirmed script
execution with fresh evidence → emit. `scan()` sorts by severity then confidence.

### Checkpoint results (re-verified against the live lab + canary)
- Full-lab scan: 12/16 vuln → **L4_OOB_PROVEN** (startswith, substring,
  regex_subdomain, decode_once, denylist_double_slash, denylist_protocol,
  denylist_http_prefix, sink_location/refresh/meta, sink_chain_3hop,
  sink_authed); **2 → L2** (netloc_endswith, hostname_endswith — authority-
  suffix idioms admit no clean nonce path); **sink_js → L1** (needs a browser
  to follow); **sink_dangerous** remains an unconfirmed JS-sink candidate unless
  the browser observes its execution marker. The previous L0 + Critical label
  is superseded by Stage 5 below. 14 confirmed (L2+). **All 10 safe endpoints silent.**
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

### Stage 5 correction (PR #30)

Static reflection of a dangerous scheme is not evidence that the browser ran it.
The scanner now sends a quote-free JavaScript payload that writes a unique,
per-probe value to a local DOM attribute. Playwright reads that exact attribute,
and double-confirmation uses a fresh marker. Without an observed marker, the
result is not labelled XSS/Critical. The no-browser benchmark keeps the JS sink
as an unconfirmed candidate; it does not promote it to confirmed recall.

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
- **Active (discovery/active/):** `crawl` (exhaustive scope-locked BFS,
  loop-safe dedup; bounds = `max_urls` default 20000, optional `max_depth`
  ceiling, shared rate limit; optional `--render` headless link extraction via
  `render.py`, degrades to static when no browser), `sitemap` (robots
  `Sitemap:` + sitemap.xml, index recursion), `js` (mines `<script src>` for
  sink/URL literals). Drive the shared `ScopedFetcher(ProbeScheduler(fetcher))`
  so discovery + scan share one token bucket + scope gate. Recon lab fixtures:
  `/`, `/pages/more`, a depth-4 graph (`/pages/level3` → `/pages/level4` → a
  `deep-reach` vuln link, with a self/back cycle), a script-built SPA page
  (`/pages/spa`, link only in the rendered DOM), robots.txt, sitemap.xml,
  `/static/app.js`, and off-host `evil.example` + `trusted.com.evil.example`
  lookalike decoys. These recon pages are NOT in the manifest, so bench is
  unchanged.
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

## Expansion Part 2 — injection methods & locations

The engine was born query-only: every probe appended `?param=payload`. Real
open redirects also hide in path segments, POST bodies, reflected headers and
parameter tricks (HPP, `param[]`). Part 2 generalises *where* a payload goes
without touching the differential model, the ladder or the zero-FP guarantee.

One placement primitive now threads through the whole ladder:
`engine/inject.py` adds `ProbeRequest` (url, method, headers, body — the
transport-neutral request a `Fetcher` consumes) and `Injection`
(location/method/header/behavior). `Injection().place(entry, param, value)` —
query/GET/single — rebuilds the original `?param=urlencode({param:value})` URL
byte-for-byte, so every pre-existing probe is unchanged. `QUERY` is that
default; `extra_injections()` is the stable extra set (HPP, array, path,
POST form, POST JSON, `X-Forwarded-Host`, `Referer`, `X-Forwarded-For`).

The `Host` header is deliberately **excluded**: injecting a real Host drives the
ASGI framework's own virtual-host / trailing-slash redirect machinery (e.g.
FastAPI `redirect_slashes` turns into an absolute off-site redirect built from
Host), which reflects the framework, not an app bug — it manufactured a false
positive on `/safe/path_fixed` during development. Honest testing needs a
dedicated lab, so it is deferred; `X-Forwarded-Host` is the canonical
reflected-host case.

Transport: the `Fetcher` protocol gained `*, method="GET", body=None` and all
seven implementations were updated (Fetcher, Asgi, Httpx, ProbeScheduler,
ScopedFetcher, RateLimitedFetcher, benchmark `_CountingFetcher`), plus three
test doubles. `AsgiFetcher` sets `scope["method"]` and a `receive()` that yields
the body once. Scope checks only the URL host, never a header value, so a
header-injected host never trips the scope gate.

Scanner enumeration (`scanner.py`): `scan_param` runs QUERY exactly as before,
then each `extra_injection()` behind a cheap `_l0_live` pre-gate (two
guard-passing in-scope markers; skip if the target doesn't vary on them —
mirrors the baseline input-control test). It keeps the single strongest finding
(`_stronger` by severity → tier → disagreement; ties keep QUERY), so extra
surfaces can only raise a result, never add a second finding or change a
query-only verdict. The confirming surface is recorded on `Finding.injection`
(default `"query"`, keeps all prior findings/tests unchanged). Header injection
uses a single bare-canary-host candidate (a header sink reflects a host, not a
URL), so it confirms by chain (L2), not OOB (L4). `baseline_control` picks
`HEADER_BENIGN_SHAPES` (host varies with the marker) for header injections so a
header-driven redirect still reads as input-controlled.

Lab (`lab/app.py`, `lab/manifest.py`): 5 vuln + 3 safe endpoints, each reachable
only through its own surface, with an `inject` column on `LabEndpoint` so the
self-consistency tests fire each the right way:
- `/vuln/path_redirect` (path), `/vuln/post_redirect` (POST body),
  `/vuln/header_xfh` (X-Forwarded-Host), `/vuln/hpp_last` (HPP last wins),
  `/vuln/array_param` (`next[]`).
- `/safe/path_fixed`, `/safe/post_allowlist`, `/safe/header_fixed` — same
  surfaces, hardened; all stay silent through the full ranked queue.
POST bodies are read with a manual `_body_next` (json.loads / parse_qs), **not**
`request.form()`, because that needs `python-multipart` which CI's `.[dev]`
lacks and `filterwarnings=error` would turn its import warning into a failure.

Checkpoint self-review (bug caught + fixed): `_l0_live` first probed with an
obviously off-site marker that guarded endpoints reject, so `/vuln/post_redirect`
and `/vuln/array_param` were wrongly skipped (the gate saw no variation). Fixed
to probe two guard-passing in-scope markers and check the target varies. Also
caught and fixed: a stray constant between imports in `test_lab.py` (ruff E402),
and the stale "26-endpoint" docstring in `benchmark.py`.

Overclaim check: nothing here auto-claims more than it proves. Path/body/HPP/
array carry a full canary nonce → observed out-of-band (L4). Header reflects a
bare host → confirmed by followed chain only (L2). No DOM/OAuth claims in this
part.

Benchmark baseline raised (recall legitimately rose, as the spec allows):
**14/16 → 19/21 (90%)**, FP 0, findings on any safe endpoint 0, precision 100%.
The two non-confirmed vuln are the pre-existing client-side JS sinks
(`sink_dangerous` L0, `sink_js` L1), unchanged. CI `--min-recall` 0.875 → 0.9.
`tests/test_benchmark.py` baseline + counts (34/21/13, vuln_confirmed 19) and
`tests/test_engine.py` `EXPECTED_TIER` updated for the 5 new paths.

Tests: `tests/test_inject.py` — `Injection.place` per location/behavior
(query byte-identical, path-encoded segment, form/JSON bodies, header → bare
host, inert when no host), Fetcher POST-body round-trip, and engine-level each
new vuln endpoint confirmed with its expected `injection` label + each new safe
endpoint silent.

Gate: ruff clean · mypy --strict 76 files · 310 pytest · bench 19/21=90%, FP0,
exit 0.

## Expansion Part 3 — wider payload families (IP literals + Unicode host)

Two parser gaps that the grammar already *mutated* but the resolver couldn't
*resolve* to the canary, so they were never confirmable:

1. **IPv4 literals.** `differential/origin.py` gained `_canonical_ipv4` (WHATWG
   parser: 1–4 dot-parts, each decimal/octal/hex, all-but-last < 256, last
   within its bits) + `_parse_ipv4_number`, called inside `normalize_host`
   after the Unicode-dot map, before IDNA. `0xC0000201`, `3221225985`,
   `0300.0.0.1`, `0xc0.0x00.0x02.0x01` → `192.0.2.1`; real domains
   (`trusted.com`, `123.trusted.com`) and out-of-range (`256.0.0.1`,
   `999.999.999.999`) untouched → no false canonicalization.
2. **Unicode host normalization reached the canary end-to-end only after the
   resolver percent-decoded the host.** `normalize_host` already mapped U+3002
   etc. → `.`, but the browser resolver built `Origin` from the *raw* (still
   percent-encoded) host, so a header-safe `evil%E3%80%82example` never got
   there. `browser.py` now `_decode_host` (percent-decode AFTER the raw
   authority split, so `%40`/`%2f` are not userinfo/path delimiters) at both
   candidate `Origin` sites; `_host_is_navigable` checks the already-decoded
   host. Encoded delimiters (`%40`→`@`, `%2f`→`/`) still decode to forbidden
   chars → unnavigable → no new crossing (pinned in `test_browser.py`).

Lab-header fix (the bug that surfaced it): a raw U+3002 in a `Location` /
`refresh` header crashes Starlette (latin-1). `lab/app._redirect` and the
`sink_refresh` header now percent-encode non-ASCII via `quote(…, safe=0x21–0x7E)`
— exactly what a conforming server emits and the browser then percent-decodes.
ASCII payloads and existing `%xx` escapes pass through unchanged.

Confirmable shapes: `engine/canary_payload.py` appends a 7th host shape
(`{trusted}@{canary_idna}/{nonce}`, U+3002) and, when a `canary_ip` is supplied,
two `_IP_SHAPES` (dword + hex) — appended *after* the host shapes so shape
indices stay stable for `_double_confirm` re-minting. `canary_ip` is threaded
`nonce_payloads → scanner → verify → _reaches_canary` (matches
`normalize_host(canary_ip)`) and `benchmark`. L1/L3 also accept the canary IP;
L4 is path-based (canary sink routes by `/<nonce>`), so IP/Unicode bypasses that
land on a clean `/<nonce>` confirm out-of-band.

New lab endpoints (both confirm L4, each turned *only* by its family):
`/vuln/ip_numeric` (panel validator `numeric_or_trusted_host`: allows all-digit
host; dword `3221225985` → `192.0.2.1`; dotted/hex forms rejected, so only the
dword shape fires) and `/vuln/unicode_denylist` (bespoke: ASCII-substring
denylist of the known-bad host, rejects numeric/IP hosts up front, so only the
U+3002 homoglyph slips past). Hardened counterparts `/safe/ip_canonical`
(canonicalizes the IPv4 literal before the allowlist) and `/safe/unicode_idna`
(IDNA-normalizes the host before the allowlist) — both silent.

Benchmark baseline raised (recall legitimately rose): **19/21 → 21/23 (91%)**,
FP 0, safe findings 0, precision 100%. The two non-confirmed vuln remain the
client-side JS sinks (`sink_dangerous` L0, `sink_js` L1). CI `--min-recall`
0.9 → 0.91. `tests/test_benchmark.py` baseline + counts (38/23/15,
vuln_confirmed 21), `tests/test_engine.py` `_scanner` now passes `canary_ip` +
`EXPECTED_TIER` for the 2 new paths, `tests/test_validators.py` panel count
10 → 11 + a `numeric_or_trusted_host` unit test, `tests/test_origin.py` IPv4
canonicalization tests, `tests/test_browser.py` percent-decode + IP-literal +
forbidden-delimiter tests.

Honesty check: the grammar's Part-3 families (`ip_encodings`, `idn_unicode`,
`encoding_layers`, `control_whitespace` incl. `%0a`/`%0d`) were already wired —
Part 3 made two of them *confirmable* and measured, it did not invent new
mutators. Nothing is claimed "confirmed" that the canary didn't observe.

Gate: ruff clean · mypy --strict 76 files · 324 pytest · bench 21/23=91%, FP0,
exit 0.

## Expansion Part 4 — impact & OAuth module

New `engine/impact.py` separates *impact* (what a redirect costs) from
*confidence* (did it redirect). `classify_impact(finding)` returns an `Impact`
(category, `proven`, cwe, leaked_params, oauth_flow, headline, detail). The
honesty rule is the `proven` flag: it is True only when the scan established the
consequence — a credential the canary actually logged, a confirmed off-site
landing, or a dangerous scheme at a JS sink — and False (with "manual
verification required") when only the parameter/flow shape warrants it.

- Categories: `client_side_exec` (CWE-79), `oauth_code_theft`,
  `token_exfiltration`, `offsite_phishing`.
- `detect_oauth_flow(url)`: a `redirect_uri`-family param **and** a flow marker
  (`response_type`/`client_id`/`scope`/…). A bare `?callback=` is not an
  authorize endpoint.
- `credentials_in_query(query)`: credential keys present in a raw query string,
  run against the canary sink's recorded hit query. OAuth bearer keys
  (`code`/`access_token`/`id_token`) → `oauth_code_theft`; broader secrets
  (`samlresponse`/`assertion`/`ticket`/`jwt`/`session`…) → `token_exfiltration`.
- `AUTH_PARAMS` moved from `finding.py` to `impact.py`; `finding` re-exports it
  (poc.py's import is unchanged). No import cycle: `impact` imports `Finding`
  only under `TYPE_CHECKING`; `finding` imports `Impact`/`AUTH_PARAMS` at runtime.
- `Finding` gains optional `impact: Impact | None`; the scanner attaches it via
  `model_copy(update=...)` after building the finding. Optional so old
  findings.json still validate; reports fall back to `classify_impact` when absent.
- Reports: poc.md gets an `## Impact` section (headline + detail + proven/manual
  line); console adds an Impact column (`category (unconfirmed)` when not proven);
  SARIF adds `impact`, `impactProven`, `oauthFlow`, `leakedParams` properties.

Lab (Part 4), the honest proof of OAuth code theft:
- `/vuln/oauth_authorize` (redirect_uri): prefix-checks `redirect_uri` against
  `https://trusted.com` (a real weak check), then mints `code=…` and appends it
  to the redirect target. The userinfo shape `https://trusted.com@evil.example/
  <nonce>` passes the prefix check; the server redirects to
  `…@evil.example/<nonce>?code=…`; the browser resolves the authority to the
  canary and the sink logs `query=code=…`. So L4 **and** the canary log proves
  the code reached the attacker (impact `oauth_code_theft`, proven=True,
  leaked=['code']). Not a new bypass idiom — the prefix check is already covered
  by `startswith_scheme_host`; this endpoint exists to prove *impact*.
- `/safe/oauth_strict` (redirect_uri): exact registered-URI match
  (`https://trusted.com/oauth/callback`, the OAuth spec requirement) before
  minting. No engine payload equals it → silent.
- Benchmark: 38→40 endpoints (24 vuln / 16 safe); recall rose 21/23 → 22/24
  (0.9167); baseline bumped 0.91 → 0.9167 (recall legitimately rose); FP still 0.
- Gate green: ruff, mypy --strict (78 files), pytest (337), bench exit 0.

## Part 5 — DOM & browser-engine differential

Two honest additions: one new *confirmable* bypass, and one *detection-only*
capability that is never allowed to touch recall.

Browser-engine differential (confirmable, no browser needed):
- New nonce shape `_SHAPES[7]` = `/\{canary}/{nonce}` (path-relative backslash).
  The navigator already folds `\`→`/` and treats a leading `//` as
  scheme-relative, so `/\canary/<nonce>` resolves (headlessly, via the Location
  header + `resolve_navigation`) to `//canary/<nonce>` — off-site, authority =
  canary, clean `/<nonce>` path — and the canary logs it → L4. IP shapes shift
  to indices 8,9; re-minting is within-run deterministic so stable indices hold.
- Lab `/vuln/relative_path_backslash` (next): guard is `value.startswith("/")
  and not value.startswith("//")` — a real "relative path only" check that
  forgets `\`. Bypass `/\evil.example/account`. Confirms at L4.
- Lab `/safe/relative_path_strict` (next): same guard **plus** `_is_clean`
  (rejects `\` and encoded `\`), so the fold is closed → silent. (It pairs 1:1
  with the vuln; `/safe/relative_only` already rejected `/\` too.)
- `validator=None` on both (bespoke handlers, like header_xfh/unicode_denylist),
  so `test_every_bypassable_validator_has_a_vuln_endpoint` is unaffected.

DOM-sink detector (detection-only, browser-required candidates):
- `extract_dom_sinks(response)` in `detect/surfaces.py` + `Surface.DOM`. Matches
  a navigation sink (`location[.href] =`, `location.assign/replace(…)`,
  `window.open(…)`) whose value contains a DOM source (`location.hash/search/
  href/pathname`, `document.URL/documentURI/referrer/baseURI`, `window.name`).
  Returns the *source expression* as the target, never a resolved URL.
- Kept OUT of `extract_targets` (the L0–L4 ladder is unchanged) and out of the
  scanner/benchmark, so DOM gadgets never count toward recall. They are honestly
  reported as needing a real browser (L3) to confirm.
- Lab fixture `/recon/dom_hash`: UNLISTED (not in MANIFEST) HTML page carrying a
  `location.hash`/`document.URL` gadget, used by `tests/test_dom.py` as the
  detector's over-the-wire integration case.

Browser divergence (L3 differential signal):
- `Verification` gains `browser_final_host` + `browser_divergence`; `Finding`
  gains `browser_divergence`. When a real L3 browser lands on a different host
  than the chain computed, divergence is recorded (a parser-differential
  signal). Only populated when L3 actually runs (never in CI — no Chromium), so
  no overclaim; covered with a fake `BrowserCheck` in test_engine.

Benchmark: 40→42 endpoints (25 vuln / 17 safe); recall rose 22/24 → 23/25
(0.92); baseline bumped 0.9167 → 0.92 (recall legitimately rose); FP still 0;
tiers L4:20 L2:3 L1:1 L0:1.
Gate green: ruff, mypy --strict (79 files), pytest (356), bench exit 0.

## Part 6 — detection surfaces, docs & benchmark refresh

A consolidation/polish part. No new *auto-navigating* response surface exists to
confirm headlessly (Location/Refresh/meta already confirm at L4; JS and DOM need
a browser), so recall does not rise and the baseline stays 0.92 — on purpose.

- Broadened the shared JS-sink detection surface (`detect/surfaces.py`,
  `_JS_SINKS`): every window proxy now counts — `window`/`self`/`top`/`parent`/
  `document`.location, with or without `.href`, plus `assign`/`replace`/`open`.
  A URL literal is still required; a bare `var location = "…"` is NOT a sink (no
  proxy, no `.href`), so variable declarations don't misfire. `extract_targets`
  feeds the chain/verify/scanner/controls, so this is a real engine-wide
  detection improvement, not just a report tweak.
- JS sinks still confirm only at L1 headlessly (a browser is needed to follow
  them), so broadening them adds no manifest endpoint and cannot change recall
  or FP. Verified: bench still 23/25, FP 0.
- Tests: new `tests/test_surfaces.py` pins the full response-surface taxonomy
  (Location/Refresh/meta/JS) and every broadened JS proxy form, plus the
  negative `var location` case.
- Docs: METHODOLOGY gains a "Response surfaces" subsection enumerating the whole
  taxonomy; README roadmap records Part 6 and states recall is unchanged.

Benchmark unchanged: 42 endpoints (25 vuln / 17 safe), recall 23/25 = 92%, FP 0.
Gate green: ruff, mypy --strict, pytest, bench exit 0.

## Expansion — live interactive TUI (`redirectible tui`)

A front-end over the streaming pipeline — no scan logic duplicated. `src/
redirectible/tui.py` is a Textual app that reads a form (target, source
checkboxes with All / Passive-only, Max-URLs, rate/concurrency/workers,
`--render`, an authorization tick, Start/Stop) into a `RunConfig`, then drives
`run_hunt_stream` and renders what its callbacks report.

- **Pipeline telemetry (`on_stat`):** `engine/pipeline.py` gained an optional
  `on_stat: StatFn | None = None` plus a frozen `Stat` (kind `"source"` →
  per-source count; kind `"funnel"` → running discovered/candidates/scanning).
  Default `None` → never called, pipeline behaviour identical, so the
  batch==stream finding equivalence is untouched. Proved by
  `test_on_stat_is_pure_telemetry_and_is_emitted`: same confirmed-finding set
  with and without a consumer, and the funnel only moves forward
  (discovered ≥ candidates ≥ scanning).
- **Front-end only:** `assemble_sources` mirrors the hunt CLI's source build
  (the Max-URLs field feeds `CrawlSource(max_urls=…)`; `--render` toggles the
  headless path). A `HuntRunner` assembles scope/fetcher/scanner/sources; the
  default builds real network fetchers, tests inject one driving the in-process
  lab. The run is an `asyncio.Task` on the app loop; callbacks post Textual
  messages (`FindingArrived`, `StatUpdate`, `ProgressLine`, `RunFinished`,
  `RunFailed`) that the app pumps on the same loop. Stop sets the pipeline's own
  `shutdown` event (the same graceful drain as the CLI's SIGINT).
- **Gotcha:** `App` already owns `_running` and `_shutdown` instance attributes
  (the framework's own flags); shadowing them silently broke the run. The hunt
  flag is `_hunt_running` and the drain event `_stop_event`.
- **Tests (`tests/test_tui.py`, Textual Pilot, offline against the lab):** a run
  streams confirmed findings into the table (incl. `/vuln/startswith`); source
  checkboxes change the active source set; the Max-URLs field reaches the
  built `CrawlSource`; All / Passive-only map to the right keys; Stop drains to
  a complete, error-free `HuntResult`. CI can't show a live screen, so these
  prove live behaviour headlessly.

Benchmark unchanged: 42 endpoints (25 vuln / 17 safe), recall 23/25 = 92%, FP 0
(the TUI adds no scanned endpoints). Gate green: ruff, mypy --strict, pytest,
bench exit 0.

## Expansion — local web dashboard (`redirectible web`)

A browser front-end beside the TUI, same philosophy: front-end only, driving
`run_hunt_stream` through its `on_finding` / `on_stat` callbacks. No scan logic
duplicated; the TUI stays in place.

- **`web.py`:** a FastAPI app (`create_web_app(runner=None)`) serving one
  dependency-light single page (inline HTML/CSS/JS, no build step) at `GET /`,
  a `POST /api/config` that parses the form without running it, and a WebSocket
  `/ws`. The socket reads a start frame, builds a `RunConfig` via the shared
  `config_from_form`, runs the pipeline, and pushes JSON frames: `started`,
  `source`, `funnel`, `finding` (confirmed ones carry full evidence incl. the
  rendered `poc.md`), `progress`, `finished` / `error`. A `{"action":"stop"}`
  frame sets the pipeline's `shutdown` event (same graceful drain as the CLI).
- **Reuse:** `RunConfig`, `HuntRunner`, `assemble_sources`, `live_hunt_runner`
  and the source labels come straight from `tui.py`, so the TUI and the web UI
  share one runner and one source-selection path.
- **Live without blocking the socket:** pipeline callbacks are synchronous and
  run inside the pipeline's coroutines on the loop, so they only `put_nowait`
  frames onto a queue; one sender task owns the socket and drains the queue, so
  frames go out the instant they're produced. A receiver task turns an inbound
  stop (or a disconnect) into the drain.
- **Safety:** binds `127.0.0.1` only (`_BIND_HOST`, no `--host` flag); the
  authorized acknowledgement is required in `config_from_form`, the one gate
  both the POST and the socket share; scope lock unchanged (the same gated
  pipeline). fastapi/uvicorn/websockets moved from the `lab` extra into core
  deps so `redirectible web` works on a plain install.
- **Gotcha:** `from __future__ import annotations` stringifies the `WebSocket`
  param annotation, and FastAPI can't resolve it when fastapi is imported inside
  the factory — it then treats `websocket` as a required query param and closes
  every socket with 1008. Fix: import the FastAPI types at module level.
- **Tests (`tests/test_web.py`, offline):** the env's Starlette `TestClient`
  wants `httpx2` and the suite runs `filterwarnings=["error"]`, so TestClient is
  avoided entirely — HTTP routes go through `httpx.ASGITransport` and `/ws`
  through a minimal in-process ASGI WebSocket harness, both driving the real
  app. They prove findings (incl. `/vuln/startswith`) stream over the socket
  *before* the terminal frame; the checkbox→source mapping and Max-URLs feed;
  the authorization gate (POST 400 + socket error frame); Stop draining to a
  clean `finished`; and the loopback-only bind. No finding lands on a `/safe/`
  endpoint.

Benchmark unchanged: 42 endpoints (25 vuln / 17 safe), recall 23/25 = 92%, FP 0
(the dashboard adds no scanned endpoints). Gate green: ruff, mypy --strict,
pytest (398 passed, 1 skipped), bench exit 0.
