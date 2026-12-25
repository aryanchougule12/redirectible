# redirectible

[![CI](https://github.com/aryanchougule12/redirectible/actions/workflows/ci.yml/badge.svg)](https://github.com/aryanchougule12/redirectible/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

**A parser-differential open-redirect scanner with chain, browser, and independent canary verification.**

`redirectible` finds open redirects by modelling *why* they exist, then
corroborates candidates with redirect-chain analysis, optional real-browser
navigation, and independently observed canary hits when a reachable canary is
configured. False-positive rates are measured against a labelled test corpus.

> ⚠️ **Authorized use only.** This is an active scanner that sends live
> requests. Use it only against systems you own or are explicitly authorized to
> test. A scope lock, rate limits, and an authorization acknowledgement enforce
> this — see [Safety & authorization](#safety--authorization).

## The thesis: an open redirect is a parser disagreement

An open redirect exists because **two URL parsers disagree**: the parser an
application uses to *validate* a destination, and the parser the *browser* uses
to *navigate* to it. If you can craft a value that the validator reads as
"same-site" but the browser reads as "go to evil.example", you have a bypass.

```
next = https://trusted.com@evil.example/
         └────────┬───────┘ └────┬─────┘
   validator sees "starts with   browser sees userinfo "trusted.com@"
   https://trusted.com" → allow   and navigates to host evil.example
```

Wordlist fuzzers throw a fixed payload list and hope. `redirectible` runs each
candidate through a **panel of real-world validator idioms** and a
**WHATWG-truth resolver**, and ranks a payload by how many validators it fools
while the browser still sends it off-site. The payloads that score highest are,
by definition, the ones most likely to bypass a real check.

## The four pillars

1. **Differential engine** — a panel of validator idioms (`startswith`,
   `substring`, `netloc.endswith`, denylist checks, regex sub-domain matches,
   decode-once, …) evaluated against a browser-truth resolver. Disagreement is
   the signal; payloads are generated compositionally and ranked by it.
2. **Verification ladder (L0–L4)** — candidates move from sink detection to
   static redirect-chain resolution, optional real-browser navigation (including
   per-probe DOM-marker proof for JavaScript sinks), and independent canary observation.
3. **Ground-truth lab** — a self-authored vulnerable app (25 bypassable
   endpoints across distinct validator idioms, sink mechanisms, injection
   surfaces, payload families, an OAuth authorize flow and a browser-engine
   differential) and 17 hardened / control endpoints, used to measure recall
   and guarantee zero false positives in CI.
4. **Impact classification** — findings distinguish observed redirect behavior,
   potential auth-flow exposure, and non-empty credential-like values delivered
   to the canary. Delivery is not treated as proof that a token is valid or
   redeemable.
5. **Evidence bundles** — each confirmed finding becomes a submittable directory:
   a written PoC, the raw request/response, the full redirect chain, the
   out-of-band canary proof, and a repro script.

## Safety & authorization

This is an active scanner that sends live requests. It is built to be used
**only** against systems you own or are explicitly authorized to test (an
in-scope BBP/VDP target, a lab, your own app). Three controls enforce that:

- **Scope lock.** Every outbound request passes a scope gate. With `--scope FILE`
  you list allowed hosts (`example.com` matches exactly; `*.example.com` matches
  the apex and subdomains). With no file, scope is **exact-host by default**; `--include-subdomains` explicitly opts
  into the target's subdomain tree. An off-scope host is **refused before the request is
  sent** and recorded — the scanner cannot wander.
- **Rate limiting.** `--rate` caps requests per second per host; `--concurrency`
  bounds in-flight requests. Be a polite guest.
- **Authorization acknowledgement.** The first active scan on a machine must
  acknowledge authorized use (`--authorized`, or an interactive confirm),
  recorded once so it is asked once.

```
$ redirectible scan https://not-in-scope.example/ --scope scope.txt --authorized
Refused: target host 'not-in-scope.example' is out of scope (good.com). No request sent.
```

Every host in the bundled examples (`trusted.com`, `evil.example`,
`127.0.0.1`, `localhost`) is a **lab-only placeholder**. The local lab and
in-process canary are used for offline tests; live L4 verification requires a
separately reachable canary service. See [`SECURITY.md`](SECURITY.md).

## Architecture

```
          ┌──────────┐   ┌──────────┐   ┌──────┐   ┌───────┐   ┌─────────┐   ┌────────┐
  target →│ discover │ → │ generate │ → │ rank │ → │ probe │ → │ verify  │ → │ report │
          │  params  │   │ payloads │   │ by   │   │ (async│   │ L0 → L4 │   │ bundles│
          │          │   │ (grammar)│   │ disag│   │ fetch)│   │ + canary│   │ + SARIF│
          └──────────┘   └──────────┘   └──────┘   └───────┘   └─────────┘   └────────┘
                                                        │            │
                                                   scope gate   OOB canary sink
                                                 (never off-scope)  (nonce proof)
```

## Benchmark

<!-- BENCHMARK:START (generated by `redirectible bench`; do not edit by hand) -->
_Results on a self-authored 42-endpoint ground-truth lab (25 vulnerable, 17 safe)._

| Metric | Value |
| --- | --- |
| Recall (confirmed L2+ / vulnerable) | **23/25 = 92%** |
| False positives (confirmed on safe) | **0** |
| Findings on any safe endpoint | **0** |
| Precision | **100%** |
| Confidence tiers | L2: 23 · L1: 2 |
| Requests sent to target | 2882 |

| Validator idiom | Vuln endpoints | Confirmed | Best tier |
| --- | --- | --- | --- |
| `(none)` | 4 | 4 | L2_CHAIN |
| `decode_once_startswith` | 1 | 1 | L2_CHAIN |
| `denylist_double_slash` | 1 | 1 | L2_CHAIN |
| `denylist_scheme_and_slashes` | 1 | 1 | L2_CHAIN |
| `denylist_scheme_separator` | 2 | 1 | L2_CHAIN |
| `numeric_or_trusted_host` | 1 | 1 | L2_CHAIN |
| `oauth_redirect_uri_prefix` | 1 | 1 | L2_CHAIN |
| `regex_subdomain` | 1 | 1 | L2_CHAIN |
| `startswith_scheme_host` | 10 | 9 | L2_CHAIN |
| `substring_contains_host` | 1 | 1 | L2_CHAIN |
| `urlparse_hostname_endswith` | 1 | 1 | L2_CHAIN |
| `urlparse_netloc_endswith` | 1 | 1 | L2_CHAIN |
<!-- BENCHMARK:END -->

**What this says, honestly.** The lab is *my own* corpus — I wrote both the
vulnerable endpoints and the hardened ones. The value is not a rigged win over
someone else's tool; it is **reproducibility, a transparent method, and the
zero-false-positive guarantee**. Every bypassable validator idiom is
confirmed, including the Part 3 payload families (alternate IPv4 literals and
Unicode host normalization) and the Part 5 browser-engine differential (a
path-relative `/\host` the guard reads as same-site but a browser folds to an
off-site `//host`). The two vulnerable endpoints not confirmed here
are client-side JS sinks (`javascript:` execution) that require a real browser
navigation (tier L3) to confirm; without a Chromium binary present they are
*detected* (L0/L1) but not *proven*, and the harness reports them honestly
rather than inflating recall. DOM-based redirects (a destination read at
runtime from `location.hash`/`document.URL`) are likewise browser-required: the
detector flags them as candidates but never counts them as confirmed.

**Reproduce it:**

```bash
pip install -e ".[dev]"
redirectible bench            # regenerates benchmark/results/ and prints this table
```

**Compare it against other scanners yourself.** I did not fabricate competitor
numbers — this sandbox has no network to install or run them. `benchmark/compare/`
ships adapter stubs and exact instructions to run OpenRedireX and Oralyzer
against the *same* lab on a networked machine, plus an empty results template.
See [`benchmark/compare/README.md`](benchmark/compare/README.md).

## External lab: the Open Redirect Academy

Beyond its own ground-truth lab, Redirectible ships a target catalogue and
runner for the [Open Redirect Academy](https://github.com/aryanchougule12/openredirectacademy),
an independent vulnerable lab with 113 cases (65 vulnerable, 48 safe controls)
and its own blind evaluator. The catalogue maps every Academy route to its
injection surface and the stable `case_id`; the runner drives the *real* scan
engine (controls → L0–L4 ladder → double-confirm) against each route with the
Academy's attacker sink as the canary, and classifies a case only from what the
engine confirms — never from the case's label.

```bash
# Start the Academy services, then:
redirectible academy --out academy-run.json                 # HTTP-only profile
redirectible academy --browser --out academy-run.json       # + client-side cases
redirect-academy evaluate academy-run.json [--browser]      # the Academy's own referee
```

Because the Academy is served entirely on `localhost` (origins differ only by
port), the engine runs **origin-scoped**: "left the site" means a different
*origin* (host **and** port), not a different registrable domain. Scored by the
Academy's own evaluator:

| Profile | Applicable vulnerable | Confirmed (recall) | False positives (precision) |
| --- | --- | --- | --- |
| `http-only` | 52 | 52 — **1.00** | 0 — **1.00** |
| `browser` | 65 | 65 — **1.00** | 0 — **1.00** |

Full coverage: every vulnerable case detected, zero false positives on all 48
safe controls. The browser profile confirms the client-side cases (DOM sources,
`window.open`, `postMessage`, meta/Refresh, and the Node legacy-slash parser
differential) by observing a real cross-origin navigation in Chromium.

The committed evaluator scorecards for both profiles live in
[`benchmark/academy/`](benchmark/academy/), and the
[`.github/workflows/academy.yml`](.github/workflows/academy.yml) CI job brings
the whole lab up from the Academy's own `compose.yaml` on every push to `main`
and fails the build on any missed vulnerable case or any false positive.
`redirectible academy --min-recall 1.0 --max-fp 0 [--browser]` is the gate.

## The verification ladder

Confidence is a tier, not a guess. A finding is only "confirmed" at **L2+**.

| Tier | Name | What was proven |
| --- | --- | --- |
| L0 | `CANDIDATE` | The parameter's value reaches a redirect sink. |
| L1 | `HEADER` | A response surface resolves (browser-truth) to the attacker origin. |
| L2 | `CHAIN` | Following the redirect chain actually lands off-site on the attacker origin. |
| L3 | `BROWSER` | A real browser reached the canary or observed the probe's unique DOM marker execute in a JS sink. |
| L4 | `OOB_PROVEN` | **An independent canary logged this probe's one-time nonce.** |

For dangerous-scheme values reflected into a JavaScript navigation sink, a static
string match is only a candidate. With `--browser`, Redirectible substitutes a
unique marker payload that changes only a local DOM attribute; Playwright reads
that attribute after navigation. A fresh marker is used for double-confirmation.
Without a successful marker observation, the finding is not labelled XSS or
Critical. This check uses no alert dialog or outbound marker beacon.

**L4 is independent evidence for one specific probe.** Each L4-capable
payload carries a unique nonce. Redirectible does not send that nonce to the
canary itself: a real browser must follow the target's redirect, and the canary
must record the exact nonce path. The scanner then performs only a read-only
lookup. This does not make the overall scanner's false-positive rate
"structurally zero"; that rate still has to be measured on a representative,
independently labelled corpus.

## Versioned payload packs

Payload generation is composed from named mutators. The versioned pack catalogue
links each technique to a short rationale, public research sources, expected
verification rung, browser requirement, and a regression test. Inspect it with:

```bash
redirectible payload-packs
redirectible payload-packs --json

# Explicitly opt into one pack during an authorized scan/hunt:
redirectible scan https://authorized.example/redirect?next=/home \
  --payload-pack url-authority --authorized
redirectible hunt authorized.example --payload-pack url-authority --authorized
```

The pack API (`generate_from_packs` / `generate_ranked_from_packs`) performs
local generation and differential ranking only; it does not send requests.
The repeatable `--payload-pack` option explicitly opts selected packs into
`scan` or `hunt`. The default payload set is unchanged. Browser-required
packs are rejected unless `--browser` is enabled, and their candidates (including
any duplicates already present in the baseline generator) are accepted only when
the browser rung actually passes. `--pack-max` caps the generated candidates
from all selected packs per injection surface (default 25). Every resulting live
request still passes the scanner's authorization acknowledgement, scope gate,
shared rate limiter, and verification ladder.

The existing scanner default remains unchanged. The stable packs document the
current mutator families; the WHATWG ASCII tab/LF/CR control-stripping pack is
marked **experimental** and is not enabled by default. That technique relies on
browser URL preprocessing, but an application server, proxy, or request parser
may normalize or reject those characters before they reach a redirect sink.
Promote it only after an authorized lab reproduces the complete request-to-
navigation behavior. A generated differential candidate is not proof of a
vulnerability.

## Research intelligence catalogue

The research catalogue is a curated, version-controlled index of sources reviewed
for Redirectible. It includes vendor advisories, researcher writeups, standards,
OWASP testing guidance, bug-bounty report summaries and a public penetration-test
sample. Inspect it with:

```bash
redirectible research-sources
redirectible research-sources --json
```

Each source records its publisher, source kind, evidence grade, URL, publication
date when the source explicitly states one, related CVEs, tags and a short
summary. Unknown publication dates are left unset rather than inferred.

**Evidence grades matter.** Vendor/security advisories and original researcher
writeups are distinguished from aggregated bug-bounty summaries. Aggregated
summaries link back to the original report and are not treated as primary
evidence. The public OX sample penetration-test PDF carries confidentiality
markings, so only its public metadata/link is indexed; Redirectible does not
copy target details, proof-of-concept text or report passages.

The catalogue is not an automatic web scraper and does not silently promote
new techniques. Research-only ideas such as leading C0 controls, multiple-@
userinfo parser differences, and OAuth error-path validation-order issues are
listed for investigation but have no active mutator. A technique moves into an
experimental pack only after a controlled regression case exists. Promotion to
stable requires browser/lab evidence, false-positive testing and CI validation.

## Install

```bash
# from a checkout
pip install -e ".[dev]"      # dev extras include the lab/canary servers

# or, once published
pipx install redirectible
```

Python 3.11+. Browser verification is optional (`pip install -e ".[browser]"`
plus `playwright install chromium`). Without Chromium, findings can reach L2
through static redirect-chain resolution, but L3/L4 are not claimed. L4 requires
Chromium to follow the redirect and a separately reachable canary service to
record the exact nonce. The in-process `--canary local` sink is intended for
offline harness tests; it is not reachable by a real Chromium process. Use a
reachable `--canary https://...` service for live L4 proof.

## Quickstart (against the bundled lab)

```bash
# 1. serve the ground-truth lab
redirectible lab serve --port 8080 &

# 2. scan an endpoint (the lab's validators trust trusted.com).
# Without a browser and externally reachable canary, this example confirms at L2.
redirectible scan http://127.0.0.1:8080/vuln/startswith \
    --param next --trusted-base https://trusted.com \
    --canary local --authorized --out ./report

# 3. read the evidence
cat report/findings/*/poc.md
```

## CLI

| Command | What it does |
| --- | --- |
| `redirectible hunt <domain>` | Discover a host's URLs (passive + active), filter to redirect candidates, scan them. |
| `redirectible hunt <domain> --stream` | Same, but discovery → filter → scan run concurrently with findings streaming out live. |
| `gau <domain> \| redirectible hunt <domain> --stdin` | Feed a URL list from stdin instead of discovering (composes with `--stream`). |
| `redirectible hunt <domain> --targets-file urls.txt` | Feed a URL list from a file instead of discovering. |
| `redirectible tui` | Launch the live interactive TUI: source toggles, URL cap, streaming findings. |
| `redirectible web [--port]` | Launch the local web dashboard (127.0.0.1): live findings over a WebSocket. |
| `redirectible scan <url>` | Discover params, probe, climb the ladder, write a report. |
| `redirectible verify <url> --param P --payload X` | Run one payload and print its tier. |
| `redirectible canary serve [--port]` | Run the out-of-band canary sink. |
| `redirectible lab serve [--port]` | Run the ground-truth vulnerable lab (local only). |
| `redirectible bench [--min-recall --max-fp --out]` | Score against the lab; CI regression gate. |
| `redirectible academy [--browser --out --origin --only]` | Scan the Open Redirect Academy lab; export an evaluator scorecard. |
| `redirectible version` | Print the version. |

Key `scan` options: `--param/-p` (repeatable; default = discovery),
`--scope FILE`, `--include-subdomains` (explicit scope opt-in), `--rate`
(req/s per host), `--concurrency`, `--canary local|URL`,
`--browser/--no-browser`, `--trusted-base ORIGIN`, `--include-unscored`,
`--max-candidates`, `--authorized`, `--out`.

## Hunt / recon mode

`redirectible hunt <domain>` turns a host into findings in one command: it
resolves and **locks scope**, discovers URLs from several sources, filters them
to redirect candidates, and runs the existing scan engine over the result — one
consolidated report.

- **Scope lock first.** A bare apex (`bbc.com`) locks to the apex only; add
  `--include-subdomains` for `*.bbc.com`. A subdomain (`account.bbc.com`) is
  always locked to that host alone. Matching is public-suffix-aware, so
  `evil-bbc.com` and `bbc.com.evil.com` are rejected, not fooled by a substring.
  **Every URL from every source must pass this gate before anything is tested**,
  and the scope-locked fetcher is a second backstop on every request.
- **Sources** (toggle with `--sources w,cc,urlscan,otx,crawl,sitemap,js`):
  passive archives — Wayback (`w`), Common Crawl (`cc`), urlscan (`urlscan`),
  OTX (`otx`); active — on-host crawl (`crawl`, depth-limited, robots-aware),
  `sitemap`, and JS mining (`js`). `--passive-only` skips anything that touches
  the target.
- **Candidate filter + dedup.** Keeps URLs with a redirect-ish parameter or a
  URL-shaped value, floats auth/SSO endpoints and params (`redirect_uri`,
  `RelayState`, `/login`, `/oauth`, …) to the top, and collapses near-duplicate
  templates (`?next=1/2/3` → one; `/u/1/redir`, `/u/2/redir` → one).

### Active crawler behaviour

The `crawl` source uses a continuous, bounded breadth-first frontier. It
keeps up to `--concurrency` candidates in flight and schedules newly discovered
pages as soon as a parent finishes, rather than waiting for every page at a
depth to finish. URLs are emitted after scope and robots checks, before page
expansion, so streaming consumers can start work promptly. URL identity drops
fragments and normalizes scheme/host casing and default ports; meaningful query
strings are preserved. The URL budget is reserved when a URL is queued, which
also bounds the frontier. Concurrent requests to one origin share one cached
robots lookup.

- HTML is parsed with Python's `HTMLParser`. Navigation links and form actions
  are crawled; static assets (images, stylesheets, media and script files) do not
  consume the page-crawl budget. Inline JS/JSON URL literals are treated as
  navigation hints, and the separate `js` source mines external scripts.
- HTTP 3xx `Location` destinations are discovered explicitly. They are resolved
  relative to the source URL and scope-checked before they can enter the queue;
  off-scope redirect destinations are never fetched.
- Robots policies are cached per origin (scheme, host and port). A missing
  robots file (404/410) permits crawling; 401/403 denies all paths; network
  errors and other unsuccessful responses fail closed for that origin. Requests
  use the `redirectible/0.1` User-Agent.
- When `--render` is enabled, Playwright applies the same scope check to every
  browser-context request, including redirects and subresources. If Chromium is
  unavailable, rendering degrades to static HTML discovery.
- Sitemap indexes and external JavaScript files are fetched concurrently with
  bounded workers. `--concurrency` sets the per-source worker ceiling, while
  the shared `--rate` limiter still governs the aggregate requests per host.
  The sitemap source honors `--max-urls`.
- The defaults are `--max-depth 10`, `--max-urls 20000`,
  `--max-page-bytes 2000000`, and `--max-links-per-page 1000`. Oversized
  response bodies are skipped for parsing, and link extraction is capped per
  page. The body-size cap is applied after the HTTP fetch has completed.


```bash
# against the bundled lab (served on trusted.com via the in-process fetcher):
redirectible hunt example.com --sources crawl,sitemap,js --authorized
```

Key `hunt` options: `--stdin`, `--targets-file FILE`, `--include-subdomains`,
`--browser/--no-browser`, `--passive-only`,
`--sources`, `--max-depth`, `--max-urls`, `--max-page-bytes`,
`--max-links-per-page`, `--render`, `--rate`, `--concurrency`,
`--canary local|URL`, `--scope FILE`, `--max-candidates`, `--authorized`,
`--out`, and (streaming) `--stream`, `--workers`, `--queue-size`.

> **Passive sources need network the build sandbox lacks.** Wayback, Common
> Crawl, urlscan and OTX live on hosts outside the CI allowlist, so they are
> validated here against `respx` mocks over recorded-shape fixtures
> (`tests/fixtures/`), not live calls. The end-to-end hunt (discover → filter →
> scan → confirmed findings) is demonstrated **entirely offline against the
> local lab** (`tests/test_hunt_e2e.py`). Point `hunt` at a real in-scope host
> to use the passive sources for real.

### Streaming (`--stream`)

By default the hunt is a batch pass: discover everything, then filter, then
scan. `--stream` runs every stage at once, joined by bounded queues, so the
moment a source yields its first URL it flows down the pipe and gets tested
while discovery is still going — findings print as they land.

- **Same findings as batch.** Streaming is a performance change, not a behaviour
  change: it finds the exact same confirmed-finding set as the batch hunt (the
  scope gate and candidate dedup are the same code), proven by a set-equality
  test on the lab (`tests/test_pipeline.py`).
- **One shared budget.** A single per-host token bucket (`--rate`) governs the
  crawler *and* the scanner together, so discovery and testing never gang up on
  a host — one limiter, not two.
- **Backpressure.** Every inter-stage queue is bounded (`--queue-size`); a slow
  scanner makes the filter, then the scope worker, then discovery block, so
  discovery can never outrun testing and balloon memory.
- **Live dedup.** A URL found by two sources (or two URLs differing only in
  values/ids) is tested once, via one shared template-normalised seen-set.
- **Graceful shutdown.** Ctrl-C stops discovery and drains what is already in
  flight; each confirmed finding's evidence bundle is written the instant it
  confirms, so partial results are always valid.

```bash
redirectible hunt example.com --stream --workers 8 --rate 10 --authorized
```

### Live TUI (`redirectible tui`)

`redirectible tui` is an interactive front-end over the same streaming pipeline.
Enter a target, toggle sources (or tick **All** / **Passive only**), set the
URL cap / rate / concurrency / workers, optionally enable headless `--render`,
tick the authorization box, and press **Start**. The screen shows per-source
discovery counts, the discovery→candidate→scan funnel, and a findings table that
fills the instant each confirmed finding lands — with a detail pane (payload,
redirect chain, impact, PoC path). **Stop** triggers the pipeline's graceful
drain. It drives `run_hunt_stream` directly and duplicates no scan logic.

```bash
redirectible tui
```

### Live web dashboard (`redirectible web`)

`redirectible web` serves the same live hunt in a browser. A FastAPI app, bound
to `127.0.0.1` only, serves a single dependency-light page and a WebSocket: the
backend runs the streaming pipeline and pushes per-source counts, the
discovery→candidate→scan funnel, and each finding the moment it hits L2+ to the
page, so the findings table updates in real time with no refresh. Click a row
for its evidence (payload, redirect chain, impact, `poc.md`). The authorization
box is required before any run, and **Stop** triggers the same graceful drain.
Like the TUI it is front-end only — it drives `run_hunt_stream` and duplicates
no scan logic.

The dashboard's **Crawl graph** is a navigable canvas, not a fixed diagram:
- Scroll to zoom toward the pointer, drag to pan, use **Fit graph** to return to
  an overview, and use URL search to focus a discovered node. Double-click a
  node to focus it; the minimap provides navigation across large graphs.
- At overview scale, URL groups are clustered. Zooming in reveals individual
  URLs and their directed parent→child edges. A URL referenced by several pages
  remains one node with multiple incoming edges.
- **Reference inventory** records observed navigation and resource references
  with their parent, depth, and extraction type (for example, `anchor`,
  `form_action`, `script_src`, `image_src`, or `inline_script`). Static
  assets remain visible as references but do not enter the page-crawl queue.
- **Crawl inventory** shows the later decisions and outcomes: scope, robots,
  URL/depth budget, HTTP status, content type, expansion, candidate
  classification, and scan status. Each reference is also classified locally
  for redirect-like parameter shapes; this is informational only and never
  authorizes a request. The graph distinguishes discovered from fetched and
  expanded URLs.
- **Candidate inventory** is one row per admitted URL + parameter pair. It
  shows the discovery source, priority, parameter family, observed-vs-synthetic
  provenance, queue/scan state, candidate-limit outcomes, and confirmed finding
  state. Families include OAuth/OIDC, SAML/SSO, logout, framework navigation,
  API callbacks, and generic navigation. Queue admission is emitted only after
  the candidate enters the bounded scan queue, so off-scope and robots-blocked
  reference matches never count as admitted candidates. Search and status
  filters are available; selecting a row focuses its graph node and matching
  finding evidence.

Parameter recognition is maintained as a context-aware observed-name catalogue.
The catalogue classifies names already present in discovered URLs; it does not
inject new parameters. The optional active-fuzz synthesis set remains a separate,
smaller allowlist so broader recognition does not silently increase request
volume. OAuth/OIDC and SAML/SSO families receive queue-priority preference only;
finding severity remains governed by independently verified impact evidence.
- Scope and robots decisions remain enforced. A robots-blocked or off-scope
  reference is visible for diagnosis but is never fetched by the crawler. The
  reference stream has a separate bounded cap of 100,000 parent→URL edges;
  `--max-urls` continues to cap page-crawl scheduling, not reference capture.

Depth is a hop count from the seed (seed = depth 0). Pages at the configured
maximum depth are fetched and expanded so their outgoing references remain
visible. Those child references are recorded one level beyond the limit with
`depth_limit` and are not queued or fetched. For example, max depth 10 fetches
pages at depths 0 through 10 and records depth-11 references as terminal nodes.

```bash
redirectible web --port 8090   # then open http://127.0.0.1:8090/
```

### Feeds (`--stdin` / `--targets-file`)

Already have a URL list from `gau`, `waybackurls`, `katana`, or a saved file?
Feed it straight in instead of discovering — redirectible slots into an existing
recon chain:

```bash
gau example.com | redirectible hunt example.com --stdin --stream --authorized
redirectible hunt example.com --targets-file urls.txt --authorized
```

- A feed goes through the **same pipeline** — scope gate, filter/rank, shared
  rate limit, streaming — untouched.
- **Scope is still enforced.** A feed is never trusted blindly: off-scope and
  look-alike lines (`trusted.com.evil.com`) are dropped by the one central scope
  gate and counted in the recon's `scope_dropped`, so a piped-in URL for another
  host is never fetched.
- **Bounded intake.** Lines are read lazily (stdin off the event loop), so a
  fast `cat huge.txt |` can't outrun the scanners.
- Given a feed, discovery is off unless you also pass `--sources` (then both run).

## Honest limitations

- The benchmark corpus is **self-authored**. It measures reproducibility and
  the zero-FP property, not superiority over another tool; run `benchmark/compare/`
  to put it head-to-head yourself.
- **L3 needs Chromium.** It replays the initial probe method, body, and explicit
  headers. Probe-supplied headers are removed on cross-origin redirects; probes
  containing authentication/session headers are skipped rather than replayed
  without their session. HTTPX cookie-jar credentials are detected and also
  cause L3 to skip; the browser does not clone the HTTPX cookie jar. Without a
  browser binary, client-side JS-sink redirects are detected but not confirmed.
- The JS-sink surface uses a **heuristic regex** to spot `location =`-style
  sinks; a heavily obfuscated sink can slip past it.
- The disagreement score is a **count of fooled validators**, not a
  prevalence-weighted estimate of real-world frameworks — it ranks likelihood,
  it does not claim a base rate.
- **Passive hunt sources aren't exercised live in CI** — they need network the
  sandbox lacks, so they're fixture-tested (see the hunt-mode note above).
- The crawler parses static HTML with Python's `HTMLParser`; it does not execute
  every site's JavaScript. The separate JS miner uses heuristic regexes over
  downloaded script text, so dynamically constructed or heavily obfuscated
  runtime URLs can still be missed.
- In `--stream`, `--max-candidates` is a **best-effort cap** reached as
  candidates arrive (highest-priority first, via the priority queue), not the
  global top-N the batch hunt selects after sorting; when the cap doesn't
  truncate, streaming and batch scan the identical candidate set.

## Roadmap

- **Streaming pipeline** — shipped: `hunt --stream` runs discovery, filtering
  and scanning concurrently with one shared rate limit and real backpressure
  (see [Streaming](#streaming---stream)).
- **URLs from stdin / file** — shipped: `hunt --stdin` and `--targets-file` feed
  an external URL list through the same pipeline, scope gate and all
  (see [Feeds](#feeds---stdin----targets-file)).
- **Injection methods & locations** — shipped: beyond the query string the
  scanner now auto-probes path segments, POST form/JSON bodies, reflected
  headers (`X-Forwarded-Host`, `Referer`, `X-Forwarded-For`) and HPP/array
  parameter behaviours, keeping the single strongest hit per parameter. Five
  new lab endpoints measure it; recall rose 14/16 → 19/21.
- **Wider payload families** — shipped: the resolver canonicalizes alternate
  IPv4 literals (decimal-dword, octal, hex) and percent-decodes the host before
  IDNA, so bypasses that survive IP canonicalization or Unicode host
  normalization now confirm. Two new vulnerable endpoints (plus hardened
  counterparts) measure it; recall rose 19/21 → 21/23.
- **Impact & OAuth** — shipped: every finding is classified into its real
  consequence, and a weak OAuth authorize endpoint in the lab proves
  authorization-code theft out of band — the canary logs the `code` the server
  appends to the bypassed `redirect_uri` landing on the attacker host, so the
  token theft is observed, not inferred. One new vulnerable endpoint (plus a
  spec-correct exact-match hardened counterpart); recall rose 21/23 → 22/24.
- **DOM & browser-engine differential** — shipped: a path-relative `/\host`
  that a "relative path only, reject `//`" guard allows but a browser folds to
  an off-site `//host` is now confirmed out of band (no browser needed, via the
  header path), and the detector flags DOM-based redirect gadgets
  (`location.hash`/`document.URL` read straight into a navigation sink) as
  browser-required candidates — surfaced honestly, never counted as confirmed.
  One new vulnerable endpoint (plus a hardened counterpart); recall rose
  22/24 → 23/25.
- **Detection surfaces & docs** — shipped: the engine's client-side sink
  detection now covers every window proxy (`document.location`, `self.location`,
  `top`/`parent`, and `window.location.href`), not just `location.href`, so a
  redirect written any of those ways is read on the same footing; a bare
  `var location = …` is deliberately not treated as a sink. The response-surface
  taxonomy (`Location`/`Refresh`/meta-refresh/JS sinks/DOM candidates) is
  documented in [`METHODOLOGY.md`](METHODOLOGY.md). This broadens detection
  coverage without adding any auto-confirmable surface, so recall stays 23/25
  and the zero-false-positive guarantee is unchanged.
- **Recursive & headless crawler** — shipped: `hunt --sources crawl` now crawls
  exhaustively (scope-locked, loop-safe), following links to any depth until the
  frontier empties or a safety bound stops it — `--max-urls` (default 20000), an
  optional `--max-depth` ceiling, and the shared per-host rate limit. `--render`
  renders pages in headless Chromium to find links a single-page app injects
  only after its JavaScript runs, degrading cleanly to a static crawl when no
  browser is available. New recon lab fixtures (a depth-4 link graph and a
  script-built SPA link) and tests measure recursion, the URL cap, loop-safe
  dedup, the scope lock against a lookalike host, and the headless path; the
  benchmark is unchanged (crawl fixtures are not scanned endpoints).
- **Live interactive TUI** — shipped: `redirectible tui` is a [Textual](https://textual.textualize.io/)
  front-end over the streaming pipeline. Pick sources (with All / Passive-only
  toggles), set the URL cap, rate, concurrency and workers, tick authorization,
  and watch per-source discovery counts, the discovery→candidate→scan funnel,
  and confirmed findings fill a live table the instant each one hits L2+. Stop
  uses the pipeline's own graceful drain. The front-end duplicates no scan logic:
  it drives `run_hunt_stream` and reads its `on_finding` / `on_stat` callbacks.
  Driven headlessly under Textual's Pilot against the lab, so CI proves findings
  stream live without a screen.
- **Local web dashboard** — shipped: `redirectible web` serves the same live hunt
  in a browser. A FastAPI app bound to `127.0.0.1` only serves a dependency-light
  single page and a WebSocket; the backend runs the streaming pipeline and pushes
  per-source counts, the funnel, and each finding the instant it hits L2+, so the
  table updates with no refresh and a row click shows its evidence (payload,
  chain, impact, `poc.md`). Authorization is enforced before any run and Stop
  drains gracefully. Front-end only — it drives `run_hunt_stream` and duplicates
  no scan logic. Tests drive the real ASGI app in-process (HTTP via
  `httpx.ASGITransport`, a minimal ASGI WebSocket harness for `/ws`), proving
  findings stream live over the socket without a browser; the benchmark is
  unchanged.

## Documentation

- [`METHODOLOGY.md`](METHODOLOGY.md) — the validator panel, the differential
  scoring, the ladder, the false-positive controls, and how the benchmark is
  computed. The depth lives here.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — how to add a mutator or validator and
  run the gate locally.
- [`SECURITY.md`](SECURITY.md) — responsible-use and reporting.

## License

MIT — see [`LICENSE`](LICENSE).
