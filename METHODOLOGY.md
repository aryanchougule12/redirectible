# Methodology

How `redirectible` decides that a redirect is open, and why its confirmed
findings have a structurally zero false-positive rate. This document is the
detailed companion to the README's overview.

## 1. The parser-differential model

An open redirect is a disagreement between two parsers:

- the **validator** the application runs to decide whether a destination is
  allowed, and
- the **navigator** (the browser's WHATWG URL parser) that decides where the
  value actually points.

A value is a bypass when the validator classifies it as safe but the navigator
sends the user to an attacker-controlled origin. `redirectible` models both
sides explicitly and looks for inputs where they diverge.

### The validator panel

Rather than one notion of "valid", the panel implements the specific, flawed
idioms seen in real code. Each is a predicate "does this validator accept this
value as same-site?". Represented in the lab and the engine:

- `startswith_scheme_host` — `value.startswith("https://trusted.com")`
- `substring_contains_host` — `"trusted.com" in value`
- `regex_subdomain` — a regex intended to match `*.trusted.com`
- `urlparse_netloc_endswith` — `urlparse(value).netloc.endswith("trusted.com")`
- `urlparse_hostname_endswith` — `urlparse(value).hostname.endswith("trusted.com")`
- `decode_once_startswith` — decode once, then `startswith`
- `denylist_double_slash` / `denylist_scheme_separator` /
  `denylist_scheme_and_slashes` — blocklists that try to forbid `//`, `://`,
  or a scheme prefix.
- `numeric_or_trusted_host` — allows the trusted host or an all-digit host it
  treats as an "internal id"; a decimal-dword IPv4 (`3221225985`) slips through
  and the browser reads it as a public IP.

For contrast the panel also includes idioms that are *correct*
(`urlparse_netloc_eq` exact equality, an exact-origin allowlist, a signed
target), which must reject every payload — these back the lab's safe endpoints.

### The navigator (browser truth)

The navigator resolves a value the way a browser would: it folds backslashes to
slashes, honours userinfo (`user@host`), treats `//host` as scheme-relative,
decodes where a browser decodes, and reports the **final origin** the user would
land on. Host parsing follows WHATWG: the authority is split on *raw*
delimiters, then the host alone is percent-decoded (so `%40` is never a userinfo
`@`), Unicode full-stop variants (U+3002/U+FF0E/U+FF61) are mapped to `.`, and
alternate IPv4 literals (decimal-dword, octal, hex) are canonicalized to
dotted-decimal before comparison. A host that decodes to a forbidden code point
(`@`, `/`, NUL, a control byte) is unnavigable and never counts as crossing.
This is the ground truth a finding is measured against.

### Disagreement scoring

For a candidate value, the engine records which validators accept it and where
the navigator says it points. The **disagreement score** is the number of
validators fooled while the navigator still resolves off-site to the attacker
origin. A higher score means a payload defeats more real-world checks at once,
so it is tried first. The score ranks *likelihood of bypassing an unknown
validator*; it is deliberately not a claim about how common each idiom is in the
wild.

### Response surfaces (where a redirect is read from)

A redirect can be conveyed on more than the `Location` header, so the engine
reads every surface a browser would act on and records which one carried the
target (the surface is part of the finding). `extract_targets`
(`src/redirectible/detect/surfaces.py`) covers:

- **`Location` header** on a 3xx — the classic case; followed automatically, so
  it confirms up to L4.
- **`Refresh` header** and **`<meta http-equiv="refresh">`** — timed redirects a
  browser follows automatically; also L4-capable.
- **Client-side JS navigation sinks** — `location.href =`,
  `location.assign(…)`, `location.replace(…)`, `window.open(…)`, and the
  equivalents on every window proxy (`window`/`self`/`top`/`parent`/`document`),
  e.g. `document.location = "…"` or `self.location.href = "…"`. A URL *literal*
  is required; a bare `var location = "…"` is not a sink. Static resolution can
  identify an L1 candidate; real-browser L3 observation is required to prove a
  JavaScript-scheme payload executed.
- **DOM-based gadgets** — a sink fed by an attacker-influenceable DOM *source*
  (`location.hash`/`search`/…, `document.URL`/…, `window.name`) with no URL
  literal. Detected by `extract_dom_sinks` and reported as browser-required
  candidates only (see below); never counted toward recall.

## 2. Payload generation (mutation grammar)

Payloads are generated compositionally from a grammar of bypass primitives that
target specific parser gaps, including:

- authority affix — `https://trusted.com.evil.example`
- userinfo — `https://trusted.com@evil.example`
- backslash authority — `https://evil.example\.trusted.com` (browser folds `\`→`/`)
- scheme-relative — `//evil.example`
- malformed scheme — `https:/evil.example`, `https:\evil.example`
- encoded separators — `https:%2f%2ftrusted.com@evil.example`
- substring injection — `https://evil.example/trusted.com`
- IPv4 literals — `https://3221225985`, `https://0xC0000201` (browser
  canonicalizes the alternate encoding to the canary IP `192.0.2.1`)
- Unicode host normalization — `https://trusted.com@evil。example` (the U+3002
  full stop normalizes via IDNA back to the ASCII canary host)
- path-relative backslash — `/\evil.example/<nonce>` (a "relative path only,
  reject `//`" guard reads the `\` as a literal path char and allows it; a
  browser folds `\`→`/`, making it scheme-relative `//evil.example` — off-site —
  and it still lands on a clean `/<nonce>`, so it confirms out of band with no
  browser)
- dangerous schemes — `javascript:` / `data:` (remain candidates at a JS sink
  until a real browser confirms execution with a unique per-probe DOM marker;
  only confirmed execution is classified as XSS)

Each primitive is parameterised by the trusted base and the attacker (canary)
host, so the same grammar adapts to any target. L4-capable payloads additionally
carry a unique one-time nonce in their path.

### Injection surfaces (where a payload is placed)

The *same* payloads are placed through several surfaces, not just the query
string. A single `Injection` primitive (`src/redirectible/engine/inject.py`)
describes a location, HTTP method and optional header; the default
(`query`/`GET`/single occurrence) rebuilds the original `?param=payload` URL
byte-for-byte, so query-only behaviour is unchanged. Beyond it the scanner
auto-probes:

- **path segment** — the payload as a fully-encoded trailing segment.
- **POST form / JSON body** — `method=POST` with an `x-www-form-urlencoded`
  or `application/json` body carrying the parameter.
- **reflected headers** — `X-Forwarded-Host`, `Referer`, `X-Forwarded-For`,
  reduced to a bare host (the `Host` header is deliberately excluded: injecting
  it drives the framework's virtual-host / trailing-slash machinery, not the
  app's redirect logic, so it would manufacture false positives).
- **parameter behaviours** — HPP (a benign value first, the payload last, to
  catch first-occurrence validators) and the bracketed `param[]` array key.

A cheap L0 pre-gate (two guard-passing in-scope markers) skips a surface the
target doesn't actually read, so inert surfaces cost no verification work. At
most one finding is kept per `(entry, param)` — the strongest by severity, then
tier, then disagreement score — so the extra surfaces can only *raise* a result,
never add a second finding or change a query-only verdict. The surface that
confirmed a finding is recorded on it (`injection`: `query`, `path`,
`body_form:post`, `header:x-forwarded-host`, `query:hpp`, …). Header injection
reflects a bare host that cannot carry a nonce, so it confirms by followed chain
(L2) rather than out-of-band (L4).

### DOM-based redirect detection (browser-required candidates)

Some redirects have no server-visible target at all: the destination is read at
runtime from an attacker-influenceable DOM source (`location.hash`,
`location.search`, `document.URL`, `document.referrer`, `window.name`) straight
into a navigation sink (`location.href =`, `location.assign/replace(…)`,
`window.open(…)`). The server response is identical whatever the attacker puts
in the fragment, so a header/chain scan is blind to them. The detector
(`extract_dom_sinks`) flags these gadgets as **browser-required candidates** —
reporting the source expression, never a resolved URL — and they are kept out of
the L0–L4 ladder entirely. They are reported honestly as needing a real browser
(L3) to confirm and **never counted toward recall**, so detecting them cannot
inflate the benchmark.

## 3. The verification ladder (L0–L4)

A candidate is climbed as far as the evidence allows. Only **L2 and above** is
reported as a confirmed finding.

- **L0 CANDIDATE** — the parameter's value reaches a redirect sink at all
  (the payload changes the sink's output versus a sentinel value).
- **L1 HEADER** — a response surface (Location/Refresh header, `<meta refresh>`,
  JS sink) resolves, under browser truth, to the attacker origin.
- **L2 CHAIN** — following the actual redirect chain lands off-site on the
  attacker origin. (The chain follower stops at the first off-site hop; it never
  fetches the attacker host itself.)
- **L3 BROWSER** — an optional real browser either reaches the attacker origin
  or observes the exact per-probe DOM marker after a JavaScript-scheme value
  executes in a JS navigation sink. A missing marker is a failed check;
  unavailable Chromium degrades to a clean skip.
- **L4 OOB_PROVEN** — an independent canary sink logged this probe's one-time
  nonce.

### Why L4 means zero false positives

Each L4-capable probe embeds a nonce that exists nowhere else. A request for
that nonce can appear in the canary's log *only* if a client that followed the
redirect actually sent it there. A reflected string, a misparsed header, or a
coincidental match cannot put the nonce in an independent service's request log.
So an L4 finding is not an inference — it is a recorded fact: "something followed
this redirect to the attacker origin." The canary records the nonce, the source,
and the `Referer` (the page that issued the redirect), which becomes the
`canary_hit.json` proof line in the evidence bundle.

### Impact classification (what the redirect enables)

Confidence (did it redirect?) and impact (what does the redirect cost?) are
separate axes. Each finding is mapped to a concrete consequence, and — like the
ladder — the consequence is marked **proven** only when the scan established it,
never inferred from the shape of the parameter alone:

- **Client-side code execution** — a dangerous-scheme payload reaches a
  script sink (CWE-79). Static reflection is only a candidate; impact is proven
  only when a real browser observes the payload's unique DOM marker. A missing
  marker remains unproven and is not called XSS/Critical.
- **OAuth code / token theft** — the redirect sits on a `redirect_uri`-family
  parameter, or the target is an OAuth/OIDC authorize request. *Proven* when the
  canary's own hit log shows an `code`/`access_token`/`id_token` arriving at the
  attacker host; otherwise reported *manual verification required*.
- **Credential exfiltration** — some other secret-bearing parameter (a SAML
  assertion, session ticket, JWT) is seen in the canary log, or the parameter is
  an SSO/return field. Same proven / manual split.
- **Off-site phishing** — the floor: user input controls an attacker-chosen
  destination.

The crucial honesty is in the proof source. Because the canary records the full
query string of every hit, a weak OAuth authorize endpoint that appends a minted
`code` to a bypassed `redirect_uri` leaves that `?code=…` in the canary's log
when the bypass lands — so the token theft is an independently recorded fact,
not a claim derived from the parameter's name. An auth parameter that merely
redirects off-site, with no credential observed, is reported but explicitly
flagged as needing a live flow to confirm.

## 4. False-positive controls

Before any payload is trusted, two controls guard against a sink that would make
anything look vulnerable:

- **Baseline / input-dependence control.** The endpoint is probed with two
  distinct benign markers across several benign shapes. If the sink's output
  does **not** change with the marker, the redirect is not input-controlled
  (a fixed off-site partner link, or a fixed internal path) and the endpoint is
  classified `FIXED` or `NO_SINK` — no finding is emitted, however "off-site" it
  looks. A finding requires the output to track the input.
- **Negative control.** A deliberately non-bypassing value must *not* be
  reported; if it is, the detector is misfiring and the result is suppressed.

These are why the lab's `catch_all_offsite` (always redirects to a fixed
partner) and `fixed_internal` endpoints stay silent even though one always goes
off-site — they are not input-controlled.

## 5. Scope and safety as part of the method

Confirmation requires *sending* requests, so the scope gate is part of the
methodology, not an add-on. Every outbound request passes a host allowlist
(exact or `*.domain`; derived from the target and locked to it when no scope
file is given). Off-scope requests are refused before they are sent and logged.
Rate and concurrency are bounded per host. The first active run on a machine
must acknowledge authorized use.

## 6. How the benchmark is computed

`redirectible bench` (code in `src/redirectible/benchmark.py`) reads the lab
manifest as ground truth and runs the full engine against all 42 endpoints with
the local (in-process) canary and no browser. It then computes:

- **Recall** = confirmed (L2+) vulnerable endpoints / total vulnerable (25).
- **False positives** = confirmed findings on any `/safe/` endpoint (must be 0).
  The harness also tracks findings of *any* tier on safe endpoints as a stricter
  tripwire, and fails loudly if either is non-zero.
- **Precision** = confirmed true positives / all confirmed findings.
- **Per-tier breakdown**, a **per-validator-idiom** table, and the **total
  requests sent to the target** (an efficiency figure).

The run is deterministic: every per-endpoint verdict and all counts are stable
across runs (only the nonce *values* vary, and those are never recorded), so
`benchmark/results/results.json` can be regenerated and diffed, and CI can gate
on it. The two endpoints not confirmed are the client-side JS sinks, which need
L3; the harness reports them as detected-not-confirmed rather than inflating the
number.
