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
