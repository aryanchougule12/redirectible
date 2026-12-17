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

2. **`//evil.com` fools 0 of the 9 validators.**
   It is cross-site (browser resolves to `evil.com`), but every modelled
   validator correctly blocks or rejects protocol-relative URLs
   (`denylist_double_slash` blocks `//`; the allowlists don't match). This is a
   control: the engine reports `crosses_site=True` with `disagreement_score=0`,
   showing it does not claim a bypass the validators would have stopped.
   `test_scheme_relative_crosses_but_validators_all_catch_it` pins this.

### Robust validators kept on purpose

`urlparse_netloc_eq` (exact netloc match) and `urlparse_hostname_endswith`
(`.trusted.com` dotted suffix) are not fooled by any pinned payload. They are
kept deliberately: a differential is only meaningful if the panel also contains
idioms that correctly reject a bypass. `test_validators.py` pins that both
reject the `@` userinfo bypass while admitting legitimate same-site URLs.

### Panel size

Exactly the 9 idioms from the brief's table are implemented. A common 10th
idiom — `if "://" in url: block()` — would be the one fooled by `//evil.com`;
it is intentionally left out to stay faithful to the brief. Adding it is a
one-line change if a protocol-relative bypass case is wanted in the differential
rather than as a control.
