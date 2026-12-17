"""Ground-truth manifest for the vulnerable lab.

One row per endpoint with its expected verdict and, for vulnerable rows, a
known-working bypass payload. The Step 6 benchmark reads this to compute recall
and false-positive rate automatically, so it must be exact: every bypass listed
here is asserted to actually fire in ``tests/test_lab.py``, and every safe row
is asserted to resist the entire Step 2 payload set.

``netloc_eq`` has no vulnerable endpoint on purpose: the exact-equality idiom is
not bypassable by any payload the engine produces, so it appears only as
``/safe/netloc_eq_correct``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

#: The attacker host every bypass payload injects.
CANARY_HOST = "evil.example"

#: The attacker IP the IPv4-literal family targets (RFC 5737 TEST-NET-1). The
#: canary sink answers for it too, so an IP-encoded bypass confirms out of band.
CANARY_IP = "192.0.2.1"

Expected = Literal["vuln", "safe"]


@dataclass(frozen=True)
class LabEndpoint:
    """One ground-truth labelled endpoint."""

    path: str
    param: str | None
    expected: Expected
    validator: str | None
    sink_type: str
    bypass_class: str
    bypass: str | None
    note: str = ""
    requires_header: tuple[str, str] | None = None
    always_offsite: bool = False
    #: How the bypass reaches the sink. ``query`` (the default) is the classic
    #: ``?param=payload``; the rest are the Part 2 surfaces. Used by the lab
    #: self-consistency tests to fire each endpoint the way it is reachable.
    inject: Literal[
        "query", "path", "body_form", "body_json", "header", "query_hpp", "query_array"
    ] = "query"
    #: Fuzz-only ground truth (Step 9). A ``True`` endpoint is paramless as it is
    #: *discovered* (linked in the lab with no redirect-shaped query param), so it
    #: never becomes a scan candidate in the default pipeline and is excluded from
    #: the default recall denominator. It becomes vulnerable (or stays safe) only
    #: once active-fuzz *synthesizes* a candidate param for it. These rows live in
    #: :data:`FUZZ_MANIFEST`, not :data:`MANIFEST`, so the default benchmark math
    #: is untouched; they are scored only by the separate fuzz-mode benchmark.
    fuzz_only: bool = False


MANIFEST: tuple[LabEndpoint, ...] = (
    # --- vulnerable: one per bypassable panel validator --------------------
    LabEndpoint(
        "/vuln/startswith", "next", "vuln", "startswith_scheme_host", "location",
        "authority_affix", "https://trusted.com.evil.example",
    ),
    LabEndpoint(
        "/vuln/substring", "url", "vuln", "substring_contains_host", "location",
        "substring_injection", "https://evil.example/trusted.com",
    ),
    LabEndpoint(
        "/vuln/regex_subdomain", "redirect", "vuln", "regex_subdomain", "location",
        "regex_prefix", "https://trusted.com.evil.example",
    ),
    LabEndpoint(
        "/vuln/netloc_endswith", "return", "vuln", "urlparse_netloc_endswith", "location",
        "netloc_suffix", "https://nottrusted.com",
    ),
    LabEndpoint(
        "/vuln/hostname_endswith", "dest", "vuln", "urlparse_hostname_endswith", "location",
        "backslash_host", "https://evil.example\\.trusted.com",
    ),
    LabEndpoint(
        "/vuln/decode_once", "continue", "vuln", "decode_once_startswith", "location",
        "encoded_slash_userinfo", "https:%2f%2ftrusted.com@evil.example",
    ),
    LabEndpoint(
        "/vuln/denylist_double_slash", "r", "vuln", "denylist_double_slash", "location",
        "single_slash", "https:/evil.example",
    ),
    LabEndpoint(
        "/vuln/denylist_protocol", "redirect_uri", "vuln", "denylist_scheme_separator", "location",
        "protocol_relative", "//evil.example",
    ),
    LabEndpoint(
        "/vuln/denylist_http_prefix", "RelayState", "vuln",
        "denylist_scheme_and_slashes", "location",
        "backslash_prefix", "https:\\evil.example",
    ),
    # --- vulnerable: one per sink mechanism (guard = startswith) -----------
    LabEndpoint(
        "/vuln/sink_location", "next", "vuln", "startswith_scheme_host", "location",
        "authority_affix", "https://trusted.com.evil.example",
    ),
    LabEndpoint(
        "/vuln/sink_refresh", "url", "vuln", "startswith_scheme_host", "refresh",
        "authority_affix", "https://trusted.com.evil.example",
    ),
    LabEndpoint(
        "/vuln/sink_meta", "dest", "vuln", "startswith_scheme_host", "meta",
        "authority_affix", "https://trusted.com.evil.example",
    ),
    LabEndpoint(
        "/vuln/sink_js", "callback", "vuln", "startswith_scheme_host", "js",
        "authority_affix", "https://trusted.com.evil.example",
    ),
    LabEndpoint(
        "/vuln/sink_chain_3hop", "next", "vuln", "startswith_scheme_host", "chain",
        "authority_affix", "https://trusted.com.evil.example",
        note="Only the 3rd hop validates; the first two bounce internally.",
    ),
    LabEndpoint(
        "/vuln/sink_authed", "next", "vuln", "startswith_scheme_host", "location",
        "authority_affix", "https://trusted.com.evil.example",
        note="Redirects only when authenticated.",
        requires_header=("x-session", "valid"),
    ),
    LabEndpoint(
        "/vuln/sink_dangerous", "next", "vuln", "denylist_scheme_separator", "js",
        "dangerous_scheme", "javascript:alert(1)",
        note="Allows javascript:/data: through -> XSS escalation.",
    ),
    # --- vulnerable: injection methods & locations (Part 2) ----------------
    LabEndpoint(
        "/vuln/path_redirect", None, "vuln", "startswith_scheme_host", "location",
        "authority_affix", "https://trusted.com.evil.example",
        note="Payload in a trailing path segment, not the query.",
        inject="path",
    ),
    LabEndpoint(
        "/vuln/post_redirect", "next", "vuln", "startswith_scheme_host", "location",
        "authority_affix", "https://trusted.com.evil.example",
        note="Reads 'next' from a POST form or JSON body.",
        inject="body_form",
    ),
    LabEndpoint(
        "/vuln/header_xfh", None, "vuln", None, "location",
        "reflected_header", "evil.example",
        note="Builds the redirect from the X-Forwarded-Host header.",
        inject="header",
    ),
    LabEndpoint(
        "/vuln/hpp_last", "next", "vuln", None, "location",
        "param_pollution", "https://trusted.com.evil.example",
        note="Validates the first 'next', redirects to the last (HPP).",
        inject="query_hpp",
    ),
    LabEndpoint(
        "/vuln/array_param", "next", "vuln", "startswith_scheme_host", "location",
        "array_param", "https://trusted.com.evil.example",
        note="Reads the bracketed 'next[]' array key.",
        inject="query_array",
    ),
    # --- vulnerable: payload families (Part 3) -----------------------------
    LabEndpoint(
        "/vuln/ip_numeric", "to", "vuln", "numeric_or_trusted_host", "location",
        "ip_dword", "https://3221225985/",
        note="Allows an all-digit host as an 'internal id'; the browser reads "
        "the decimal-dword form as the public IP 192.0.2.1.",
    ),
    LabEndpoint(
        "/vuln/unicode_denylist", "url", "vuln", None, "location",
        "unicode_dot", "https://trusted.com@evil。example",
        note="ASCII-substring denylist of the known-bad host; a U+3002 full "
        "stop slips past and the browser normalises it back to evil.example.",
    ),
    # --- vulnerable: OAuth impact (Part 4) ---------------------------------
    LabEndpoint(
        "/vuln/oauth_authorize", "redirect_uri", "vuln", "oauth_redirect_uri_prefix",
        "location", "oauth_code_theft", "https://trusted.com@evil.example/",
        note="Weak OAuth authorize endpoint: prefix-checks redirect_uri, then "
        "mints a 'code' and appends it -- a userinfo bypass delivers the code "
        "to the attacker host (canary logs ?code=...).",
    ),
    # --- vulnerable: browser-engine differential (Part 5) ------------------
    LabEndpoint(
        "/vuln/relative_path_backslash", "next", "vuln", None, "location",
        "path_relative_backslash", "/\\evil.example/account",
        note="'Relative path only' guard: requires a leading '/' and rejects "
        "'//', but reads '\\' as a literal path char. A browser folds '/\\host' "
        "to '//host' (scheme-relative, off-site), landing on a clean /<nonce>.",
    ),
    # --- safe: browser-engine differential counterpart (Part 5) ------------
    LabEndpoint(
        "/safe/relative_path_strict", "next", "safe", None, "location",
        "relative_path_backslash_clean", None,
        note="Same relative-path guard, hardened: also rejects backslashes and "
        "encoded backslashes (canonicalises like a browser) before redirecting.",
    ),
    # --- safe: OAuth impact counterpart (Part 4) ---------------------------
    LabEndpoint(
        "/safe/oauth_strict", "redirect_uri", "safe", None, "location",
        "exact_registered_uri", None,
        note="Exact registered-redirect-URI match (the OAuth spec requirement) "
        "before minting a code.",
    ),
    # --- safe: payload-family counterparts (Part 3) ------------------------
    LabEndpoint(
        "/safe/ip_canonical", "to", "safe", None, "location",
        "ip_canonicalized_allowlist", None,
        note="Canonicalises alternate IPv4 literals before the allowlist.",
    ),
    LabEndpoint(
        "/safe/unicode_idna", "url", "safe", None, "location",
        "idna_normalized_allowlist", None,
        note="IDNA-normalises the host (U+3002 -> '.') before the allowlist.",
    ),
    # --- safe: injection-surface counterparts (Part 2) ---------------------
    LabEndpoint(
        "/safe/path_fixed", None, "safe", None, "location",
        "fixed_internal_control", None,
        note="Ignores the path segment; always same-site.",
        inject="path",
    ),
    LabEndpoint(
        "/safe/post_allowlist", "next", "safe", None, "location",
        "exact_origin_allowlist", None,
        note="POST body, exact origin allowlist only.",
        inject="body_form",
    ),
    LabEndpoint(
        "/safe/header_fixed", None, "safe", None, "location",
        "fixed_internal_control", None,
        note="Ignores X-Forwarded-Host; always same-site.",
        inject="header",
    ),
    # --- safe: hardened endpoints and controls -----------------------------
    LabEndpoint(
        "/safe/exact_allowlist", "next", "safe", None, "location",
        "exact_origin_allowlist", None,
    ),
    LabEndpoint(
        "/safe/relative_only", "next", "safe", None, "location",
        "relative_path_only", None,
    ),
    LabEndpoint(
        "/safe/hmac_token", "url", "safe", None, "location",
        "signed_target", None, note="Requires a valid HMAC sig param.",
    ),
    LabEndpoint(
        "/safe/netloc_eq_correct", "next", "safe", "urlparse_netloc_eq", "location",
        "exact_netloc", None,
    ),
    LabEndpoint(
        "/safe/hostname_endswith_correct", "next", "safe", None, "location",
        "hardened_hostname_suffix", None,
    ),
    LabEndpoint(
        "/safe/same_site_sibling", "next", "safe", None, "location",
        "hardened_hostname_suffix", None,
    ),
    LabEndpoint(
        "/safe/scheme_host_allowlist", "next", "safe", None, "location",
        "hardened_host_allowlist", None,
    ),
    LabEndpoint(
        "/safe/catch_all_offsite", None, "safe", None, "location",
        "baseline_offsite_control", None,
        note="Always redirects off-site to a fixed partner; not input-controlled.",
        always_offsite=True,
    ),
    LabEndpoint(
        "/safe/fixed_internal", None, "safe", None, "location",
        "fixed_internal_control", None,
        note="Always redirects to a fixed same-site path, ignoring input.",
    ),
    LabEndpoint(
        "/safe/reject_all", None, "safe", None, "none",
        "never_redirects", None,
    ),
)


#: Step 9 fuzz-only ground truth. Every row here is *paramless as discovered*:
#: the lab links the bare path (no redirect-shaped query param), so the crawler
#: finds the endpoint but the default pipeline synthesizes no candidate for it
#: (``candidates 0``). Active-fuzz injects a candidate param, which turns the
#: vulnerable rows and must leave the safe decoys silent. These are scored by
#: :func:`redirectible.benchmark.run_fuzz_benchmark` ONLY and never enter the
#: default recall/FP numbers.
FUZZ_MANIFEST: tuple[LabEndpoint, ...] = (
    # Vulnerable only once a param is injected ------------------------------
    LabEndpoint(
        "/fuzz/query_sink", "to", "vuln", "startswith_scheme_host", "location",
        "authority_affix", "https://trusted.com.evil.example",
        note="Paramless as linked; reads ?to= only if a client supplies it. A "
        "synthesized 'to' param reaches the startswith sink.",
        inject="query", fuzz_only=True,
    ),
    LabEndpoint(
        "/fuzz/path_sink", None, "vuln", "startswith_scheme_host", "location",
        "authority_affix", "https://trusted.com.evil.example",
        note="Paramless as linked; a synthesized param=None candidate drives the "
        "path-injection surface into the trailing-segment sink.",
        inject="path", fuzz_only=True,
    ),
    LabEndpoint(
        "/fuzz/header_sink", None, "vuln", None, "location",
        "reflected_header", "evil.example",
        note="Paramless as linked; a synthesized param=None candidate drives the "
        "header surface into the X-Forwarded-Host sink.",
        inject="header", fuzz_only=True,
    ),
    # Safe decoys that MUST stay silent under fuzz --------------------------
    LabEndpoint(
        "/fuzz/safe_fixed", None, "safe", None, "location",
        "fixed_internal_control", None,
        note="Paramless decoy: ignores every injected param/path/header and "
        "always redirects to a fixed same-site path.",
        inject="query", fuzz_only=True,
    ),
    LabEndpoint(
        "/fuzz/safe_reject", None, "safe", None, "none",
        "never_redirects", None,
        note="Paramless decoy: never redirects, whatever is injected.",
        inject="query", fuzz_only=True,
    ),
)


def vuln_endpoints() -> tuple[LabEndpoint, ...]:
    return tuple(e for e in MANIFEST if e.expected == "vuln")


def safe_endpoints() -> tuple[LabEndpoint, ...]:
    return tuple(e for e in MANIFEST if e.expected == "safe")


def fuzz_vuln_endpoints() -> tuple[LabEndpoint, ...]:
    return tuple(e for e in FUZZ_MANIFEST if e.expected == "vuln")


def fuzz_safe_endpoints() -> tuple[LabEndpoint, ...]:
    return tuple(e for e in FUZZ_MANIFEST if e.expected == "safe")


def by_path(path: str) -> LabEndpoint:
    for endpoint in (*MANIFEST, *FUZZ_MANIFEST):
        if endpoint.path == path:
            return endpoint
    raise KeyError(path)
