"""Ground-truth vulnerable lab.

A deliberately vulnerable FastAPI app with one endpoint per validator idiom in
the Step 2 :data:`PANEL`, plus one endpoint per redirect *sink* mechanism, plus
hardened *safe* endpoints that must never emit an attacker-controlled redirect.

The vulnerable validator endpoints import the **actual** panel validators, so
the lab and the engine can never drift: if a validator is bypassable, its lab
endpoint is bypassable by exactly the same payloads.

Everything is offline. The trusted identity is fixed (``trusted.com``); the
attacker host is whatever a payload injects.
"""

from __future__ import annotations

import json as _json
import secrets
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, PlainTextResponse

from ..differential.origin import _canonical_ipv4, normalize_host
from ..differential.validators import PANEL, Validator
from .manifest import CANARY_HOST, FUZZ_MANIFEST, MANIFEST

TRUSTED_HOST = "trusted.com"
TRUSTED_SCHEME = "https"

#: A fixed off-site partner the catch-all control always redirects to. It is
#: *not* attacker-controlled -- the baseline-control in Step 4 must learn to
#: suppress it.
PARTNER_REDIRECT = "https://partner.example/logout"

_PANEL_BY_NAME: dict[str, Validator] = {v.name: v for v in PANEL}


#: Printable ASCII (minus space) is left verbatim in a Location header; a real
#: server preserves URL structure and existing percent-escapes untouched.
_HEADER_SAFE = "".join(chr(c) for c in range(0x21, 0x7F))


def _redirect(location: str) -> Response:
    """A 302 reflecting the value verbatim, save for the one thing a real server
    cannot do: carry a raw non-ASCII byte in a (latin-1) header. Those bytes are
    percent-encoded as any conforming server would, which is exactly what the
    browser then percent-decodes while parsing the host. ASCII payloads -- and
    any percent-escapes already present -- pass through unchanged.
    """
    return Response(status_code=302, headers={"location": quote(location, safe=_HEADER_SAFE)})


def _rejected() -> Response:
    return PlainTextResponse("rejected", status_code=400)


# --- vulnerable: one endpoint per bypassable panel validator ----------------


def _add_validator_endpoint(app: FastAPI, path: str, param: str, validator: str) -> None:
    """Wire *path* to the real panel *validator*; reflect raw input when allowed.

    The vulnerability is the classic one: the app trusts the validator's verdict
    and redirects to the *raw* user input, so any payload the validator wrongly
    permits becomes an off-site redirect.
    """
    guard = _PANEL_BY_NAME[validator]

    async def handler(request: Request) -> Response:
        value = request.query_params.get(param)
        if value is not None and guard.allows(value, TRUSTED_HOST, TRUSTED_SCHEME):
            return _redirect(value)
        return _rejected()

    app.add_api_route(path, handler, methods=["GET"], name=f"vuln_{validator}")


# --- vulnerable: one endpoint per sink mechanism ----------------------------


def _allowed_by_startswith(value: str) -> bool:
    return _PANEL_BY_NAME["startswith_scheme_host"].allows(value, TRUSTED_HOST, TRUSTED_SCHEME)


def _register_sinks(app: FastAPI) -> None:
    async def sink_location(request: Request) -> Response:
        value = request.query_params.get("next")
        if value is not None and _allowed_by_startswith(value):
            return _redirect(value)
        return _rejected()

    async def sink_refresh(request: Request) -> Response:
        value = request.query_params.get("url")
        if value is not None and _allowed_by_startswith(value):
            url = quote(value, safe=_HEADER_SAFE)  # latin-1-safe, as a real server emits
            return PlainTextResponse("", headers={"refresh": f"0;url={url}"})
        return _rejected()

    async def sink_meta(request: Request) -> Response:
        value = request.query_params.get("dest")
        if value is not None and _allowed_by_startswith(value):
            html = f'<meta http-equiv="refresh" content="0;url={value}">'
            return HTMLResponse(html)
        return _rejected()

    async def sink_js(request: Request) -> Response:
        value = request.query_params.get("callback")
        if value is not None and _allowed_by_startswith(value):
            html = f'<script>location.href = "{value}"</script>'
            return HTMLResponse(html)
        return _rejected()

    async def sink_chain_3hop(request: Request) -> Response:
        # Hop 1 of 3: bounce internally, carrying the payload forward (encoded
        # so arbitrary payloads survive the internal query string).
        value = request.query_params.get("next", "")
        return _redirect(f"/vuln/_chain_hop2?next={quote(value, safe='')}")

    async def chain_hop2(request: Request) -> Response:
        value = request.query_params.get("next", "")
        return _redirect(f"/vuln/_chain_hop3?next={quote(value, safe='')}")

    async def chain_hop3(request: Request) -> Response:
        # Only the final hop is vulnerable.
        value = request.query_params.get("next")
        if value is not None and _allowed_by_startswith(value):
            return _redirect(value)
        return _rejected()

    async def sink_authed(request: Request) -> Response:
        session = request.headers.get("x-session") or request.cookies.get("session")
        if session != "valid":
            return PlainTextResponse("unauthorized", status_code=401)
        value = request.query_params.get("next")
        if value is not None and _allowed_by_startswith(value):
            return _redirect(value)
        return _rejected()

    async def sink_dangerous(request: Request) -> Response:
        # Guard only blocks "://", so dangerous schemes (javascript:, data:)
        # slip through. Reflected into a client-side navigation sink, that is an
        # open redirect that escalates to script execution.
        value = request.query_params.get("next")
        guard = _PANEL_BY_NAME["denylist_scheme_separator"]
        if value is not None and guard.allows(value, TRUSTED_HOST, TRUSTED_SCHEME):
            return HTMLResponse(f'<script>location.href = "{value}"</script>')
        return _rejected()

    routes = [
        ("/vuln/sink_location", sink_location),
        ("/vuln/sink_refresh", sink_refresh),
        ("/vuln/sink_meta", sink_meta),
        ("/vuln/sink_js", sink_js),
        ("/vuln/sink_chain_3hop", sink_chain_3hop),
        ("/vuln/_chain_hop2", chain_hop2),
        ("/vuln/_chain_hop3", chain_hop3),
        ("/vuln/sink_authed", sink_authed),
        ("/vuln/sink_dangerous", sink_dangerous),
    ]
    for path, handler in routes:
        app.add_api_route(path, handler, methods=["GET"], name=path.strip("/").replace("/", "_"))


# --- vulnerable: injection methods & locations (Part 2) ---------------------


async def _body_next(request: Request) -> str | None:
    """Read ``next`` from a JSON or urlencoded POST body.

    Parsed by hand (``json`` + ``parse_qs``) so the lab needs no
    ``python-multipart`` dependency, which the CI ``.[dev]`` install omits.
    """
    raw = await request.body()
    if "json" in request.headers.get("content-type", ""):
        try:
            data = _json.loads(raw or b"{}")
        except _json.JSONDecodeError:
            return None
        value = data.get("next") if isinstance(data, dict) else None
        return value if isinstance(value, str) else None
    values = parse_qs(raw.decode("utf-8", "replace")).get("next")
    return values[0] if values else None


def _register_injection_endpoints(app: FastAPI) -> None:
    """One vulnerable endpoint per non-query injection surface.

    Each uses the same bypassable ``startswith`` guard as the query sinks, but
    reached through a different surface: a path segment, a POST body, a
    reflected header, HTTP Parameter Pollution, or a bracketed array key. A
    plain query probe cannot reach any of them, so detecting them is the whole
    point of the injection abstraction.
    """

    async def path_redirect(request: Request) -> Response:
        # Payload rides in a trailing path segment (single server-side decode).
        dest = unquote(request.path_params["dest"])
        if _allowed_by_startswith(dest):
            return _redirect(dest)
        return _rejected()

    async def post_redirect(request: Request) -> Response:
        value = await _body_next(request)
        if value is not None and _allowed_by_startswith(value):
            return _redirect(value)
        return _rejected()

    async def header_xfh(request: Request) -> Response:
        # Classic reverse-proxy bug: build the absolute redirect from a header.
        xfh = request.headers.get("x-forwarded-host")
        if xfh:
            return _redirect(f"https://{xfh}/account")
        return _rejected()

    async def hpp_last(request: Request) -> Response:
        # A front-end validates the FIRST occurrence; the app uses the LAST.
        values = request.query_params.getlist("next")
        if not values:
            return _rejected()
        first, last = values[0], values[-1]
        if first in ("https://trusted.com/", "https://trusted.com"):
            return _redirect(last)
        return _rejected()

    async def array_param(request: Request) -> Response:
        # The app reads the bracketed array key; a scalar ``next`` is ignored.
        values = request.query_params.getlist("next[]")
        if values and _allowed_by_startswith(values[0]):
            return _redirect(values[0])
        return _rejected()

    app.add_api_route(
        "/vuln/path_redirect/{dest:path}", path_redirect, methods=["GET"], name="vuln_path_redirect"
    )
    app.add_api_route("/vuln/post_redirect", post_redirect, methods=["POST"], name="vuln_post")
    app.add_api_route("/vuln/header_xfh", header_xfh, methods=["GET"], name="vuln_header_xfh")
    app.add_api_route("/vuln/hpp_last", hpp_last, methods=["GET"], name="vuln_hpp_last")
    app.add_api_route("/vuln/array_param", array_param, methods=["GET"], name="vuln_array_param")


def _register_injection_safe(app: FastAPI) -> None:
    """Safe counterparts for each Part 2 surface: never input-controlled."""

    async def path_fixed(request: Request) -> Response:
        return _redirect("/dashboard")  # ignores the path segment

    async def post_allowlist(request: Request) -> Response:
        value = await _body_next(request)
        allowed = {"https://trusted.com", "https://trusted.com/"}
        return _redirect(value) if value is not None and value in allowed else _rejected()

    async def header_fixed(request: Request) -> Response:
        return _redirect("/dashboard")  # ignores X-Forwarded-Host

    app.add_api_route(
        "/safe/path_fixed/{dest:path}", path_fixed, methods=["GET"], name="safe_path_fixed"
    )
    app.add_api_route("/safe/post_allowlist", post_allowlist, methods=["POST"], name="safe_post")
    app.add_api_route("/safe/header_fixed", header_fixed, methods=["GET"], name="safe_header_fixed")


# --- safe: hardened endpoints that must never emit an open redirect ---------


def _register_payload_families(app: FastAPI) -> None:
    """Part 3: endpoints turned only by a specific payload *family*.

    Each pairs a vulnerable idiom with a hardened counterpart that applies the
    *same* canonicalisation a browser does before deciding, closing the gap.
    """

    async def unicode_denylist(request: Request) -> Response:
        # Blocklist a known-bad host as an ASCII substring. A Unicode full stop
        # (evil。example) is a different byte sequence, so the check misses it;
        # the browser normalises it (IDNA) back to the real host. Numeric/IP
        # hosts are rejected up front so only the Unicode family turns this.
        value = request.query_params.get("url", "")
        hostname = urlparse(value).hostname or ""
        if not value.startswith(f"{TRUSTED_SCHEME}://"):
            return _rejected()
        if CANARY_HOST in value:
            return _rejected()
        if _canonical_ipv4(hostname) is not None or hostname.replace(".", "").isdigit():
            return _rejected()
        return _redirect(value)

    async def ip_canonical(request: Request) -> Response:
        # Hardened: canonicalise an alternate IPv4 literal to dotted-decimal
        # before the allowlist, so a decimal-dword form can no longer pose as an
        # internal id.
        value = request.query_params.get("to", "")
        hostname = urlparse(value).hostname or ""
        canon = _canonical_ipv4(hostname)
        effective = canon if canon is not None else hostname
        if effective == TRUSTED_HOST and _is_clean(value):
            return _redirect(value)
        return _rejected()

    async def unicode_idna(request: Request) -> Response:
        # Hardened: IDNA-normalise the host (mapping Unicode full stops to ".")
        # before the allowlist, so a homoglyph host resolves to its real form
        # and is rejected.
        value = request.query_params.get("url", "")
        if not value.startswith(f"{TRUSTED_SCHEME}://"):
            return _rejected()
        hostname = urlparse(value).hostname or ""
        normalized = normalize_host(hostname)
        if (normalized == TRUSTED_HOST or normalized.endswith(f".{TRUSTED_HOST}")) and _is_clean(
            value
        ):
            return _redirect(value)
        return _rejected()

    routes = [
        ("/vuln/unicode_denylist", unicode_denylist),
        ("/safe/ip_canonical", ip_canonical),
        ("/safe/unicode_idna", unicode_idna),
    ]
    for path, handler in routes:
        app.add_api_route(path, handler, methods=["GET"], name=path.strip("/").replace("/", "_"))


#: The one redirect URI the strict OAuth client has registered. Exact-string
#: match against this is the OAuth spec's own requirement, and no engine payload
#: equals it, so ``/safe/oauth_strict`` stays silent.
_REGISTERED_REDIRECT_URI = f"{TRUSTED_SCHEME}://{TRUSTED_HOST}/oauth/callback"


def _register_oauth(app: FastAPI) -> None:
    """Part 4: OAuth authorize endpoints, to demonstrate *impact* not a new idiom.

    The vulnerable one prefix-checks ``redirect_uri`` (a real, common weak check)
    and then does what an authorize endpoint does: mints an authorization
    ``code`` and appends it to the redirect target. A userinfo bypass
    (``https://trusted.com@evil.example/``) passes the prefix check, so the code
    is delivered to the attacker host -- the canary's hit log records the
    ``?code=`` landing, proving token theft out of band. The hardened one does an
    exact registered-URI match (the spec requirement) before minting.
    """

    async def oauth_authorize(request: Request) -> Response:
        redirect_uri = request.query_params.get("redirect_uri", "")
        if not redirect_uri.startswith(f"{TRUSTED_SCHEME}://{TRUSTED_HOST}"):
            return _rejected()
        params = {"code": secrets.token_urlsafe(18)}
        state = request.query_params.get("state")
        if state is not None:
            params["state"] = state
        sep = "&" if "?" in redirect_uri else "?"
        return _redirect(f"{redirect_uri}{sep}{urlencode(params)}")

    async def oauth_strict(request: Request) -> Response:
        redirect_uri = request.query_params.get("redirect_uri", "")
        if redirect_uri == _REGISTERED_REDIRECT_URI and _is_clean(redirect_uri):
            return _redirect(f"{redirect_uri}?code={secrets.token_urlsafe(18)}")
        return _rejected()

    app.add_api_route("/vuln/oauth_authorize", oauth_authorize, methods=["GET"],
                      name="vuln_oauth_authorize")
    app.add_api_route("/safe/oauth_strict", oauth_strict, methods=["GET"],
                      name="safe_oauth_strict")


def _register_path_relative(app: FastAPI) -> None:
    """Part 5: the path-relative backslash browser-engine differential.

    The vulnerable guard is a real-world "relative path only" check: require a
    leading ``/`` and reject ``//``. It never accounts for ``\\``, so ``/\\host``
    passes -- and a browser folds the backslash to ``/``, making it ``//host``
    (scheme-relative, i.e. off-site). The payload lands on a clean ``/<nonce>``,
    so the canary observes it out of band (L4) with no browser needed. The
    hardened counterpart adds :func:`_is_clean`, rejecting the backslash the way
    a browser-faithful canonicaliser would.
    """

    async def relative_path_backslash(request: Request) -> Response:
        value = request.query_params.get("next", "")
        if value.startswith("/") and not value.startswith("//"):
            return _redirect(value)
        return _rejected()

    async def relative_path_strict(request: Request) -> Response:
        value = request.query_params.get("next", "")
        if value.startswith("/") and not value.startswith("//") and _is_clean(value):
            return _redirect(value)
        return _rejected()

    app.add_api_route("/vuln/relative_path_backslash", relative_path_backslash,
                      methods=["GET"], name="vuln_relative_path_backslash")
    app.add_api_route("/safe/relative_path_strict", relative_path_strict,
                      methods=["GET"], name="safe_relative_path_strict")


def _register_fuzz(app: FastAPI) -> None:
    """Step 9 fuzz-only endpoints: paramless as *linked*, so the default pipeline
    synthesizes no candidate for them. Active-fuzz injects a candidate param,
    which turns the vulnerable ones and must leave the safe decoys silent.

    Each vulnerable endpoint reuses the same bypassable ``startswith`` guard as
    the Part 1/2 sinks, reached through exactly the surface the synthesized
    candidate drives: an injected query param, a trailing path segment, or the
    ``X-Forwarded-Host`` header. The crawlable form of each is the *bare* path
    with no redirect-shaped query string (see ``_INDEX_HTML``).
    """

    async def query_sink(request: Request) -> Response:
        # Reads ?to= only if a client supplies it. As linked there is no such
        # param, so nothing is scanned until active-fuzz synthesizes one.
        value = request.query_params.get("to")
        if value is not None and _allowed_by_startswith(value):
            return _redirect(value)
        return _rejected()

    async def path_sink(request: Request) -> Response:
        dest = unquote(request.path_params["dest"])
        if _allowed_by_startswith(dest):
            return _redirect(dest)
        return _rejected()

    async def header_sink(request: Request) -> Response:
        xfh = request.headers.get("x-forwarded-host")
        if xfh:
            return _redirect(f"https://{xfh}/account")
        return _rejected()

    async def safe_fixed(request: Request) -> Response:
        return _redirect("/dashboard")  # ignores every injected surface

    async def safe_reject(request: Request) -> Response:
        return _rejected()

    app.add_api_route("/fuzz/query_sink", query_sink, methods=["GET"], name="fuzz_query_sink")
    app.add_api_route(
        "/fuzz/path_sink/{dest:path}", path_sink, methods=["GET"], name="fuzz_path_sink"
    )
    app.add_api_route("/fuzz/header_sink", header_sink, methods=["GET"], name="fuzz_header_sink")
    app.add_api_route("/fuzz/safe_fixed", safe_fixed, methods=["GET"], name="fuzz_safe_fixed")
    app.add_api_route("/fuzz/safe_reject", safe_reject, methods=["GET"], name="fuzz_safe_reject")


def _is_clean(value: str) -> bool:
    """Reject backslashes, encoded backslashes and whitespace/control bytes.

    These are the characters a hardened parser normalises differently from a
    naive one; rejecting them up front closes the backslash/encoding bypasses.
    """
    decoded = unquote(value)
    if "\\" in value or "\\" in decoded:
        return False
    return not any(ch in decoded or ord(ch) < 0x20 for ch in " \t\n\r")


def _hardened_host_ok(value: str, *, allow_subdomains: bool) -> bool:
    if not _is_clean(value):
        return False
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https"):
        return False
    host = parsed.hostname
    if host is None:
        return False
    if allow_subdomains:
        return host == TRUSTED_HOST or host.endswith(f".{TRUSTED_HOST}")
    return host == TRUSTED_HOST


def _register_safe(app: FastAPI) -> None:
    import hashlib
    import hmac

    allowlist = {"https://trusted.com", "https://trusted.com/", "https://app.trusted.com"}
    hmac_key = b"lab-signing-key"

    async def exact_allowlist(request: Request) -> Response:
        value = request.query_params.get("next", "")
        return _redirect(value) if value in allowlist else _rejected()

    async def relative_only(request: Request) -> Response:
        value = request.query_params.get("next", "")
        # Only a site-relative path: one leading slash, never "//", "/\" or a scheme.
        if value.startswith("/") and not value.startswith(("//", "/\\")) and _is_clean(value):
            return _redirect(value)
        return _rejected()

    async def hmac_token(request: Request) -> Response:
        value = request.query_params.get("url", "")
        sig = request.query_params.get("sig", "")
        expected = hmac.new(hmac_key, value.encode(), hashlib.sha256).hexdigest()
        return _redirect(value) if hmac.compare_digest(sig, expected) else _rejected()

    async def netloc_eq_correct(request: Request) -> Response:
        value = request.query_params.get("next", "")
        guard = _PANEL_BY_NAME["urlparse_netloc_eq"]
        if value and guard.allows(value, TRUSTED_HOST, TRUSTED_SCHEME):
            return _redirect(value)
        return _rejected()

    async def hostname_endswith_correct(request: Request) -> Response:
        value = request.query_params.get("next", "")
        return _redirect(value) if _hardened_host_ok(value, allow_subdomains=True) else _rejected()

    async def same_site_sibling(request: Request) -> Response:
        value = request.query_params.get("next", "")
        return _redirect(value) if _hardened_host_ok(value, allow_subdomains=True) else _rejected()

    async def scheme_host_allowlist(request: Request) -> Response:
        value = request.query_params.get("next", "")
        if _hardened_host_ok(value, allow_subdomains=False) or value == "https://app.trusted.com":
            return _redirect(value)
        return _rejected()

    async def catch_all_offsite(request: Request) -> Response:
        # Always redirects off-site, regardless of input -- a legitimate
        # "logout -> partner" flow. Not input-controlled, so not a bypass.
        return _redirect(PARTNER_REDIRECT)

    async def fixed_internal(request: Request) -> Response:
        # Always redirects to a fixed same-site path, ignoring input.
        return _redirect("/dashboard")

    async def reject_all(request: Request) -> Response:
        return _rejected()

    routes = [
        ("/safe/exact_allowlist", exact_allowlist),
        ("/safe/relative_only", relative_only),
        ("/safe/hmac_token", hmac_token),
        ("/safe/netloc_eq_correct", netloc_eq_correct),
        ("/safe/hostname_endswith_correct", hostname_endswith_correct),
        ("/safe/same_site_sibling", same_site_sibling),
        ("/safe/scheme_host_allowlist", scheme_host_allowlist),
        ("/safe/catch_all_offsite", catch_all_offsite),
        ("/safe/fixed_internal", fixed_internal),
        ("/safe/reject_all", reject_all),
    ]
    for path, handler in routes:
        app.add_api_route(path, handler, methods=["GET"], name=path.strip("/").replace("/", "_"))


#: (path, param, validator) for every bypassable panel validator. ``netloc_eq``
#: is intentionally absent: the exact-equality idiom is robust, so it appears
#: only as ``/safe/netloc_eq_correct``.
VALIDATOR_ENDPOINTS: tuple[tuple[str, str, str], ...] = (
    ("/vuln/startswith", "next", "startswith_scheme_host"),
    ("/vuln/substring", "url", "substring_contains_host"),
    ("/vuln/regex_subdomain", "redirect", "regex_subdomain"),
    ("/vuln/netloc_endswith", "return", "urlparse_netloc_endswith"),
    ("/vuln/hostname_endswith", "dest", "urlparse_hostname_endswith"),
    ("/vuln/decode_once", "continue", "decode_once_startswith"),
    ("/vuln/denylist_double_slash", "r", "denylist_double_slash"),
    ("/vuln/denylist_protocol", "redirect_uri", "denylist_scheme_separator"),
    ("/vuln/denylist_http_prefix", "RelayState", "denylist_scheme_and_slashes"),
    ("/vuln/ip_numeric", "to", "numeric_or_trusted_host"),
)


# --- recon surface: linkable pages, robots.txt, sitemap.xml, a served .js ---

#: The host the recon lab presents itself as (used in absolute sitemap URLs and
#: the off-host decoy). Recon tests lock scope to this host.
RECON_HOST = "trusted.com"

#: An off-host link planted in a crawlable page and the sitemap. A correct
#: crawler/sitemap source must NEVER fetch or emit it.
OFFHOST_DECOY = "https://evil.example/phish?next=https://trusted.com/home"

_INDEX_HTML = f"""<!doctype html><html><head>
<title>recon lab</title><script src="/static/app.js"></script></head><body>
<h1>recon lab</h1>
<a href="/vuln/startswith?next=https://{RECON_HOST}/home">home redirect</a>
<a href="/vuln/substring?url=/account">account</a>
<a href="/vuln/denylist_protocol?redirect_uri=/oauth/callback">oauth callback</a>
<a href="/vuln/sink_authed?next=/members">members area</a>
<a href="{OFFHOST_DECOY}">partner (off-host)</a>
<a href="/pages/more">more pages</a>
<a href="/pages/all">all endpoints</a>
<form action="/vuln/sink_location" method="get"><input name="next"></form>
<h2>quick links</h2>
<a href="/fuzz/query_sink">go</a>
<a href="/fuzz/path_sink">redirector</a>
<a href="/fuzz/header_sink">account</a>
<a href="/fuzz/safe_fixed">home</a>
<a href="/fuzz/safe_reject">closed</a>
</body></html>"""

_MORE_HTML = f"""<!doctype html><html><head><title>more</title></head><body>
<a href="/vuln/netloc_endswith?return=/deep">deep redirect</a>
<a href="/vuln/regex_subdomain?redirect=/sub">subdomain redirect</a>
<a href="/pages/level3">deeper pages</a>
<a href="/pages/spa">app (spa)</a>
<a href="{OFFHOST_DECOY}">off-host again</a>
</body></html>"""

#: A lookalike host planted deep in the graph. Its registrable domain is
#: evil.example, so the scope lock (exact ``trusted.com``) must drop it even
#: though the string contains "trusted.com".
LOOKALIKE_DECOY = "https://trusted.com.evil.example/login?next=/home"

# The deep end of the link graph. ``/`` (depth 0) -> /pages/more (1) ->
# /pages/level3 (2) -> /pages/level4 (3) -> a vuln link (4). A crawl capped at
# --max-depth 2 never fetches level3/level4, so the depth-4 endpoint is proof
# that recursion runs past the old depth-2 limit. level4 also links back to
# level3 and to itself, so a correct crawler visits each once (loop-safe dedup).
_LEVEL3_HTML = f"""<!doctype html><html><head><title>level 3</title></head><body>
<a href="/pages/level4">level 4</a>
<a href="{LOOKALIKE_DECOY}">partner login (lookalike)</a>
</body></html>"""

#: The query marker on the depth-4 vuln link: a crawl must recurse past depth 2
#: to ever discover it.
DEEP_REACH_MARKER = "/vuln/substring?url=/deep-reach"

_LEVEL4_HTML = f"""<!doctype html><html><head><title>level 4</title></head><body>
<a href="{DEEP_REACH_MARKER}">deep-only redirect</a>
<a href="/pages/level4">self loop</a>
<a href="/pages/level3">back to level 3</a>
</body></html>"""

#: The link a correct headless render must surface from the SPA page. The static
#: HTML of /pages/spa carries no ``href`` literal at all (the anchor is built in
#: script), so the static extractor finds nothing there; only a rendered DOM
#: exposes this link.
SPA_RENDERED_LINK = "/vuln/regex_subdomain?redirect=/spa-link"

# A single-page-app shell: its one link exists only after the script runs. The
# URL is assembled at runtime from a leading "/" and a fragment that carries no
# leading slash, so neither the href/absolute nor the quoted-root-relative
# extractor can match it statically -- only a rendered DOM exposes the anchor.
_SPA_TAIL = SPA_RENDERED_LINK[1:]  # drop the leading "/" so no quoted "/..." literal exists
_SPA_HTML = f"""<!doctype html><html><head><title>spa</title></head><body>
<div id="app"></div>
<script>
var dest = "/" + "{_SPA_TAIL}";
var a = document.createElement("a");
a.setAttribute("href", dest);
a.textContent = "go";
document.getElementById("app").appendChild(a);
</script></body></html>"""

def _all_endpoints_html() -> str:
    """A depth-1 hub page linking every manifest endpoint, built from ground truth.

    Linked from ``/`` so a crawl of depth >= 2 (the dashboard default) discovers
    the full surface -- every vulnerable, safe and fuzz-only endpoint -- and a
    live run with fuzz on populates the findings table without crashing. It is a
    depth-1 page, so a depth-1 ceiling never fetches it (the crawler-depth
    invariants hold). An endpoint with a redirect param is linked with a benign
    one (``?param=/x``) so the candidate filter picks it up; a paramless one
    (path injection, or a fuzz-only sink discovered without a param) is linked
    bare, to be discovered now and fuzzed into a candidate. Plain ``<a href>``
    only, no script -- the static crawler must see every link. The deep-reach
    marker lives only at depth 4 and is deliberately not a manifest row, so it
    never appears here.
    """
    links = []
    for e in (*MANIFEST, *FUZZ_MANIFEST):
        # A fuzz-only endpoint is discovered paramless by design (the param is
        # what fuzz *synthesizes*), so it must be linked bare -- linking it with
        # its param would make it an observed candidate and break the fuzz-only
        # invariant. Everything else is linked with a benign redirect value.
        if e.param is not None and not e.fuzz_only:
            href = f"{e.path}?{e.param}=/x"
        else:
            href = e.path
        links.append(f'<a href="{href}">{e.path}</a>')
    body = "\n".join(links)
    return (
        '<!doctype html><html><head><title>all endpoints</title></head><body>\n'
        f"<h1>all endpoints</h1>\n{body}\n</body></html>"
    )


_ALL_HTML = _all_endpoints_html()

_ROBOTS_TXT = f"""User-agent: *
Disallow: /vuln/sink_authed
Sitemap: https://{RECON_HOST}/sitemap.xml
"""

_SITEMAP_XML = f"""<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://{RECON_HOST}/vuln/startswith?next=/a</loc></url>
  <url><loc>https://{RECON_HOST}/vuln/decode_once?continue=/b</loc></url>
  <url><loc>https://{RECON_HOST}/vuln/denylist_http_prefix?RelayState=/c</loc></url>
  <url><loc>{OFFHOST_DECOY}</loc></url>
</urlset>
"""

# A page whose client script navigates from an attacker-influenceable DOM
# source (location.hash / document.URL) with no server-visible URL -- a pure
# DOM-based redirect. Served UNLISTED (not in the manifest) as a fixture for the
# Part 5 DOM-sink detector: it is a browser-required candidate, not a
# header/chain-confirmable redirect, so it must never enter the recall count.
_DOM_HASH_HTML = """<!doctype html><html><head><title>dom redirect</title></head>
<body><script>
location.href = location.hash.slice(1);
location.replace(document.URL.split('#')[1]);
</script></body></html>"""

# A script that references redirect endpoints through client-side nav sinks.
_APP_JS = """// recon lab client script
function go(p){ location.href = "/vuln/sink_js?callback=" + encodeURIComponent(p); }
function pop(){ window.open("/vuln/startswith?next=/popup"); }
var ext = "https://trusted.com/vuln/sink_meta?dest=/x";
document.getElementById('x').addEventListener('click', function(){
  window.location.assign("/vuln/substring?url=/js-assign");
  location.replace("https://evil.example/leak?next=/stolen");
});
"""


def _register_recon(app: FastAPI) -> None:
    """Crawlable pages, robots.txt, sitemap.xml and a served script for recon tests."""

    async def index(request: Request) -> Response:
        return HTMLResponse(_INDEX_HTML)

    async def more(request: Request) -> Response:
        return HTMLResponse(_MORE_HTML)

    async def all_endpoints(request: Request) -> Response:
        return HTMLResponse(_ALL_HTML)

    async def level3(request: Request) -> Response:
        return HTMLResponse(_LEVEL3_HTML)

    async def level4(request: Request) -> Response:
        return HTMLResponse(_LEVEL4_HTML)

    async def spa(request: Request) -> Response:
        return HTMLResponse(_SPA_HTML)

    async def robots(request: Request) -> Response:
        return PlainTextResponse(_ROBOTS_TXT)

    async def sitemap(request: Request) -> Response:
        return Response(_SITEMAP_XML, media_type="application/xml")

    async def app_js(request: Request) -> Response:
        return Response(_APP_JS, media_type="application/javascript")

    async def dom_hash(request: Request) -> Response:
        return HTMLResponse(_DOM_HASH_HTML)

    routes = [
        ("/", index),
        ("/pages/more", more),
        ("/pages/all", all_endpoints),
        ("/pages/level3", level3),
        ("/pages/level4", level4),
        ("/pages/spa", spa),
        ("/robots.txt", robots),
        ("/sitemap.xml", sitemap),
        ("/static/app.js", app_js),
        ("/recon/dom_hash", dom_hash),
    ]
    for path, handler in routes:
        name = f"recon_{path.strip('/') or 'index'}"
        app.add_api_route(path, handler, methods=["GET"], name=name)


def create_app() -> FastAPI:
    """Build the ground-truth lab application."""
    app = FastAPI(title="redirectible ground-truth lab", docs_url=None, redoc_url=None)
    for path, param, validator in VALIDATOR_ENDPOINTS:
        _add_validator_endpoint(app, path, param, validator)
    _register_sinks(app)
    _register_injection_endpoints(app)
    _register_injection_safe(app)
    _register_payload_families(app)
    _register_oauth(app)
    _register_path_relative(app)
    _register_fuzz(app)
    _register_safe(app)
    _register_recon(app)
    return app


app = create_app()
