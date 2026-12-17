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

from urllib.parse import quote, unquote

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, PlainTextResponse

from ..differential.validators import PANEL, Validator

TRUSTED_HOST = "trusted.com"
TRUSTED_SCHEME = "https"

#: A fixed off-site partner the catch-all control always redirects to. It is
#: *not* attacker-controlled -- the baseline-control in Step 4 must learn to
#: suppress it.
PARTNER_REDIRECT = "https://partner.example/logout"

_PANEL_BY_NAME: dict[str, Validator] = {v.name: v for v in PANEL}


def _redirect(location: str) -> Response:
    """A 302 whose Location is the raw value, verbatim (no re-quoting)."""
    return Response(status_code=302, headers={"location": location})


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
            return PlainTextResponse("", headers={"refresh": f"0;url={value}"})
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


# --- safe: hardened endpoints that must never emit an open redirect ---------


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
    from urllib.parse import urlparse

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
<form action="/vuln/sink_location" method="get"><input name="next"></form>
</body></html>"""

_MORE_HTML = f"""<!doctype html><html><head><title>more</title></head><body>
<a href="/vuln/netloc_endswith?return=/deep">deep redirect</a>
<a href="/vuln/regex_subdomain?redirect=/sub">subdomain redirect</a>
<a href="{OFFHOST_DECOY}">off-host again</a>
</body></html>"""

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

    async def robots(request: Request) -> Response:
        return PlainTextResponse(_ROBOTS_TXT)

    async def sitemap(request: Request) -> Response:
        return Response(_SITEMAP_XML, media_type="application/xml")

    async def app_js(request: Request) -> Response:
        return Response(_APP_JS, media_type="application/javascript")

    routes = [
        ("/", index),
        ("/pages/more", more),
        ("/robots.txt", robots),
        ("/sitemap.xml", sitemap),
        ("/static/app.js", app_js),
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
    _register_safe(app)
    _register_recon(app)
    return app


app = create_app()
