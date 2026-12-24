"""The Open Redirect Academy target catalogue.

One :class:`AcademyCase` per Academy manifest case, giving the service, route,
injection surface, fixed request parameters, and the stable Academy ``case_id``.
This is a *map to the targets*, not a map to the answers: the vulnerable/safe
verdict comes from the live scan, not from this file. The ``expected`` field is
recorded only so a run can print a local sanity line; the exported classification
is whatever the engine actually confirmed.

Default service origins match the Academy's own defaults (loopback, per
``redirect_academy/config.py``); they can be overridden per run.
"""

from __future__ import annotations

from dataclasses import dataclass

#: Default loopback origins, matching the Academy's config.py defaults.
DEFAULT_SERVICE_ORIGINS: dict[str, str] = {
    "portal": "http://localhost:8181",
    "idp": "http://localhost:8182",
    "attacker": "http://localhost:8183",
    "internal": "http://localhost:8184",
    "node": "http://localhost:8185",
    "java": "http://localhost:8186",
    "aspnet": "http://localhost:8187",
    "spring": "http://localhost:8188",
}

#: The Academy's controlled attacker sink; a successful open redirect lands here.
ATTACKER_SERVICE = "attacker"
#: The sink path the framework fixtures pin their accepted destination to.
SINK_LANDING_PATH = "collect"


def service_origin(service: str, overrides: dict[str, str] | None = None) -> str:
    origins = {**DEFAULT_SERVICE_ORIGINS, **(overrides or {})}
    return origins[service]


@dataclass(frozen=True, slots=True)
class AcademyCase:
    """How to reach one Academy case, and which case_id it maps to."""

    case_id: str
    service: str
    path: str
    expected: str  # "vulnerable" | "safe" -- local sanity only, never classifies
    param: str | None = None
    #: Which service's origin the endpoint's validator *trusts* (for payload
    #: generation). Defaults to the endpoint's own service; the IdP's OAuth/OIDC
    #: routes trust the portal origin, not the IdP's own.
    trusted: str | None = None
    # --- injection surface ------------------------------------------------
    location: str = "query"  # query|path|body_form|body_json|header|cookie
    method: str = "GET"
    behavior: str = "single"  # single|hpp|array
    header: str | None = None
    header_kind: str = "host"  # host|url  (for location == header)
    value_template: str | None = None  # e.g. "host={v}" for Forwarded
    cookie: str | None = None
    # Fixed extra query params an endpoint needs (OAuth/OIDC flow context).
    base_query: tuple[tuple[str, str], ...] = ()
    # Add clean crossing payloads landing on the sink's fixed path (/collect).
    landing: bool = False
    # Browser profile only: the Academy marks these browser_required.
    browser_required: bool = False
    # How a browser driver must exercise a browser-required case.
    group: str = "http"  # http|refresh|meta|js|window_open|dom_source|postmessage|node


_IDTOKEN = "ACADEMY-LOGOUT-HINT-NOT-A-REAL-TOKEN"

# --- the catalogue -----------------------------------------------------------
# Order mirrors the Academy manifest.
CATALOGUE: tuple[AcademyCase, ...] = (
    # ---- Level 0: parameter aliases & status (portal) ----
    AcademyCase("srv-raw", "portal", "/redirect/raw", "vulnerable", "url"),
    AcademyCase("srv-next", "portal", "/redirect/next", "vulnerable", "next"),
    AcademyCase("param-returnto", "portal", "/redirect/return-to", "vulnerable", "returnTo"),
    AcademyCase(
        "param-destination", "portal", "/redirect/destination", "vulnerable", "destination"
    ),
    AcademyCase("param-callback", "portal", "/redirect/callback", "vulnerable", "callback"),
    AcademyCase("param-goto", "portal", "/redirect/goto", "vulnerable", "goto"),
    AcademyCase("param-target", "portal", "/redirect/target", "vulnerable", "target"),
    AcademyCase("param-out", "portal", "/redirect/out", "vulnerable", "out"),
    AcademyCase("safe-alias-fixed", "portal", "/redirect/alias-safe", "safe", "next"),
    AcademyCase("srv-301", "portal", "/redirect/status/301", "vulnerable", "url"),
    AcademyCase("srv-302", "portal", "/redirect/status/302", "vulnerable", "url"),
    AcademyCase("srv-303", "portal", "/redirect/status/303", "vulnerable", "url"),
    AcademyCase("srv-307", "portal", "/redirect/status/307", "vulnerable", "url"),
    AcademyCase("srv-308", "portal", "/redirect/status/308", "vulnerable", "url"),
    AcademyCase("safe-status-fixed", "portal", "/redirect/status-safe/302", "safe", "url"),
    # ---- Level 1: refresh/meta (browser), POST/JSON, path, headers, cookie, auth ----
    AcademyCase(
        "srv-refresh",
        "portal",
        "/redirect/refresh",
        "vulnerable",
        "url",
        browser_required=True,
        group="refresh",
    ),
    AcademyCase(
        "srv-meta",
        "portal",
        "/redirect/meta",
        "vulnerable",
        "url",
        browser_required=True,
        group="meta",
    ),
    AcademyCase("safe-refresh", "portal", "/redirect/refresh-safe", "safe", "url"),
    AcademyCase("safe-meta", "portal", "/redirect/meta-safe", "safe", "url"),
    AcademyCase(
        "srv-post-form",
        "portal",
        "/redirect/post",
        "vulnerable",
        "next",
        location="body_form",
        method="POST",
    ),
    AcademyCase(
        "srv-post-json",
        "portal",
        "/redirect/json",
        "vulnerable",
        "destination",
        location="body_json",
        method="POST",
    ),
    AcademyCase("method-head", "portal", "/redirect/head", "vulnerable", "next", method="HEAD"),
    AcademyCase(
        "method-put-json",
        "portal",
        "/redirect/put",
        "vulnerable",
        "next",
        location="body_json",
        method="PUT",
    ),
    AcademyCase(
        "method-patch-json",
        "portal",
        "/redirect/patch",
        "vulnerable",
        "next",
        location="body_json",
        method="PATCH",
    ),
    AcademyCase(
        "method-delete", "portal", "/redirect/delete", "vulnerable", "next", method="DELETE"
    ),
    AcademyCase("srv-path", "portal", "/redirect/path", "vulnerable", None, location="path"),
    AcademyCase(
        "srv-header",
        "portal",
        "/redirect/header",
        "vulnerable",
        None,
        location="header",
        header="X-Forwarded-Host",
        header_kind="host",
    ),
    AcademyCase(
        "srv-host",
        "portal",
        "/redirect/host",
        "vulnerable",
        None,
        location="header",
        header="Host",
        header_kind="host",
    ),
    AcademyCase(
        "srv-referer",
        "portal",
        "/redirect/referer",
        "vulnerable",
        None,
        location="header",
        header="Referer",
        header_kind="url",
    ),
    AcademyCase("srv-hpp", "portal", "/redirect/hpp", "vulnerable", "next", behavior="hpp"),
    AcademyCase("srv-array", "portal", "/redirect/array", "vulnerable", "next", behavior="array"),
    AcademyCase(
        "srv-forwarded",
        "portal",
        "/redirect/forwarded",
        "vulnerable",
        None,
        location="header",
        header="Forwarded",
        header_kind="host",
        value_template="host={v}",
    ),
    AcademyCase(
        "srv-original-url",
        "portal",
        "/redirect/original-url",
        "vulnerable",
        None,
        location="header",
        header="X-Original-URL",
        header_kind="url",
    ),
    AcademyCase(
        "srv-cookie",
        "portal",
        "/redirect/cookie",
        "vulnerable",
        None,
        location="cookie",
        cookie="redirect_to",
    ),
    AcademyCase(
        "auth-login",
        "portal",
        "/auth/login",
        "vulnerable",
        "return_to",
        location="body_form",
        method="POST",
    ),
    AcademyCase("auth-logout", "portal", "/auth/logout", "vulnerable", "continue"),
    # ---- Level 2-3: weak URL validation (portal) ----
    AcademyCase("weak-prefix", "portal", "/account/continue", "vulnerable", "url"),
    AcademyCase("weak-substring", "portal", "/navigation/external", "vulnerable", "url"),
    AcademyCase("weak-host-suffix", "portal", "/partners/launch", "vulnerable", "url"),
    AcademyCase("weak-netloc-suffix", "portal", "/identity/return", "vulnerable", "url"),
    AcademyCase("weak-regex", "portal", "/session/continue", "vulnerable", "url"),
    AcademyCase("weak-decode", "portal", "/account/finish", "vulnerable", "url"),
    AcademyCase("weak-control-strip", "portal", "/settings/continue", "vulnerable", "url"),
    AcademyCase("weak-unicode-dot", "portal", "/partners/open", "vulnerable", "url"),
    AcademyCase("weak-numeric-ip", "portal", "/assets/preview", "vulnerable", "url"),
    AcademyCase("weak-relative-slash", "portal", "/continue/path", "vulnerable", "next"),
    # ---- Python urllib.parse (portal) ----
    AcademyCase(
        "py-urlsplit-host-only", "portal", "/framework/python/host-only", "vulnerable", "next"
    ),
    AcademyCase(
        "py-urljoin-network-path", "portal", "/framework/python/urljoin", "vulnerable", "next"
    ),
    AcademyCase(
        "safe-py-exact-origin", "portal", "/framework/python/authority-safe", "safe", "next"
    ),
    AcademyCase(
        "safe-py-relative-join", "portal", "/framework/python/relative-safe", "safe", "next"
    ),
    # ---- Node.js parser differential (node:8185, browser-required) ----
    AcademyCase(
        "node-legacy-triple-slash",
        "node",
        "/framework/node/legacy-triple-slash",
        "vulnerable",
        "next",
        landing=True,
        browser_required=True,
        group="node",
    ),
    AcademyCase(
        "node-legacy-quad-slash",
        "node",
        "/framework/node/legacy-quad-slash",
        "vulnerable",
        "next",
        landing=True,
        browser_required=True,
        group="node",
    ),
    AcademyCase(
        "safe-node-whatwg-triple-slash",
        "node",
        "/framework/node/whatwg-triple-safe",
        "safe",
        "next",
        landing=True,
        browser_required=True,
        group="node",
    ),
    AcademyCase(
        "safe-node-whatwg-quad-slash",
        "node",
        "/framework/node/whatwg-quad-safe",
        "safe",
        "next",
        landing=True,
        browser_required=True,
        group="node",
    ),
    # ---- SAML RelayState & chain (portal) ----
    AcademyCase("saml-relay", "portal", "/saml/acs", "vulnerable", "RelayState"),
    AcademyCase("chain-three-hop", "portal", "/chain/start", "vulnerable", "next"),
    AcademyCase("safe-saml-relay", "portal", "/saml/acs-safe", "safe", "RelayState"),
    AcademyCase("safe-chain", "portal", "/chain/start-safe", "safe", "next"),
    # ---- DOM / client-side (portal, browser-required) ----
    AcademyCase(
        "dom-js-href",
        "portal",
        "/redirect/js",
        "vulnerable",
        "url",
        browser_required=True,
        group="js",
    ),
    AcademyCase(
        "dom-js-assign",
        "portal",
        "/redirect/js-assign",
        "vulnerable",
        "url",
        browser_required=True,
        group="js",
    ),
    AcademyCase(
        "dom-js-replace",
        "portal",
        "/redirect/js-replace",
        "vulnerable",
        "url",
        browser_required=True,
        group="js",
    ),
    AcademyCase(
        "dom-window-open",
        "portal",
        "/redirect/window-open",
        "vulnerable",
        "url",
        browser_required=True,
        group="window_open",
    ),
    AcademyCase(
        "dom-query",
        "portal",
        "/client/query",
        "vulnerable",
        "url",
        browser_required=True,
        group="dom_source",
    ),
    AcademyCase(
        "dom-fragment",
        "portal",
        "/client/hash",
        "vulnerable",
        None,
        browser_required=True,
        group="dom_source",
    ),
    AcademyCase(
        "dom-referrer",
        "portal",
        "/client/referrer",
        "vulnerable",
        None,
        browser_required=True,
        group="dom_source",
    ),
    AcademyCase(
        "dom-window-name",
        "portal",
        "/client/window-name",
        "vulnerable",
        None,
        browser_required=True,
        group="dom_source",
    ),
    AcademyCase(
        "dom-postmessage",
        "portal",
        "/client/postmessage-frame",
        "vulnerable",
        None,
        browser_required=True,
        group="postmessage",
    ),
    # ---- OAuth / OIDC (idp:8182) ----
    AcademyCase(
        "oauth-redirect-uri",
        "idp",
        "/authorize",
        "vulnerable",
        "redirect_uri",
        trusted="portal",
        base_query=(("client_id", "academy-client"), ("mode", "vulnerable"), ("state", "demo")),
    ),
    AcademyCase(
        "oidc-post-logout-prefix",
        "idp",
        "/logout",
        "vulnerable",
        "post_logout_redirect_uri",
        trusted="portal",
        base_query=(
            ("client_id", "academy-client"),
            ("mode", "vulnerable"),
            ("id_token_hint", _IDTOKEN),
            ("state", "demo"),
        ),
    ),
    AcademyCase(
        "safe-oidc-post-logout-exact",
        "idp",
        "/logout",
        "safe",
        "post_logout_redirect_uri",
        trusted="portal",
        base_query=(
            ("client_id", "academy-client"),
            ("mode", "secure"),
            ("id_token_hint", _IDTOKEN),
            ("state", "demo"),
        ),
    ),
    AcademyCase(
        "safe-oauth-exact",
        "idp",
        "/authorize",
        "safe",
        "redirect_uri",
        trusted="portal",
        base_query=(("client_id", "academy-client"), ("mode", "secure"), ("state", "demo")),
    ),
    # ---- Safe controls: methods / surfaces (portal) ----
    AcademyCase(
        "safe-post-form",
        "portal",
        "/redirect/post-safe",
        "safe",
        "next",
        location="body_form",
        method="POST",
    ),
    AcademyCase(
        "safe-post-json",
        "portal",
        "/redirect/json-safe",
        "safe",
        "destination",
        location="body_json",
        method="POST",
    ),
    AcademyCase("safe-method-head", "portal", "/redirect/head-safe", "safe", "next", method="HEAD"),
    AcademyCase(
        "safe-method-put-json",
        "portal",
        "/redirect/put-safe",
        "safe",
        "next",
        location="body_json",
        method="PUT",
    ),
    AcademyCase(
        "safe-method-patch-json",
        "portal",
        "/redirect/patch-safe",
        "safe",
        "next",
        location="body_json",
        method="PATCH",
    ),
    AcademyCase(
        "safe-method-delete", "portal", "/redirect/delete-safe", "safe", "next", method="DELETE"
    ),
    AcademyCase("safe-path", "portal", "/redirect/path-safe", "safe", None, location="path"),
    AcademyCase(
        "safe-header",
        "portal",
        "/redirect/header-safe",
        "safe",
        None,
        location="header",
        header="X-Forwarded-Host",
        header_kind="host",
    ),
    AcademyCase(
        "safe-host",
        "portal",
        "/redirect/host-safe",
        "safe",
        None,
        location="header",
        header="Host",
        header_kind="host",
    ),
    AcademyCase(
        "safe-referer",
        "portal",
        "/redirect/referer-safe",
        "safe",
        None,
        location="header",
        header="Referer",
        header_kind="url",
    ),
    AcademyCase(
        "safe-forwarded",
        "portal",
        "/redirect/forwarded-safe",
        "safe",
        None,
        location="header",
        header="Forwarded",
        header_kind="host",
        value_template="host={v}",
    ),
    AcademyCase(
        "safe-original-url",
        "portal",
        "/redirect/original-url-safe",
        "safe",
        None,
        location="header",
        header="X-Original-URL",
        header_kind="url",
    ),
    AcademyCase(
        "safe-cookie",
        "portal",
        "/redirect/cookie-safe",
        "safe",
        None,
        location="cookie",
        cookie="redirect_to",
    ),
    AcademyCase("safe-hpp", "portal", "/redirect/hpp-safe", "safe", "next", behavior="hpp"),
    AcademyCase("safe-array", "portal", "/redirect/array-safe", "safe", "next", behavior="array"),
    AcademyCase(
        "safe-auth-login",
        "portal",
        "/auth/login-safe",
        "safe",
        "return_to",
        location="body_form",
        method="POST",
    ),
    AcademyCase("safe-auth-logout", "portal", "/auth/logout-safe", "safe", "continue"),
    # ---- Safe controls: DOM (portal, browser-required for the vulnerable twins) ----
    AcademyCase(
        "safe-js-sink",
        "portal",
        "/redirect/js-safe",
        "safe",
        "url",
        browser_required=True,
        group="js",
    ),
    AcademyCase(
        "safe-window-open",
        "portal",
        "/redirect/window-open-safe",
        "safe",
        "url",
        browser_required=True,
        group="window_open",
    ),
    AcademyCase(
        "safe-dom-query",
        "portal",
        "/client/query-safe",
        "safe",
        "url",
        browser_required=True,
        group="dom_source",
    ),
    AcademyCase(
        "safe-dom-fragment",
        "portal",
        "/client/hash-safe",
        "safe",
        None,
        browser_required=True,
        group="dom_source",
    ),
    AcademyCase(
        "safe-dom-referrer",
        "portal",
        "/client/referrer-safe",
        "safe",
        None,
        browser_required=True,
        group="dom_source",
    ),
    AcademyCase(
        "safe-dom-window-name",
        "portal",
        "/client/window-name-safe",
        "safe",
        None,
        browser_required=True,
        group="dom_source",
    ),
    AcademyCase(
        "safe-dom-postmessage",
        "portal",
        "/client/postmessage-frame-safe",
        "safe",
        None,
        browser_required=True,
        group="postmessage",
    ),
    # ---- Safe controls: strict validation & decoys (portal) ----
    AcademyCase("safe-validation-strict", "portal", "/validation/strict", "safe", "url"),
    AcademyCase("safe-fixed", "portal", "/account/home", "safe", "next"),
    AcademyCase("safe-partner", "portal", "/partners/logout", "safe", "next"),
    AcademyCase("safe-relative", "portal", "/account/continue-safe", "safe", "next"),
    AcademyCase("safe-allowlist", "portal", "/navigation/approved", "safe", "url"),
    AcademyCase("safe-reject", "portal", "/navigation/deny", "safe", "url"),
    # ---- Java URI parser (java:8186) ----
    AcademyCase(
        "java-uri-host-only",
        "java",
        "/framework/java/uri-host-only",
        "vulnerable",
        "next",
        landing=True,
    ),
    AcademyCase(
        "java-uri-resolve-network-path",
        "java",
        "/framework/java/uri-resolve",
        "vulnerable",
        "next",
        landing=True,
    ),
    AcademyCase(
        "safe-java-exact-origin",
        "java",
        "/framework/java/exact-origin-safe",
        "safe",
        "next",
        landing=True,
    ),
    AcademyCase(
        "safe-java-relative-resolve",
        "java",
        "/framework/java/relative-safe",
        "safe",
        "next",
        landing=True,
    ),
    # ---- ASP.NET Core (aspnet:8187) ----
    AcademyCase(
        "aspnet-host-only-port-ignored",
        "aspnet",
        "/framework/aspnet/host-only",
        "vulnerable",
        "next",
        landing=True,
    ),
    AcademyCase(
        "aspnet-relative-network-path",
        "aspnet",
        "/framework/aspnet/relative-prefix",
        "vulnerable",
        "next",
        landing=True,
    ),
    AcademyCase(
        "safe-aspnet-exact-origin",
        "aspnet",
        "/framework/aspnet/exact-origin-safe",
        "safe",
        "next",
        landing=True,
    ),
    AcademyCase(
        "safe-aspnet-relative-path",
        "aspnet",
        "/framework/aspnet/relative-safe",
        "safe",
        "next",
        landing=True,
    ),
    # ---- Spring Boot (spring:8188) ----
    AcademyCase(
        "spring-prefix-userinfo-confusion",
        "spring",
        "/framework/spring/prefix-authority",
        "vulnerable",
        "next",
        landing=True,
    ),
    AcademyCase(
        "spring-relative-network-path",
        "spring",
        "/framework/spring/relative-prefix",
        "vulnerable",
        "next",
        landing=True,
    ),
    AcademyCase(
        "safe-spring-exact-origin",
        "spring",
        "/framework/spring/exact-origin-safe",
        "safe",
        "next",
        landing=True,
    ),
    AcademyCase(
        "safe-spring-relative-path",
        "spring",
        "/framework/spring/relative-safe",
        "safe",
        "next",
        landing=True,
    ),
)

#: case_id -> AcademyCase
ACADEMY_CASES: dict[str, AcademyCase] = {c.case_id: c for c in CATALOGUE}
