"""Where and how a payload is placed into a request.

The engine was born query-only: every probe appended ``?param=payload``. Real
open redirects hide in other places -- a path segment, a POST form or JSON
body, a reflected header like ``X-Forwarded-Host`` -- and behind parameter
tricks like HTTP Parameter Pollution. :class:`Injection` is the one placement
primitive the whole ladder now threads through, so the scanner can try each
surface and keep the strongest hit.

The default ``Injection()`` (query / GET / single) rebuilds exactly the old
``?param=value`` URL, byte for byte, so every pre-existing probe is unchanged.
A :class:`ProbeRequest` is the transport-neutral request :class:`Fetcher`
consumes: a URL, a method, extra headers and an optional raw body.
"""

from __future__ import annotations

import json as _json
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import quote, urlencode, urlsplit, urlunsplit

#: Where in the request the payload goes.
Location = Literal["query", "path", "body_form", "body_json", "header", "cookie"]

#: How a header carries the payload. ``host`` headers reflect a bare authority
#: (``X-Forwarded-Host: evil.example``); ``url`` headers carry a whole URL
#: (``X-Original-URL: https://evil.example/x``). A cookie always carries a URL.
HeaderKind = Literal["host", "url"]

#: How a query payload is shaped. ``single`` is the classic one occurrence;
#: ``hpp`` sends the param twice (a benign value first, the payload last) to
#: catch apps that validate the first occurrence but use the last; ``array``
#: sends ``param[]=payload`` for apps that read the bracketed array key.
Behavior = Literal["single", "hpp", "array"]

#: A benign, guard-passing first value for HPP. Lab-calibrated on ``trusted.com``
#: exactly as the engine's sentinel and negative controls already are.
_HPP_BENIGN = "https://trusted.com/"


@dataclass(frozen=True)
class ProbeRequest:
    """A transport-neutral request: what a :class:`Fetcher` is handed."""

    url: str
    method: str = "GET"
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes | None = None
    #: Optional per-probe DOM marker used only to confirm client-side script execution.
    script_marker: str | None = None


def _host_of_value(value: str) -> str | None:
    """Extract an *authority* (host, with its port when present) from a payload.

    Header sinks consume an authority (``X-Forwarded-Host: evil.example:8183``),
    not a full URL, so a URL payload is reduced to ``host[:port]`` and a bare
    authority is taken as-is. A value with no host (a relative path, a
    ``javascript:`` scheme) yields ``None`` -- the caller then places no header,
    so the probe is inert. The port is preserved because a lab differentiated by
    port (``localhost:8181`` trusted vs ``localhost:8183`` attacker) relies on it.
    """
    v = value.strip()
    # A full URL (has a scheme, e.g. http://host:port/x) parses as-is; a bare
    # authority (host or host:port) is prefixed with // so urlsplit does not read
    # "localhost:8183" as scheme "localhost" + path "8183".
    candidate = v if "://" in v else f"//{v}"
    parts = urlsplit(candidate)
    host = parts.hostname
    if host is None:
        return None
    try:
        port = parts.port
    except ValueError:
        port = None
    return f"{host}:{port}" if port is not None else host


def _append_path_segment(entry: str, value: str) -> str:
    """Append *value* as a single, fully-encoded trailing path segment."""
    parts = urlsplit(entry)
    base = parts.path.rstrip("/")
    new_path = f"{base}/{quote(value, safe='')}"
    return urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, parts.fragment))


def _build_query(
    entry: str, param: str | None, value: str, behavior: Behavior, hpp_benign: str
) -> str:
    """Query injection. ``single`` is byte-identical to the original builder."""
    if param is None:
        return entry
    sep = "&" if urlsplit(entry).query else "?"
    if behavior == "hpp":
        first = urlencode({param: hpp_benign})
        payload = urlencode({param: value})
        return f"{entry}{sep}{first}&{payload}"
    if behavior == "array":
        return f"{entry}{sep}{urlencode({f'{param}[]': value})}"
    return f"{entry}{sep}{urlencode({param: value})}"


@dataclass(frozen=True)
class Injection:
    """One placement strategy: a location, an HTTP method, optional header name.

    ``place(entry, param, value)`` returns the :class:`ProbeRequest` that puts
    *value* where this injection says. The default is the original query/GET
    placement.
    """

    location: Location = "query"
    method: str = "GET"
    #: Header name when ``location == "header"`` (e.g. ``X-Forwarded-Host``).
    header: str | None = None
    #: Cookie name when ``location == "cookie"`` (e.g. ``redirect_to``).
    cookie: str | None = None
    behavior: Behavior = "single"
    #: For a header sink: ``host`` reflects a bare authority, ``url`` a whole URL.
    header_kind: HeaderKind = "host"
    #: Optional wrapper for a host-header value, e.g. ``"host={v}"`` for the
    #: RFC 7239 ``Forwarded`` header. Applied to the extracted authority.
    value_template: str | None = None
    #: The guard-passing first value an HPP probe sends. ``None`` keeps the
    #: engine's historical trusted.com default; the scanner derives a same-origin
    #: value for other trusted bases.
    hpp_benign: str | None = None

    @property
    def needs_param(self) -> bool:
        """True when a param name is required to place the payload."""
        return self.location in ("query", "body_form", "body_json")

    @property
    def label(self) -> str:
        """A stable short id, recorded on the finding. Default is ``query``."""
        if self.location == "header":
            return f"header:{(self.header or '').lower()}"
        if self.location == "cookie":
            return f"cookie:{(self.cookie or '').lower()}"
        bits: list[str] = [self.location]
        if self.behavior != "single":
            bits.append(self.behavior)
        if self.method != "GET":
            bits.append(self.method.lower())
        return ":".join(bits)

    def place(self, entry: str, param: str | None, value: str) -> ProbeRequest:
        if self.location == "header":
            if self.header_kind == "url":
                headers = {self.header: value} if self.header else {}
                return ProbeRequest(url=entry, method=self.method, headers=headers)
            host = _host_of_value(value)
            if host and self.value_template:
                host = self.value_template.format(v=host)
            headers = {self.header: host} if host and self.header else {}
            return ProbeRequest(url=entry, method=self.method, headers=headers)
        if self.location == "cookie":
            headers = (
                {"cookie": f"{self.cookie}={value}"} if self.cookie else {}
            )
            return ProbeRequest(url=entry, method=self.method, headers=headers)
        if self.location == "path":
            return ProbeRequest(url=_append_path_segment(entry, value), method=self.method)
        if self.location == "body_form":
            body = urlencode({param: value}).encode() if param is not None else b""
            return ProbeRequest(
                url=entry,
                method=self.method,
                headers={"content-type": "application/x-www-form-urlencoded"},
                body=body,
            )
        if self.location == "body_json":
            payload = {param: value} if param is not None else {}
            return ProbeRequest(
                url=entry,
                method=self.method,
                headers={"content-type": "application/json"},
                body=_json.dumps(payload).encode(),
            )
        url = _build_query(
            entry, param, value, self.behavior, self.hpp_benign or _HPP_BENIGN
        )
        return ProbeRequest(url=url, method=self.method)


#: The default, pre-existing injection: query string, GET, one occurrence.
QUERY = Injection()

#: Header-injection benign shapes vary the *host* with the marker (the host is
#: what a header sink reflects), unlike the URL shapes whose marker is in the
#: path. Used by the baseline control so a header-driven redirect reads as
#: input-controlled rather than fixed.
HEADER_BENIGN_SHAPES = ("sub-{m}.trusted.com", "https://sub-{m}.trusted.com/ok")


def extra_injections(markers: object | None = None) -> tuple[Injection, ...]:
    """The non-default surfaces the scanner tries beyond the query string.

    Order is stable; the scanner keeps the strongest hit across all of them and
    the default query injection, so this never changes a query-only result.

    *markers* (a :class:`~redirectible.engine.markers.Markers`) only supplies the
    HPP probe's guard-passing first value, derived from the trusted base; with
    ``None`` the historical trusted.com default is kept, so the engine's own lab
    is unchanged. The surface *set* is identical regardless.
    """
    # The ``Host`` header is intentionally excluded from this generic set:
    # injecting the real Host drives the ASGI framework's own virtual-host and
    # trailing-slash redirect machinery rather than the app's redirect logic,
    # which reflects the framework, not an app bug. X-Forwarded-Host is the
    # canonical reflected-host case here. A target catalogue that knows an
    # endpoint genuinely reads Host can drive it explicitly via scan_injection.
    hpp_benign = getattr(markers, "hpp_benign", None)
    return (
        Injection(location="query", behavior="hpp", hpp_benign=hpp_benign),
        Injection(location="query", behavior="array"),
        Injection(location="path"),
        Injection(location="body_form", method="POST"),
        Injection(location="body_json", method="POST"),
        Injection(location="header", header="X-Forwarded-Host"),
        Injection(location="header", header="Referer"),
        Injection(location="header", header="X-Forwarded-For"),
    )
