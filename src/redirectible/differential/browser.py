"""Browser-truth resolver: where a browser *actually* navigates.

This is the ground truth the differential engine compares validators against.
It is intentionally a small, explicit set of WHATWG-leaning transforms rather
than a full URL parser. The scope is exactly the transforms implemented below,
each pinned by a test; we do **not** claim byte-exact WHATWG conformance.

The transforms:

1. Strip leading/trailing C0 controls and space; remove all tab/LF/CR anywhere.
2. For special schemes (http/https/ws/wss/ftp): fold ``\\`` to ``/`` and consume
   all leading slashes after ``scheme:`` so ``https:``, ``https:/``, ``https://``,
   ``https:\\`` and ``https:///`` behave identically.
3. The authority runs up to the first ``/``, ``?`` or ``#``; userinfo is split on
   the *last* ``@`` (the ``trusted.com@evil.com`` bypass); a trailing ``:port`` is
   stripped.
4. A non-special scheme resolves to a hostless origin (for dangerous-scheme
   escalation later).
5. With no scheme, a value beginning ``//`` (after backslash folding when the
   base is special) is scheme-relative: it inherits the base scheme and a fresh
   authority is parsed.
6. A single ``/`` or any other relative value stays on the base origin.
"""

from __future__ import annotations

import re
from urllib.parse import unquote

from .origin import DEFAULT_PORTS, Origin

#: Schemes that carry an origin and trigger slash/backslash normalisation.
SPECIAL_SCHEMES = frozenset({"http", "https", "ws", "wss", "ftp"})

#: A URL scheme per WHATWG: ASCII alpha then alphanumerics / ``+`` / ``-`` / ``.``.
_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*):")

#: C0 controls and space, stripped from both ends of the raw input.
_C0_AND_SPACE = "".join(chr(c) for c in range(0x21))

#: Characters that terminate the authority component.
_AUTHORITY_END = ("/", "?", "#")

#: WHATWG forbidden host code points (minus C0 controls, checked by ordinal).
#: A host containing any of these fails to parse, so the browser never
#: navigates -- that is the whole point of host validation here.
_FORBIDDEN_HOST_CHARS = frozenset(" #/:<>?@[\\]^|")


def _preprocess(raw: str) -> str:
    """Strip edge C0/space and remove every tab, LF and CR (as browsers do)."""
    raw = raw.strip(_C0_AND_SPACE)
    for ch in ("\t", "\n", "\r"):
        raw = raw.replace(ch, "")
    return raw


def _authority_of(rest: str) -> str:
    """Return the authority: everything up to the first ``/``, ``?`` or ``#``."""
    end = len(rest)
    for sep in _AUTHORITY_END:
        idx = rest.find(sep)
        if idx != -1 and idx < end:
            end = idx
    return rest[:end]


def _split_host_port(authority: str) -> tuple[str, int | None]:
    """Drop userinfo (split on the last ``@``) and a trailing ``:port``."""
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]

    if authority.startswith("["):  # bracketed IPv6 literal
        close = authority.find("]")
        if close != -1:
            host = authority[: close + 1]
            tail = authority[close + 1 :]
            if tail.startswith(":") and tail[1:].isdigit():
                return host, int(tail[1:])
            return host, None

    if ":" in authority:
        host, _, port_str = authority.rpartition(":")
        if port_str.isdigit():
            return host, int(port_str)
        if port_str == "":  # trailing colon, no port
            return host, None
        # Non-numeric after ":" is not a port; keep the whole thing as host.
    return authority, None


def _decode_host(host: str) -> str:
    """Percent-decode a host the way WHATWG host parsing does, before IDNA.

    The authority is split on *raw* delimiters first (so ``%40`` is never a
    userinfo ``@``), then the host alone is percent-decoded. This is what lets a
    percent-encoded IDN host (``evil%E3%80%82example`` -> ``evil。example``) reach
    :func:`~redirectible.differential.origin.normalize_host`, which maps the
    Unicode full stop to ``.`` -- exactly a browser's path to ``evil.example``.
    Bracketed IPv6 literals are left verbatim.
    """
    if host.startswith("[") and host.endswith("]"):
        return host
    return unquote(host)


def _host_is_navigable(host: str) -> bool:
    """Whether a browser would accept *host* and actually navigate.

    *host* is already percent-decoded (see :func:`_decode_host`). WHATWG host
    parsing fails if the host contains a forbidden host code point (NUL,
    tab/LF/CR, space, ``#/:<>?@[\\]^|``) or any other C0 control. A host that
    fails to parse means the whole URL is invalid and the browser navigates
    nowhere, so a payload that smuggles an encoded control or delimiter *into
    the host* (e.g. ``trusted.com%00.evil`` -> ``trusted.com\\x00.evil``) is not
    a real redirect and must not count as crossing. Bracketed IPv6 literals use
    a different grammar and are exempt; an empty host is not navigable.
    """
    if host == "":
        return False
    if host.startswith("[") and host.endswith("]"):
        return True
    return not any(ch in _FORBIDDEN_HOST_CHARS or ord(ch) < 0x20 for ch in host)


def _special_host_port(rest: str) -> tuple[str, int | None]:
    """Fold backslashes, drop leading slashes, and split the authority."""
    rest = rest.replace("\\", "/")
    rest = rest.lstrip("/")
    return _split_host_port(_authority_of(rest))


def _parse_special_rest(scheme: str, rest: str) -> Origin | None:
    """Parse the part after ``scheme:`` for a special scheme.

    Returns ``None`` when the resulting host is one a browser would reject.
    """
    host, port = _special_host_port(rest)
    host = _decode_host(host)
    if not _host_is_navigable(host):
        return None
    return Origin(scheme, host, port)


def _parse_base(base: str) -> Origin:
    """Parse a well-formed absolute base URL (always special in our usage)."""
    cleaned = _preprocess(base)
    match = _SCHEME_RE.match(cleaned)
    if match is None:
        # Degenerate base; treat as an opaque http origin so we never crash.
        host, port = _split_host_port(_authority_of(cleaned.lstrip("/").replace("\\", "/")))
        return Origin("http", host or None, port)
    scheme = match.group(1).lower()
    rest = cleaned[match.end() :]
    if scheme in SPECIAL_SCHEMES:
        # The base is controlled input and must always resolve, so it does not
        # go through host validation (which is for hostile candidates).
        host, port = _special_host_port(rest)
        return Origin(scheme, host or None, port)
    return Origin(scheme, None)


def resolve_origin(raw: str, base: str) -> Origin | None:
    """Resolve where a browser would navigate when given *raw* on page *base*.

    Returns the destination :class:`Origin`, or ``None`` if *raw* is empty.
    """
    cleaned = _preprocess(raw)
    if not cleaned:
        return None

    match = _SCHEME_RE.match(cleaned)
    if match is not None:
        scheme = match.group(1).lower()
        rest = cleaned[match.end() :]
        if scheme in SPECIAL_SCHEMES:
            return _parse_special_rest(scheme, rest)
        # Non-special scheme: no authority is parsed (javascript:, data:, ...).
        return Origin(scheme, None)

    # No scheme: resolve relative to the base.
    base_origin = _parse_base(base)
    base_special = base_origin.scheme in SPECIAL_SCHEMES

    candidate = cleaned.replace("\\", "/") if base_special else cleaned
    if candidate.startswith("//"):
        # Scheme-relative: inherit the base scheme, parse a fresh authority.
        authority = _authority_of(candidate.lstrip("/"))
        host, port = _split_host_port(authority)
        host = _decode_host(host)
        if not _host_is_navigable(host):
            return None
        return Origin(base_origin.scheme, host, port)

    # Single slash or any other relative value: stays on the base origin.
    return base_origin


def _request_path(authority_region: str) -> str:
    """Path+query (fragment dropped) a browser GETs, given the string that
    begins at the authority. Always starts with ``/``."""
    end = len(authority_region)
    for sep in _AUTHORITY_END:
        idx = authority_region.find(sep)
        if idx != -1 and idx < end:
            end = idx
    rest = authority_region[end:]
    frag = rest.find("#")
    if frag != -1:
        rest = rest[:frag]
    if not rest or rest.startswith("?"):
        rest = "/" + rest
    return rest


def resolve_navigation(raw: str, base: str) -> tuple[Origin | None, str]:
    """Like :func:`resolve_origin`, but also return the request path.

    The path is derived by the *same* WHATWG-leaning parsing as the origin, so a
    caller standing in for the browser (the L4 canary fetch) requests exactly
    the path the browser would -- not a path reconstructed from prior knowledge.
    The path is only meaningful for host-bearing origins; it defaults to ``/``.
    """
    origin = resolve_origin(raw, base)
    cleaned = _preprocess(raw)
    if not cleaned:
        return origin, "/"

    match = _SCHEME_RE.match(cleaned)
    if match is not None:
        scheme = match.group(1).lower()
        rest = cleaned[match.end() :]
        if scheme in SPECIAL_SCHEMES:
            rest = rest.replace("\\", "/").lstrip("/")
            return origin, _request_path(rest)
        return origin, "/"

    base_special = _parse_base(base).scheme in SPECIAL_SCHEMES
    candidate = cleaned.replace("\\", "/") if base_special else cleaned
    if candidate.startswith("//"):
        return origin, _request_path(candidate.lstrip("/"))
    return origin, "/"


def default_port(scheme: str) -> int | None:
    """Expose the default port table for callers that need it."""
    return DEFAULT_PORTS.get(scheme.lower())
