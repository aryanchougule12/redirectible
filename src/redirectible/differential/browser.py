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

from .origin import DEFAULT_PORTS, Origin

#: Schemes that carry an origin and trigger slash/backslash normalisation.
SPECIAL_SCHEMES = frozenset({"http", "https", "ws", "wss", "ftp"})

#: A URL scheme per WHATWG: ASCII alpha then alphanumerics / ``+`` / ``-`` / ``.``.
_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*):")

#: C0 controls and space, stripped from both ends of the raw input.
_C0_AND_SPACE = "".join(chr(c) for c in range(0x21))

#: Characters that terminate the authority component.
_AUTHORITY_END = ("/", "?", "#")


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


def _parse_special_rest(scheme: str, rest: str) -> Origin:
    """Parse the part after ``scheme:`` for a special scheme."""
    rest = rest.replace("\\", "/")
    rest = rest.lstrip("/")
    authority = _authority_of(rest)
    host, port = _split_host_port(authority)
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
        return _parse_special_rest(scheme, rest)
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
        return Origin(base_origin.scheme, host, port)

    # Single slash or any other relative value: stays on the base origin.
    return base_origin


def default_port(scheme: str) -> int | None:
    """Expose the default port table for callers that need it."""
    return DEFAULT_PORTS.get(scheme.lower())
