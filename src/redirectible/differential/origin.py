"""The :class:`Origin` model — a comparable (scheme, host, port) triple.

An origin is the unit the differential engine reasons about: once a candidate
URL has been resolved by the browser-truth resolver, the question "does this
leave the trusted site?" is a comparison between two origins.

Host normalisation is deliberately deterministic and never raises: a security
tool must not change its verdict because of a network fetch or an unexpected
input. The public suffix list is loaded from tldextract's bundled offline
snapshot (``suffix_list_urls=()``) for the same reason.
"""

from __future__ import annotations

from dataclasses import dataclass

import tldextract

#: Schemes that execute or embed content rather than navigate to a host.
#: A redirect to one of these is an escalation target (open redirect -> XSS).
DANGEROUS_SCHEMES = frozenset({"javascript", "data", "vbscript"})

#: Default ports for schemes we treat as "special" (origin-bearing).
DEFAULT_PORTS: dict[str, int] = {
    "http": 80,
    "https": 443,
    "ws": 80,
    "wss": 443,
    "ftp": 21,
}

#: Unicode full-stop variants a browser maps to "." during host parsing.
_IDNA_DOTS = {"\u3002": ".", "\uff0e": ".", "\uff61": "."}

#: Offline, deterministic public-suffix extractor. No network, ever.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())


def _parse_ipv4_number(part: str) -> int | None:
    """Parse one IPv4 part per WHATWG: 0x -> hex, 0 -> octal, else decimal.

    Returns ``None`` when the part is not a valid number in its radix, which
    marks the whole host as a domain rather than an IPv4 literal. ASCII-only:
    a Unicode digit is never treated as a number.
    """
    if part == "":
        return None
    if len(part) >= 2 and part[0] == "0" and part[1] in ("x", "X"):
        body = part[2:]
        if body == "":
            return 0
        if not all(c in "0123456789abcdefABCDEF" for c in body):
            return None
        return int(body, 16)
    if len(part) >= 2 and part[0] == "0":
        body = part[1:]
        if not all(c in "01234567" for c in body):
            return None
        return int(body, 8)
    if not all(c in "0123456789" for c in part):
        return None
    return int(part)


def _canonical_ipv4(host: str) -> str | None:
    """Canonicalize an alternate IPv4 literal to dotted-decimal, else ``None``.

    Browsers parse ``http://0xC0000201/``, ``http://3221225985/`` and
    ``http://0300.0.0.1/`` all as ``192.0.2.1``; a string validator that string-
    matches the dotted form misses these. This follows the WHATWG IPv4 parser:
    1-4 ``.``-separated parts, each decimal/octal/hex, all but the last < 256 and
    the last within the bits it must fill. Anything with a non-numeric label
    (a real domain) returns ``None`` and is left untouched. IPv6 and bracketed
    literals are out of scope here (handled before normalisation).
    """
    if ":" in host or "[" in host or "]" in host:
        return None
    parts = host.split(".")
    if parts and parts[-1] == "":  # one trailing dot, already stripped upstream
        parts = parts[:-1]
    if not 1 <= len(parts) <= 4:
        return None
    numbers: list[int] = []
    for part in parts:
        value = _parse_ipv4_number(part)
        if value is None:
            return None
        numbers.append(value)
    if any(n > 255 for n in numbers[:-1]):
        return None
    last = numbers[-1]
    if last >= 256 ** (4 - (len(numbers) - 1)):
        return None
    address = last
    for index, number in enumerate(numbers[:-1]):
        address += number * 256 ** (3 - index)
    if address > 0xFFFFFFFF:
        return None
    return ".".join(str((address >> (8 * shift)) & 0xFF) for shift in (3, 2, 1, 0))


def normalize_host(host: str) -> str:
    """Return a canonical, comparable form of *host*.

    Lower-cases, strips a trailing dot, maps Unicode full-stop variants to
    ``.``, canonicalizes alternate IPv4 literals (decimal-dword, octal, hex) to
    dotted-decimal, and IDNA/punycode-encodes so that homoglyph and
    internationalised hosts compare on equal footing. Never raises: on any
    encoding failure it falls back to the lower-cased input.
    """
    h = host
    for unicode_dot, ascii_dot in _IDNA_DOTS.items():
        h = h.replace(unicode_dot, ascii_dot)
    h = h.strip().rstrip(".").lower()
    if not h:
        return h
    ipv4 = _canonical_ipv4(h)
    if ipv4 is not None:
        return ipv4
    try:
        return h.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        # Malformed label (too long, empty, illegal char): best-effort only.
        return h


@dataclass(frozen=True)
class Origin:
    """An immutable, normalised web origin.

    ``host`` is ``None`` for scheme-only targets such as ``javascript:`` or
    ``data:`` that carry no authority.
    """

    scheme: str
    host: str | None
    port: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "scheme", self.scheme.lower())
        if self.host is not None:
            object.__setattr__(self, "host", normalize_host(self.host))

    @property
    def is_dangerous_scheme(self) -> bool:
        """True for content-executing schemes (javascript/data/vbscript)."""
        return self.scheme in DANGEROUS_SCHEMES

    @property
    def effective_port(self) -> int | None:
        """The port, falling back to the scheme's default."""
        if self.port is not None:
            return self.port
        return DEFAULT_PORTS.get(self.scheme)

    @property
    def registrable_domain(self) -> str | None:
        """The eTLD+1 (e.g. ``trusted.com``), or ``None`` if there is none.

        Returns ``None`` for scheme-only origins, bare IP addresses, and hosts
        with no recognised public suffix.
        """
        if self.host is None:
            return None
        ext = _EXTRACT(self.host)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}"
        return None

    @property
    def url(self) -> str:
        """A canonical string form, usable as a resolver base."""
        return str(self)

    def same_origin(self, other: Origin) -> bool:
        """Scheme, host and effective port all match."""
        return (
            self.scheme == other.scheme
            and self.host == other.host
            and self.effective_port == other.effective_port
        )

    def same_site(self, other: Origin) -> bool:
        """Both resolve to the same registrable domain (eTLD+1) via the PSL.

        Conservatively ``False`` when either side has no registrable domain,
        so an IP-address or scheme-only target never counts as same-site.
        """
        a = self.registrable_domain
        b = other.registrable_domain
        if a is None or b is None:
            return False
        return a == b

    def __str__(self) -> str:
        if self.host is None:
            return f"{self.scheme}:"
        if self.port is not None:
            return f"{self.scheme}://{self.host}:{self.port}"
        return f"{self.scheme}://{self.host}"


#: A trusted base origin is just an origin; the alias documents intent.
TrustedBase = Origin
