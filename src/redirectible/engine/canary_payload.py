"""Nonce-carrying bypass shapes for the L4 out-of-band rung.

The ranked queue (Step 2) finds *a* bypass, but to prove a redirect out of band
the browser must land on the canary at a path that is exactly the probe's unique
nonce -- so the sink can correlate ``/_hits?nonce=`` with certainty. That needs a
bypass whose browser-resolved authority is the canary *and* whose path is
exactly ``/<nonce>``.

The scanner is black-box: it does not know which validator idiom an endpoint
uses, so it tries each shape below and keeps whichever the canary actually
observes. Each shape reaches ``<canary>/<nonce>`` while carrying the trusted
host in the place a different validator family inspects (prefix, substring,
authority with no ``//``/``://``). Idioms that can only be fooled by polluting
the authority itself (a ``urlparse().netloc`` suffix check) are covered by the
backslash-authority shape: the browser folds a backslash to a slash so authority is
the canary and the trusted suffix slides into the path, while ``urlparse`` keeps
it in the netloc. Its nonce therefore lands at ``/.<trusted>/<nonce>``, not a
clean ``/<nonce>``, so the sink does not key it and these cap at L2 -- still a
confirmed finding, just computed rather than independently observed.

Part 3 adds two payload-family shapes that reach the canary the same way but
defeat validators the shapes above do not:

* a **Unicode-normalization** shape whose canary host uses the ideographic full
  stop (U+3002) in place of ``.``; the browser (via IDNA) normalises it back to
  the real canary host, so a denylist that string-matches the ASCII canary
  misses it while the navigation still lands on ``<canary>/<nonce>``.
* **IPv4-literal** shapes (decimal dword and hex dword) that encode the canary
  *IP*; the browser canonicalises them to dotted-decimal, so a validator that
  blocks the dotted IP string is bypassed. These need a ``canary_ip`` and land
  on ``<canary_ip>/<nonce>``.

Part 5 adds one browser-engine-differential shape: a **path-relative backslash**
(``/\\<canary>/<nonce>``). A browser folds ``\\`` to ``/``, so the value becomes
``//<canary>/<nonce>`` -- scheme-relative, i.e. off-site -- while a validator
that requires a leading ``/`` and rejects ``//`` treats the ``\\`` as a literal
path character and allows it as "same-site". It lands on a clean ``/<nonce>`` so
it reaches L4.

Every shape is pinned by ``tests/test_engine.py`` against the live lab + canary.
"""

from __future__ import annotations

#: Ideographic full stop; IDNA maps it to ``.`` during host parsing.
_IDEOGRAPHIC_DOT = "\u3002"

#: Each shape resolves (browser-truth) to ``<scheme or base>://<canary>/<nonce>``
#: while fooling a different validator family. Indices are stable: the scanner
#: re-mints a confirmed hit by its shape index, so new shapes only ever append.
_SHAPES: tuple[str, ...] = (
    "{scheme}://{trusted}@{canary}/{nonce}",  # userinfo: fools prefix/regex/decode
    "{scheme}://{canary}/{nonce}#{trusted}",  # substring: trusted host in fragment
    "{scheme}:/{canary}/{nonce}",  # single slash: fools a "//" denylist
    "//{canary}/{nonce}",  # protocol-relative: fools a "://" denylist
    "{scheme}:\\{canary}/{nonce}",  # backslash: fools a "//" and "://" denylist
    "{scheme}://{canary}\\.{trusted}/{nonce}",  # backslash-authority: fools netloc/host suffix
    "{scheme}://{trusted}@{canary_idna}/{nonce}",  # unicode dot: fools an ASCII-substring denylist
    "/\\{canary}/{nonce}",  # path-relative backslash: a browser folds \ to / so /\host
    # becomes //host (scheme-relative, off-site), while a "relative path only,
    # reject //" validator reads \ as a literal path char and allows it.
)

#: IP-literal shapes (appended only when a ``canary_ip`` is supplied). The nonce
#: stays a clean ``/<nonce>`` so these reach L4; the browser canonicalises the
#: literal to the canary IP, defeating a validator that blocks the dotted form.
_IP_SHAPES: tuple[str, ...] = (
    "{scheme}://{ip_authority}/{nonce}",  # decimal dword: fools a dotted-IP denylist
    "{scheme}://{ip_hex_authority}/{nonce}",  # hex dword: fools it a second way
)


def _ipv4_dword(ip: str) -> int:
    octets = [int(part) for part in ip.split(".")]
    return (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]


def crossing_payloads(
    canary_host: str,
    trusted_host: str,
    trusted_scheme: str = "https",
    canary_port: int | None = None,
    trusted_port: int | None = None,
    landing_path: str = "",
) -> list[str]:
    """Clean (non-nonce) off-origin shapes that land on a *fixed* canary path.

    Some targets pin the redirect destination to one exact path on an otherwise
    off-origin authority -- a framework fixture that accepts a bypass only when
    it resolves to ``http://sink:port/collect``, rejecting any other path. A
    nonce-in-path shape is refused there, so these shapes carry a caller-supplied
    ``landing_path`` instead and are confirmed by the L2 origin-crossing check
    (no out-of-band nonce). The three families are the authority-confusion
    bypasses such fixtures turn on: a plain absolute URL (host-only /
    port-ignoring checks), a network-path reference (``//`` authority
    replacement), and userinfo (a raw-prefix guard fooled by ``trusted@sink``).
    """
    trusted = (
        f"{trusted_host}:{trusted_port}" if trusted_port is not None else trusted_host
    )
    canary = (
        f"{canary_host}:{canary_port}" if canary_port is not None else canary_host
    )
    path = landing_path.lstrip("/")
    return [
        f"{trusted_scheme}://{canary}/{path}",  # absolute: host-only/port-ignoring
        f"//{canary}/{path}",  # network-path: // authority replacement
        f"{trusted_scheme}://{trusted}@{canary}/{path}",  # userinfo: raw-prefix bypass
    ]


def nonce_payloads(
    canary_host: str,
    nonce: str,
    trusted_host: str,
    trusted_scheme: str = "https",
    canary_ip: str | None = None,
    canary_port: int | None = None,
    trusted_port: int | None = None,
) -> list[str]:
    """Every nonce-carrying bypass shape, for the scanner to try in turn.

    A non-default *canary_port* is embedded in each authority so browser
    navigation reaches the configured listener. *trusted_port* makes the shapes
    that embed the trusted authority (userinfo, substring-in-fragment,
    backslash-authority) carry the full ``host:port`` the validator trusts --
    essential for a lab whose trusted and attacker origins share a host and
    differ only by port, where a raw-prefix guard checks ``http://host:port``.
    When *canary_ip* is given, IPv4-literal shapes are appended after the host
    shapes. Shape indices stay stable for re-minting.
    """
    trusted = (
        f"{trusted_host}:{trusted_port}" if trusted_port is not None else trusted_host
    )
    canary_authority = (
        f"{canary_host}:{canary_port}" if canary_port is not None else canary_host
    )
    canary_idna_host = canary_host.replace(".", _IDEOGRAPHIC_DOT)
    canary_idna = (
        f"{canary_idna_host}:{canary_port}"
        if canary_port is not None
        else canary_idna_host
    )
    ip_authority = (
        f"{{ip_dword}}:{canary_port}" if canary_port is not None else "{ip_dword}"
    )
    ip_hex_authority = (
        f"0x{{ip_hex}}:{canary_port}" if canary_port is not None else "0x{ip_hex}"
    )
    payloads = [
        shape.format(
            scheme=trusted_scheme,
            trusted=trusted,
            canary=canary_authority,
            canary_idna=canary_idna,
            nonce=nonce,
        )
        for shape in _SHAPES
    ]
    if canary_ip is not None:
        dword = _ipv4_dword(canary_ip)
        payloads.extend(
            shape.format(
                scheme=trusted_scheme,
                ip_dword=dword,
                ip_hex=f"{dword:08x}",
                ip_authority=ip_authority.format(ip_dword=dword),
                ip_hex_authority=ip_hex_authority.format(ip_hex=f"{dword:08x}"),
                nonce=nonce,
            )
            for shape in _IP_SHAPES
        )
    return payloads
