"""A panel of validator models, each emulating redirect-guard code shipped
in the wild.

Every validator body is the *literal* idiom (real ``urlparse``, real ``re``,
real ``str`` methods) so that the differential is **computed**, never
hand-asserted. ``allows(candidate, trusted_host, trusted_scheme)`` returns
``True`` when that idiom would treat the candidate as a safe same-site
redirect. For a denylist that means "not blocked".

The panel is deliberately a mix. Some idioms (``startswith``, substring,
unanchored regex, ``endswith`` on ``netloc``) are easy to bypass; others
(exact ``netloc`` equality, dotted-suffix ``hostname`` checks) are robust.
The robust ones are kept on purpose: a differential is only meaningful if it
also contains validators that correctly reject a payload.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import unquote, urlparse

#: A validator either allows by matching an allowlist or blocks by a denylist.
ValidatorKind = str  # "allowlist" | "denylist"

#: (candidate, trusted_host, trusted_scheme) -> allows?
ValidatorFn = Callable[[str, str, str], bool]


@dataclass(frozen=True)
class Validator:
    """One modelled redirect-validation idiom."""

    name: str
    kind: ValidatorKind
    emulates: str
    fn: ValidatorFn

    def allows(self, candidate: str, trusted_host: str, trusted_scheme: str) -> bool:
        """Whether this idiom would permit *candidate* as a safe redirect.

        Hostile input can make stdlib parsers (e.g. ``urlparse`` on a malformed
        bracketed IPv6 authority) raise. A validator that errors would not emit
        a redirect, so an exception is modelled as "does not allow" — and the
        tool never crashes on attacker-controlled input.
        """
        try:
            return self.fn(candidate, trusted_host, trusted_scheme)
        except Exception:
            return False


# --- allowlist idioms -------------------------------------------------------


def _startswith_scheme_host(url: str, host: str, scheme: str) -> bool:
    return url.startswith(f"{scheme}://{host}")


def _substring_contains_host(url: str, host: str, scheme: str) -> bool:
    return host in url


def _regex_subdomain(url: str, host: str, scheme: str) -> bool:
    # Unanchored at the end, so "https://trusted.com.evil.com" matches the
    # prefix and is wrongly allowed.
    return re.match(rf"^https?://([\w-]+\.)?{re.escape(host)}", url) is not None


def _urlparse_netloc_eq(url: str, host: str, scheme: str) -> bool:
    return urlparse(url).netloc == host


def _urlparse_netloc_endswith(url: str, host: str, scheme: str) -> bool:
    return urlparse(url).netloc.endswith(host)


def _urlparse_hostname_endswith(url: str, host: str, scheme: str) -> bool:
    hostname = urlparse(url).hostname
    return hostname is not None and hostname.endswith(f".{host}")


def _decode_once_startswith(url: str, host: str, scheme: str) -> bool:
    return unquote(url).startswith(f"{scheme}://{host}")


def _numeric_or_trusted_host(url: str, host: str, scheme: str) -> bool:
    # Allow the trusted host, or a purely numeric host treated as an "internal
    # service id". A decimal-dword IPv4 (e.g. 3221225985) is all-digits, so it
    # is wrongly allowed -- and the browser parses it as a public IP address.
    hostname = urlparse(url).hostname
    if hostname is None:
        return False
    return hostname == host or hostname.isdigit()


# --- denylist idioms --------------------------------------------------------


def _denylist_double_slash(url: str, host: str, scheme: str) -> bool:
    # Blocks anything containing "//"; allowed == not blocked.
    return "//" not in url


def _denylist_scheme_and_slashes(url: str, host: str, scheme: str) -> bool:
    # Blocks absolute or scheme-relative URLs unless the parsed hostname ends
    # with the trusted host. Backslash and single-slash forms slip past the
    # leading-"//" check.
    if re.match(r"^(https?:)?//", url) is None:
        return True
    hostname = urlparse(url).hostname
    return hostname is not None and hostname.endswith(host)


def _denylist_scheme_separator(url: str, host: str, scheme: str) -> bool:
    # Blocks anything that looks absolute by containing "://". Protocol-relative
    # ("//evil"), single-slash ("https:/evil"), backslash and dangerous-scheme
    # forms carry no "://" and slip straight past.
    return "://" not in url


#: The validator panel: real shipped redirect-guard idioms, each mapping to
#: code seen in the wild. The brief's original table has 9; a 10th,
#: ``denylist_scheme_separator`` ('://' check), is added so protocol-relative
#: URLs are a scored bypass rather than an unscored control.
PANEL: tuple[Validator, ...] = (
    Validator(
        "startswith_scheme_host",
        "allowlist",
        'url.startswith("https://trusted.com")',
        _startswith_scheme_host,
    ),
    Validator(
        "substring_contains_host",
        "allowlist",
        '"trusted.com" in url',
        _substring_contains_host,
    ),
    Validator(
        "regex_subdomain",
        "allowlist",
        r're.match(r"^https?://([\w-]+\.)?trusted\.com", url)',
        _regex_subdomain,
    ),
    Validator(
        "urlparse_netloc_eq",
        "allowlist",
        'urlparse(url).netloc == "trusted.com"',
        _urlparse_netloc_eq,
    ),
    Validator(
        "urlparse_netloc_endswith",
        "allowlist",
        'urlparse(url).netloc.endswith("trusted.com")',
        _urlparse_netloc_endswith,
    ),
    Validator(
        "urlparse_hostname_endswith",
        "allowlist",
        'urlparse(url).hostname.endswith(".trusted.com")',
        _urlparse_hostname_endswith,
    ),
    Validator(
        "decode_once_startswith",
        "allowlist",
        'unquote(url).startswith("https://trusted.com")',
        _decode_once_startswith,
    ),
    Validator(
        "denylist_double_slash",
        "denylist",
        'if "//" in url: block()',
        _denylist_double_slash,
    ),
    Validator(
        "denylist_scheme_and_slashes",
        "denylist",
        "block absolute/scheme-relative unless hostname endswith trusted",
        _denylist_scheme_and_slashes,
    ),
    Validator(
        "denylist_scheme_separator",
        "denylist",
        'if "://" in url: block()',
        _denylist_scheme_separator,
    ),
    Validator(
        "numeric_or_trusted_host",
        "allowlist",
        'h := urlparse(url).hostname; h == "trusted.com" or h.isdigit()',
        _numeric_or_trusted_host,
    ),
)
