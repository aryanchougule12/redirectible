"""Scope enforcement and the authorization gate.

Everything active in this tool funnels through one :class:`Fetcher`, so the
scope check lives there: :class:`ScopedFetcher` wraps any inner fetcher and
refuses an off-scope host *before* delegating, so an out-of-scope request is
never sent (not merely dropped afterwards). Every decision is recorded, so a
report can show exactly what was and was not contacted.

Two independent safety layers:

* **Scope** -- a host allowlist. A ``--scope`` file lists hosts, one per line;
  a bare ``example.com`` matches only itself, a ``*.example.com`` entry matches
  that apex and any subdomain. With no file, scope is *derived from the target*
  and locked to that single host, so a scan can never wander off the URL you
  pointed it at.
* **Authorization** -- a once-per-machine acknowledgement that the operator is
  authorized to actively test the target (a BBP/VDP scope, a lab, their own
  app). Recorded in a local config file so it is asked once, not every run.
"""

from __future__ import annotations

import ipaddress
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol
from urllib.parse import urlsplit

from ..detect import ProbeResponse
from ..differential.origin import Origin, normalize_host
from .probe import Fetcher, ProbeError

_DEFAULT_PORTS = {"https": 443, "http": 80}


class ScopeViolation(ProbeError):
    """An outbound request was refused because its host is out of scope."""


def _host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def _effective_port(url: str) -> int | None:
    """The port a request to *url* would use: explicit, else the scheme default.

    Returns ``None`` only when neither is knowable (no port and no http/https
    scheme), so a port-locked scope can refuse rather than guess.
    """
    parts = urlsplit(url)
    if parts.port is not None:
        return parts.port
    return _DEFAULT_PORTS.get((parts.scheme or "").lower())


def _explicit_port(target: str) -> int | None:
    """The port the operator typed in *target* (``host:8080``), or ``None``.

    A scheme default is never inferred here: a bare ``example.com`` or
    ``https://example.com`` carries no port, so the scope stays port-agnostic
    (today's behaviour). Only an explicit ``:port`` locks the scope to it.
    """
    t = target.strip()
    if "://" not in t:
        t = "https://" + t.lstrip("/")
    return urlsplit(t).port


def is_ip_or_loopback(host: str) -> bool:
    """True for an IP literal (v4/v6) or a loopback name (``localhost``).

    Passive archives are keyed by registrable domain, so they can only ever
    return noise for these targets -- they are skipped automatically.
    """
    h = host.strip().lower()
    if not h:
        return False
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        ipaddress.ip_address(h)
    except ValueError:
        return False
    return True


def target_host(target: str) -> str:
    """The normalised host of *target*, accepting input with or without scheme.

    ``bbc.com``, ``https://bbc.com`` and ``//bbc.com/path`` all yield
    ``bbc.com``. Normalisation (lower-case, IDNA) is the same the differential
    engine uses, so scope comparisons and origin comparisons never disagree.
    """
    t = target.strip()
    if "://" not in t:
        t = "https://" + t.lstrip("/")
    return normalize_host(urlsplit(t).hostname or "")


@dataclass(frozen=True)
class Scope:
    """A host allowlist: exact hosts plus ``*.domain`` wildcard suffixes."""

    #: Exact hostnames (lowercased); each matches only itself.
    exact: frozenset[str] = frozenset()
    #: Wildcard bases from ``*.domain`` entries; each matches the apex and any
    #: subdomain of ``domain``.
    wildcards: frozenset[str] = frozenset()
    #: When set (an explicit ``host:port`` target), only that port is in scope;
    #: a URL on another port of the same host is refused. ``None`` is port-
    #: agnostic -- the default for a bare domain and for scope files.
    port: int | None = None

    @classmethod
    def from_entries(cls, entries: list[str]) -> Scope:
        exact: set[str] = set()
        wild: set[str] = set()
        for raw in entries:
            entry = raw.strip().lower()
            if not entry or entry.startswith("#"):
                continue
            if entry.startswith("*."):
                wild.add(entry[2:])
            else:
                wild_host = entry.lstrip(".")
                exact.add(wild_host)
        return cls(exact=frozenset(exact), wildcards=frozenset(wild))

    @classmethod
    def from_file(cls, path: Path) -> Scope:
        lines = path.read_text(encoding="utf-8").splitlines()
        scope = cls.from_entries(lines)
        if not scope.exact and not scope.wildcards:
            raise ValueError(f"scope file {path} lists no hosts")
        return scope

    @classmethod
    def from_target(cls, url: str) -> Scope:
        """Lock scope to exactly the target's host (the safe default)."""
        host = _host_of(url)
        if not host:
            raise ValueError(f"cannot derive scope: {url!r} has no host")
        return cls(exact=frozenset({host}))

    @classmethod
    def resolve(
        cls,
        target: str,
        *,
        exact_host: bool = False,
        include_subdomains: bool = True,
    ) -> Scope:
        """Lock scope for a hunt from a bare host (the recon entry point).

        The default is the **subtree** of the host the operator gave: the host
        itself plus everything under it. Because :meth:`allows_host` matches a
        wildcard base as ``host == base or host.endswith("." + base)``, a
        wildcard base equal to the target host yields exactly that subtree:

        * ``bbc.com``          -> ``bbc.com`` + ``*.bbc.com`` (all subdomains)
        * ``www.bbc.com``      -> ``bbc.com`` + ``*.bbc.com`` (the ``www.`` label
          is the canonical apex alias, so it widens to the whole registrable
          domain and admits siblings like ``accounts.bbc.com``)
        * ``accounts.bbc.com`` -> ``accounts.bbc.com`` + ``*.accounts.bbc.com``
          (its own subtree -- never its siblings ``session.bbc.com`` or the apex)

        Three cases lock to the exact host instead, never wildcarding:

        * *exact_host* -- the ``--exact-host`` opt-out for a narrow scope.
        * An **IP literal or loopback** host (an IP subtree is meaningless).
        * A host with **no registrable domain** (e.g. ``app.internal``), where
          the public suffix list cannot bound a safe subtree.

        Dot-anchored, PSL-based matching keeps lookalikes out whatever the mode:
        ``bbc.com.evil.com``, ``evil-bbc.com``, ``notbbc.com`` and ``xbbc.com``
        are never in a ``bbc.com`` scope. ``bbc.co.uk`` is a registrable apex
        (not a subdomain of ``co.uk``), so it gets its own subtree.

        *include_subdomains* is accepted for backward compatibility and ignored:
        the subtree it used to opt into is now the default. Pass *exact_host* to
        opt out.
        """
        del include_subdomains  # deprecated no-op: subtree scope is the default
        host = target_host(target)
        if not host:
            raise ValueError(f"cannot derive scope: {target!r} has no host")
        # An explicit host:port locks the scope to that port; a bare host does
        # not, so other-port candidates of the same host are out of scope.
        port = _explicit_port(target)
        registrable = Origin("https", host).registrable_domain
        if exact_host or is_ip_or_loopback(host) or registrable is None:
            # Narrow opt-out, an IP/loopback, or no registrable domain: lock to
            # exactly this host -- never widen an IP or an unbounded suffix.
            return cls(exact=frozenset({host}), port=port)
        # A leading `www.` is the canonical apex alias: `www.bbc.com` means the
        # same site as `bbc.com`, so widen it to the whole registrable domain
        # (admits sibling subdomains like accounts.bbc.com). Any other host keeps
        # its own subtree, so pointing at accounts.bbc.com never widens to its
        # siblings.
        base = registrable if host == f"www.{registrable}" else host
        return cls(wildcards=frozenset({base}), port=port)

    def allows_host(self, host: str) -> bool:
        host = host.lower()
        if host in self.exact:
            return True
        return any(host == base or host.endswith(f".{base}") for base in self.wildcards)

    def allows(self, url: str) -> bool:
        if not self.allows_host(_host_of(url)):
            return False
        if self.port is None:
            return True
        return _effective_port(url) == self.port

    def describe(self) -> str:
        """A one-line, operator-readable rendering of the effective scope.

        e.g. ``accounts.bbc.com and all subdomains (*.accounts.bbc.com)`` for a
        subtree, ``bbc.com (this host only)`` for an exact lock, with the port
        appended when one is pinned.
        """
        parts = [f"{e} (this host only)" for e in sorted(self.exact)]
        parts += [f"{w} and all subdomains (*.{w})" for w in sorted(self.wildcards)]
        base = "; ".join(parts) if parts else "(empty)"
        return f"{base} on port {self.port}" if self.port is not None else base

    @property
    def subdomains_in_scope(self) -> bool:
        """True when the scope admits subdomains (a ``*.domain`` entry)."""
        return bool(self.wildcards)

    @property
    def query_domain(self) -> str:
        """The single domain a passive archive should be queried for.

        The wildcard base when subdomains are in scope (query ``*.domain``),
        otherwise the locked exact host. Raises when the scope names several
        hosts, since an archive query targets one domain at a time.
        """
        if self.wildcards:
            if len(self.wildcards) == 1 and not self.exact:
                return next(iter(self.wildcards))
        elif len(self.exact) == 1:
            return next(iter(self.exact))
        raise ValueError(
            "query_domain is defined only for a single-domain scope; "
            f"this scope is {self.describe()}"
        )


class ScopeView(Protocol):
    """The read side of a scope: everything that only *consults* it.

    Both the frozen :class:`Scope` and the mutable :class:`LiveScope` implement
    this. The fetcher gate, the streaming pipeline and every discovery source
    depend on ``ScopeView``, not on ``Scope`` directly, so a run can hold a
    scope that widens under the operator's control (a :class:`LiveScope`)
    without any of them knowing whether the scope is frozen or live -- the next
    ``allows`` check simply reflects the current scope.
    """

    def allows(self, url: str) -> bool: ...
    def allows_host(self, host: str) -> bool: ...
    def describe(self) -> str: ...
    @property
    def query_domain(self) -> str: ...
    @property
    def subdomains_in_scope(self) -> bool: ...


@dataclass
class LiveScope:
    """A mutable holder around a :class:`Scope` the operator can widen at runtime.

    Reads delegate to ``.current``; :meth:`promote` swaps in a new frozen
    ``Scope`` carrying one more ``*.registrable`` wildcard. Because every
    consumer reads through this one object, a promote is seen live by the
    :class:`ScopedFetcher` gate and by crawls already in flight -- their next
    scope check admits the newly in-scope host, with no restart and no second
    gate.

    Safety is unchanged. Scope widens ONLY through :meth:`promote`, ONLY to a
    clicked host's registrable domain, and the single ``ScopedFetcher`` gate
    still refuses everything ``.current`` does not allow. A host with no
    registrable domain cannot be promoted at all.
    """

    current: Scope

    def allows(self, url: str) -> bool:
        return self.current.allows(url)

    def allows_host(self, host: str) -> bool:
        return self.current.allows_host(host)

    def describe(self) -> str:
        return self.current.describe()

    @property
    def query_domain(self) -> str:
        return self.current.query_domain

    @property
    def subdomains_in_scope(self) -> bool:
        return self.current.subdomains_in_scope

    def promote(self, host: str) -> bool:
        """Widen scope to the whole registrable domain of *host*.

        Returns ``True`` when the scope changed. Returns ``False``, widening
        nothing, when *host* has no registrable domain -- an IP literal,
        loopback, or a name under no public suffix -- so an unbounded or
        meaningless subtree can never be promoted, and when that domain is
        already in scope (idempotent).
        """
        registrable = Origin("https", host).registrable_domain
        if registrable is None:
            return False
        if registrable in self.current.wildcards:
            return False
        self.current = Scope(
            exact=self.current.exact,
            wildcards=self.current.wildcards | {registrable},
            port=self.current.port,
        )
        return True


@dataclass(frozen=True)
class ScopeEvent:
    """One scope decision, for the audit log."""

    url: str
    host: str
    allowed: bool


@dataclass
class ScopedFetcher:
    """Wrap a fetcher so off-scope requests are refused before they are sent."""

    inner: Fetcher
    scope: ScopeView
    log: list[ScopeEvent] = field(default_factory=list)

    async def fetch(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        *,
        method: str = "GET",
        body: bytes | None = None,
    ) -> ProbeResponse:
        host = _host_of(url)
        # allows(url), not allows_host: a port-locked scope must refuse another
        # port of the same host here, at the one gate every request passes.
        allowed = self.scope.allows(url)
        self.log.append(ScopeEvent(url=url, host=host, allowed=allowed))
        if not allowed:
            raise ScopeViolation(
                f"refused out-of-scope host {host!r} (scope: {self.scope.describe()})"
            )
        return await self.inner.fetch(url, headers, method=method, body=body)

    @property
    def refusals(self) -> list[ScopeEvent]:
        return [e for e in self.log if not e.allowed]


# --- Authorization gate (once-per-machine ack) ------------------------------


def _config_dir() -> Path:
    override = os.environ.get("REDIRECTIBLE_CONFIG_DIR")
    if override:
        return Path(override)
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "redirectible"


def _auth_file() -> Path:
    return _config_dir() / "authorized.json"


def authorization_recorded() -> bool:
    """True if this machine has already acknowledged authorized use."""
    path = _auth_file()
    if not path.is_file():
        return False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return bool(data.get("accepted"))


def record_authorization() -> Path:
    """Persist the authorization acknowledgement; return the file path."""
    path = _auth_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"accepted": True, "at": datetime.now(UTC).isoformat()}, indent=2),
        encoding="utf-8",
    )
    return path
