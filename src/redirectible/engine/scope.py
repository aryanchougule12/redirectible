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

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

from ..detect import ProbeResponse
from .probe import Fetcher, ProbeError


class ScopeViolation(ProbeError):
    """An outbound request was refused because its host is out of scope."""


def _host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


@dataclass(frozen=True)
class Scope:
    """A host allowlist: exact hosts plus ``*.domain`` wildcard suffixes."""

    #: Exact hostnames (lowercased); each matches only itself.
    exact: frozenset[str] = frozenset()
    #: Wildcard bases from ``*.domain`` entries; each matches the apex and any
    #: subdomain of ``domain``.
    wildcards: frozenset[str] = frozenset()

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

    def allows_host(self, host: str) -> bool:
        host = host.lower()
        if host in self.exact:
            return True
        return any(host == base or host.endswith(f".{base}") for base in self.wildcards)

    def allows(self, url: str) -> bool:
        return self.allows_host(_host_of(url))

    def describe(self) -> str:
        parts = sorted(self.exact) + [f"*.{w}" for w in sorted(self.wildcards)]
        return ", ".join(parts) if parts else "(empty)"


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
    scope: Scope
    log: list[ScopeEvent] = field(default_factory=list)

    async def fetch(
        self, url: str, headers: Mapping[str, str] | None = None
    ) -> ProbeResponse:
        host = _host_of(url)
        allowed = self.scope.allows_host(host)
        self.log.append(ScopeEvent(url=url, host=host, allowed=allowed))
        if not allowed:
            raise ScopeViolation(
                f"refused out-of-scope host {host!r} (scope: {self.scope.describe()})"
            )
        return await self.inner.fetch(url, headers)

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
