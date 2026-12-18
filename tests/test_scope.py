"""Scope gate and authorization-ack tests.

The scope gate is the one safety control that must never fail open: an
out-of-scope host has to be refused *before* any request leaves, and the
refusal recorded. The authorization ack must persist once per machine.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

import pytest

from redirectible.detect import ProbeResponse
from redirectible.engine.scope import (
    LiveScope,
    Scope,
    ScopedFetcher,
    ScopeViolation,
    authorization_recorded,
    is_ip_or_loopback,
    record_authorization,
)


class RecordingFetcher:
    """A Fetcher stub that records every URL it is actually asked to fetch."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    async def fetch(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        *,
        method: str = "GET",
        body: bytes | None = None,
    ) -> ProbeResponse:
        self.calls.append(url)
        return ProbeResponse(status_code=200, headers={}, text="")


def test_bare_host_locks_to_itself() -> None:
    scope = Scope.from_entries(["example.com"])
    assert scope.allows("https://example.com/path")
    assert not scope.allows("https://sub.example.com/path")
    assert not scope.allows("https://evil.com/")


def test_wildcard_matches_apex_and_subdomains() -> None:
    scope = Scope.from_entries(["*.example.com"])
    assert scope.allows("https://example.com/")  # apex
    assert scope.allows("https://a.example.com/")  # subdomain
    assert scope.allows("https://deep.a.example.com/")  # nested subdomain
    assert not scope.allows("https://notexample.com/")
    assert not scope.allows("https://example.com.evil.com/")


def test_from_target_locks_to_target_host() -> None:
    scope = Scope.from_target("http://lab.test/vuln/x?next=1")
    assert scope.allows("http://lab.test/anything")
    assert not scope.allows("http://evil.test/")


def test_resolve_apex_includes_whole_subtree() -> None:
    # The default is now the host and its entire subtree: apex + all subdomains.
    scope = Scope.resolve("bbc.com")
    assert scope.allows("https://bbc.com/x")  # apex
    assert scope.allows("https://www.bbc.com/x")
    assert scope.allows("https://accounts.bbc.com/x")
    assert scope.allows("https://session.bbc.com/x")
    assert scope.allows("https://a.b.bbc.com/x")  # nested


def test_resolve_include_subdomains_flag_is_a_noop() -> None:
    # The deprecated flag is accepted and changes nothing: subtree either way.
    for flag in (False, True):
        scope = Scope.resolve("bbc.com", include_subdomains=flag)
        assert scope.allows("https://bbc.com/x")
        assert scope.allows("https://accounts.bbc.com/x")


def test_resolve_subdomain_target_scopes_to_its_own_subtree() -> None:
    # A subdomain target now admits itself + its subtree, but never siblings or
    # the apex: accounts.bbc.com -> accounts.bbc.com + *.accounts.bbc.com.
    scope = Scope.resolve("accounts.bbc.com")
    assert scope.allows("https://accounts.bbc.com/x")  # itself
    assert scope.allows("https://a.accounts.bbc.com/x")  # its subtree
    assert not scope.allows("https://session.bbc.com/x")  # sibling, out
    assert not scope.allows("https://bbc.com/x")  # apex, out


def test_resolve_www_alias_widens_to_registrable_domain() -> None:
    # A leading www. is the canonical apex alias: www.bbc.com means the same
    # site as bbc.com, so it widens to the whole registrable domain and admits
    # sibling subdomains that *.www.bbc.com would have excluded.
    scope = Scope.resolve("www.bbc.com")
    assert scope.wildcards == frozenset({"bbc.com"})
    assert scope.allows_host("accounts.bbc.com")
    assert scope.allows_host("session.bbc.com")
    assert scope.allows_host("bbc.com")  # the apex itself
    assert scope.allows_host("www.bbc.com")
    # bbc.com unchanged; a non-www subdomain still keeps only its own subtree.
    assert Scope.resolve("bbc.com").wildcards == frozenset({"bbc.com"})
    sub = Scope.resolve("accounts.bbc.com")
    assert sub.wildcards == frozenset({"accounts.bbc.com"})
    assert not sub.allows_host("www.bbc.com")
    assert not sub.allows_host("session.bbc.com")


def test_resolve_www_alias_on_multi_label_psl_suffix() -> None:
    # www. widening uses the registrable domain, so a multi-label public suffix
    # resolves to the apex: www.bbc.co.uk -> bbc.co.uk + *.bbc.co.uk.
    scope = Scope.resolve("www.bbc.co.uk")
    assert scope.wildcards == frozenset({"bbc.co.uk"})
    assert scope.allows_host("news.bbc.co.uk")
    assert not scope.allows("https://bbc.co.uk.evil.com/")


def test_resolve_www_alias_respects_exact_host() -> None:
    # --exact-host still wins: www.bbc.com locks to exactly that host, no widen.
    scope = Scope.resolve("www.bbc.com", exact_host=True)
    assert scope.exact == frozenset({"www.bbc.com"})
    assert scope.wildcards == frozenset()
    assert not scope.allows_host("accounts.bbc.com")
    assert not scope.allows_host("bbc.com")


def test_resolve_www_alias_still_rejects_lookalikes() -> None:
    scope = Scope.resolve("www.bbc.com")
    assert not scope.allows("https://notbbc.com/")
    assert not scope.allows("https://bbc.com.evil.com/")
    assert not scope.allows("https://evil-bbc.com/")


def test_resolve_exact_host_locks_to_single_host() -> None:
    # The --exact-host opt-out: exactly this host, no subdomains.
    scope = Scope.resolve("bbc.com", exact_host=True)
    assert scope.allows("https://bbc.com/x")
    assert not scope.allows("https://www.bbc.com/x")
    assert not scope.allows("https://accounts.bbc.com/x")

    sub = Scope.resolve("accounts.bbc.com", exact_host=True)
    assert sub.allows("https://accounts.bbc.com/x")
    assert not sub.allows("https://a.accounts.bbc.com/x")


def test_resolve_ip_and_loopback_lock_to_themselves() -> None:
    # Never wildcard an IP or a loopback name.
    for host in ("127.0.0.1", "10.0.0.5", "localhost"):
        scope = Scope.resolve(host)
        assert scope.wildcards == frozenset()
        assert scope.exact == frozenset({host})
    # No registrable domain (e.g. a bare internal name) also locks to itself.
    internal = Scope.resolve("app.internal")
    assert internal.wildcards == frozenset()
    assert internal.allows("https://app.internal/x")
    assert not internal.allows("https://sub.app.internal/x")


def test_resolve_accepts_scheme_and_schemeless_and_psl_apex() -> None:
    # Input with or without scheme resolves the same.
    assert Scope.resolve("https://bbc.com/path").allows("https://bbc.com/")
    assert Scope.resolve("bbc.com").allows("https://bbc.com/")
    # A multi-label public suffix: bbc.co.uk is a registrable apex, so it gets
    # its own subtree (not treated as a subdomain of co.uk).
    scope = Scope.resolve("bbc.co.uk")
    assert scope.allows("https://bbc.co.uk/")
    assert scope.allows("https://news.bbc.co.uk/")
    assert not scope.allows("https://bbc.co.uk.evil.com/")


def test_resolve_rejects_lookalikes() -> None:
    # Dot-anchored, PSL-based matching keeps lookalikes out under subtree scope.
    scope = Scope.resolve("bbc.com")
    assert not scope.allows("https://bbc.com.evil.com/")
    assert not scope.allows("https://evil-bbc.com/")
    assert not scope.allows("https://notbbc.com/")
    assert not scope.allows("https://xbbc.com/")


def test_from_file_parses_and_rejects_empty(tmp_path: Path) -> None:
    f = tmp_path / "scope.txt"
    f.write_text("# comment\nexample.com\n*.foo.com\n\n")
    scope = Scope.from_file(f)
    assert scope.allows("https://example.com/")
    assert scope.allows("https://x.foo.com/")

    empty = tmp_path / "empty.txt"
    empty.write_text("# only comments\n\n")
    with pytest.raises(ValueError):
        Scope.from_file(empty)


async def test_scoped_fetcher_delegates_in_scope() -> None:
    inner = RecordingFetcher()
    sf = ScopedFetcher(inner, Scope.from_entries(["lab.test"]))
    resp = await sf.fetch("http://lab.test/vuln/x")
    assert resp.status_code == 200
    assert inner.calls == ["http://lab.test/vuln/x"]
    assert sf.refusals == []


async def test_scoped_fetcher_refuses_off_scope_without_sending() -> None:
    inner = RecordingFetcher()
    sf = ScopedFetcher(inner, Scope.from_entries(["lab.test"]))
    with pytest.raises(ScopeViolation):
        await sf.fetch("https://evil.example/pwn")
    # The crucial guarantee: the inner fetcher was never called.
    assert inner.calls == []
    assert len(sf.refusals) == 1
    assert sf.refusals[0].host == "evil.example"


# --- LiveScope: runtime scope promotion (Spec E3) ---------------------------


def test_live_scope_promote_adds_registrable_wildcard() -> None:
    live = LiveScope(Scope.resolve("trusted.com"))
    # A sibling registrable domain is out of scope until promoted.
    assert not live.allows_host("x.bbc.co.uk")
    assert live.promote("www.bbc.co.uk") is True
    # The whole registrable domain is now in scope (multi-label PSL suffix).
    assert live.allows_host("bbc.co.uk")
    assert live.allows_host("x.bbc.co.uk")
    assert live.allows("https://x.bbc.co.uk/path")


def test_live_scope_promote_is_idempotent() -> None:
    live = LiveScope(Scope.resolve("trusted.com"))
    assert live.promote("a.example.org") is True
    # Promoting the same registrable domain again changes nothing.
    assert live.promote("b.example.org") is False
    assert live.allows_host("c.example.org")


@pytest.mark.parametrize("host", ["127.0.0.1", "192.168.0.10", "localhost", "::1"])
def test_live_scope_cannot_promote_without_registrable_domain(host: str) -> None:
    live = LiveScope(Scope.resolve("trusted.com"))
    before = live.describe()
    # A host with no registrable domain (IP/loopback/unknown suffix) is refused.
    assert live.promote(host) is False
    assert live.describe() == before  # scope unchanged
    assert not live.allows_host(host)


async def test_scoped_fetcher_over_live_scope_opens_after_promote() -> None:
    inner = RecordingFetcher()
    live = LiveScope(Scope.from_entries(["lab.example"]))
    sf = ScopedFetcher(inner, live)

    # Before promotion the sibling host is refused and never fetched.
    with pytest.raises(ScopeViolation):
        await sf.fetch("https://api.partner.io/v1")
    assert inner.calls == []

    # After the operator promotes it, the very same fetcher admits it.
    assert live.promote("api.partner.io") is True
    resp = await sf.fetch("https://api.partner.io/v1")
    assert resp.status_code == 200
    assert inner.calls == ["https://api.partner.io/v1"]


# --- IP / loopback classifier (CP4) -----------------------------------------


@pytest.mark.parametrize(
    "host",
    ["127.0.0.1", "10.0.0.5", "93.184.216.34", "::1", "fe80::1", "localhost", "dev.localhost"],
)
def test_is_ip_or_loopback_true(host: str) -> None:
    assert is_ip_or_loopback(host)


@pytest.mark.parametrize("host", ["example.com", "bbc.co.uk", "app.internal", "", "localhostx.com"])
def test_is_ip_or_loopback_false(host: str) -> None:
    assert not is_ip_or_loopback(host)


# --- host:port scope honours the port (CP4) ---------------------------------


def test_bare_host_is_port_agnostic() -> None:
    scope = Scope.resolve("example.com")
    assert scope.port is None
    assert scope.allows("https://example.com/x")  # 443
    assert scope.allows("http://example.com/x")  # 80
    assert scope.allows("https://example.com:8443/x")  # any port


def test_explicit_port_locks_scope_to_that_port() -> None:
    scope = Scope.resolve("https://example.com:8443")
    assert scope.port == 8443
    assert scope.allows("https://example.com:8443/deep")
    assert not scope.allows("https://example.com/deep")  # default 443 is out
    assert not scope.allows("https://example.com:9000/deep")  # other port is out


def test_explicit_port_on_ip_target() -> None:
    scope = Scope.resolve("127.0.0.1:8080")
    assert scope.port == 8080
    assert scope.allows("http://127.0.0.1:8080/x")
    assert not scope.allows("http://127.0.0.1:9090/x")
    assert not scope.allows("http://127.0.0.1/x")  # default 80 is out of scope


async def test_scoped_fetcher_refuses_other_port_of_same_host() -> None:
    inner = RecordingFetcher()
    sf = ScopedFetcher(inner, Scope.resolve("https://app.test:8443"))
    with pytest.raises(ScopeViolation):
        await sf.fetch("https://app.test:9000/pwn")
    assert inner.calls == []  # never sent off-port
    await sf.fetch("https://app.test:8443/ok")
    assert inner.calls == ["https://app.test:8443/ok"]


def test_authorization_round_trip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REDIRECTIBLE_CONFIG_DIR", str(tmp_path / "cfg"))
    assert authorization_recorded() is False
    path = record_authorization()
    assert path.is_file()
    assert authorization_recorded() is True
