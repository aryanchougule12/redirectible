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


def test_resolve_apex_without_flag_is_apex_only() -> None:
    scope = Scope.resolve("bbc.com")
    assert scope.allows("https://bbc.com/x")
    assert not scope.allows("https://account.bbc.com/x")  # no subdomains by default


def test_resolve_apex_with_flag_includes_subdomains() -> None:
    scope = Scope.resolve("bbc.com", include_subdomains=True)
    assert scope.allows("https://bbc.com/x")  # apex
    assert scope.allows("https://account.bbc.com/x")  # subdomain
    assert scope.allows("https://a.b.bbc.com/x")  # nested
    assert not scope.allows("https://bbc.com.evil.com/x")
    assert not scope.allows("https://evil-bbc.com/x")


def test_resolve_subdomain_is_always_locked() -> None:
    # A subdomain target never widens to siblings, flag or not.
    for flag in (False, True):
        scope = Scope.resolve("account.bbc.com", include_subdomains=flag)
        assert scope.allows("https://account.bbc.com/x")
        assert not scope.allows("https://www.bbc.com/x")
        assert not scope.allows("https://bbc.com/x")


def test_resolve_accepts_scheme_and_schemeless_and_psl_apex() -> None:
    # Input with or without scheme resolves the same.
    assert Scope.resolve("https://bbc.com/path").allows("https://bbc.com/")
    assert Scope.resolve("bbc.com").allows("https://bbc.com/")
    # A multi-label public suffix: bbc.co.uk is an apex, not a subdomain.
    scope = Scope.resolve("bbc.co.uk", include_subdomains=True)
    assert scope.allows("https://bbc.co.uk/")
    assert scope.allows("https://news.bbc.co.uk/")
    assert not scope.allows("https://bbc.co.uk.evil.com/")


def test_resolve_rejects_lookalikes_apex_only() -> None:
    scope = Scope.resolve("bbc.com")
    assert not scope.allows("https://bbc.com.evil.com/")
    assert not scope.allows("https://evil-bbc.com/")
    assert not scope.allows("https://notbbc.com/")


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
