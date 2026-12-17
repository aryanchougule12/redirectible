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
    record_authorization,
)


class RecordingFetcher:
    """A Fetcher stub that records every URL it is actually asked to fetch."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    async def fetch(
        self, url: str, headers: Mapping[str, str] | None = None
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


def test_authorization_round_trip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REDIRECTIBLE_CONFIG_DIR", str(tmp_path / "cfg"))
    assert authorization_recorded() is False
    path = record_authorization()
    assert path.is_file()
    assert authorization_recorded() is True
