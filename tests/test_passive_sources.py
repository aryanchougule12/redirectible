"""Passive discovery providers: parse their API format, drop off-scope at the source.

These providers hit hosts the build sandbox cannot reach (web.archive.org,
index.commoncrawl.org, urlscan.io, otx.alienvault.com), so every test here runs
against ``respx`` mocks fed by recorded-shape fixtures in ``tests/fixtures/``.
Each fixture deliberately includes off-scope and lookalike hosts
(``bbc.com.evil.com``, ``evil-bbc.com``) to prove the scope gate drops them
before they are ever yielded.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import respx

from redirectible.discovery.passive import (
    PASSIVE_SOURCES,
    CommonCrawlSource,
    OtxSource,
    UrlScanSource,
    WaybackSource,
)
from redirectible.discovery.url_source import SourceError
from redirectible.engine.scope import Scope

_FIX = Path(__file__).parent / "fixtures"


def _json(name: str) -> Any:
    return json.loads((_FIX / name).read_text())


async def _collect(source: Any, scope: Scope) -> list[str]:
    return [url async for url in source.urls(scope)]


# --- Wayback ---------------------------------------------------------------


async def test_wayback_yields_only_in_scope_with_subdomains() -> None:
    scope = Scope.resolve("bbc.com", include_subdomains=True)
    with respx.mock:
        respx.get("http://web.archive.org/cdx/search/cdx").mock(
            return_value=httpx.Response(200, json=_json("wayback_bbc.json"))
        )
        async with httpx.AsyncClient() as client:
            got = await _collect(WaybackSource(client, base_delay=0.0), scope)
    assert got == [
        "https://bbc.com/search?q=news",
        "https://www.bbc.com/weather?redirect=https%3A%2F%2Fbbc.com%2Fhome",
        "https://account.bbc.com/login?returnUrl=/account",
    ]
    assert not any("evil" in u for u in got)


async def test_wayback_exact_host_drops_subdomains() -> None:
    scope = Scope.resolve("bbc.com", exact_host=True)  # exact host, no subdomains
    with respx.mock:
        respx.get("http://web.archive.org/cdx/search/cdx").mock(
            return_value=httpx.Response(200, json=_json("wayback_bbc.json"))
        )
        async with httpx.AsyncClient() as client:
            got = await _collect(WaybackSource(client, base_delay=0.0), scope)
    assert got == ["https://bbc.com/search?q=news"]


async def test_wayback_query_uses_wildcard_form_with_subdomains() -> None:
    scope = Scope.resolve("bbc.com", include_subdomains=True)
    with respx.mock:
        route = respx.get("http://web.archive.org/cdx/search/cdx").mock(
            return_value=httpx.Response(200, json=[["original"]])
        )
        async with httpx.AsyncClient() as client:
            await _collect(WaybackSource(client, base_delay=0.0), scope)
    assert route.calls.last.request.url.params["url"] == "*.bbc.com/*"


async def test_wayback_retries_then_succeeds() -> None:
    scope = Scope.resolve("bbc.com", include_subdomains=True)
    with respx.mock:
        respx.get("http://web.archive.org/cdx/search/cdx").mock(
            side_effect=[
                httpx.Response(503),
                httpx.Response(200, json=_json("wayback_bbc.json")),
            ]
        )
        async with httpx.AsyncClient() as client:
            got = await _collect(WaybackSource(client, base_delay=0.0), scope)
    assert "https://bbc.com/search?q=news" in got


async def test_wayback_gives_up_as_source_error() -> None:
    scope = Scope.resolve("bbc.com", include_subdomains=True)
    with respx.mock:
        respx.get("http://web.archive.org/cdx/search/cdx").mock(
            return_value=httpx.Response(503)
        )
        async with httpx.AsyncClient() as client:
            source = WaybackSource(client, retries=2, base_delay=0.0)
            try:
                await _collect(source, scope)
            except SourceError:
                pass
            else:  # pragma: no cover - the assert below reports the failure
                raise AssertionError("expected SourceError after exhausted retries")


# --- Common Crawl ----------------------------------------------------------


async def test_commoncrawl_resolves_newest_index_and_filters() -> None:
    scope = Scope.resolve("bbc.com", include_subdomains=True)
    with respx.mock:
        respx.get("https://index.commoncrawl.org/collinfo.json").mock(
            return_value=httpx.Response(200, json=_json("commoncrawl_collinfo.json"))
        )
        cdx = respx.get("https://index.commoncrawl.org/CC-MAIN-2025-05-index").mock(
            return_value=httpx.Response(
                200, text=(_FIX / "commoncrawl_index.ndjson").read_text()
            )
        )
        async with httpx.AsyncClient() as client:
            got = await _collect(CommonCrawlSource(client, base_delay=0.0), scope)
    assert cdx.called
    assert got == [
        "https://bbc.com/news/tech?redirect_uri=/x",
        "https://sport.bbc.com/scores?next=/live",
    ]


# --- urlscan ---------------------------------------------------------------


async def test_urlscan_parses_results_and_filters() -> None:
    scope = Scope.resolve("bbc.com", include_subdomains=True)
    with respx.mock:
        respx.get("https://urlscan.io/api/v1/search/").mock(
            return_value=httpx.Response(200, json=_json("urlscan_bbc.json"))
        )
        async with httpx.AsyncClient() as client:
            got = await _collect(UrlScanSource(client, base_delay=0.0), scope)
    assert got == [
        "https://bbc.com/account?returnTo=/home",
        "https://id.bbc.com/oauth?redirect_uri=/cb",
    ]


# --- OTX -------------------------------------------------------------------


async def test_otx_parses_url_list_and_filters() -> None:
    scope = Scope.resolve("bbc.com", include_subdomains=True)
    with respx.mock:
        respx.get(url__startswith="https://otx.alienvault.com/").mock(
            return_value=httpx.Response(200, json=_json("otx_bbc.json"))
        )
        async with httpx.AsyncClient() as client:
            got = await _collect(OtxSource(client, base_delay=0.0), scope)
    assert got == [
        "https://bbc.com/go?url=/next",
        "https://m.bbc.com/redir?dest=/m",
    ]


# --- registry --------------------------------------------------------------


async def test_registry_keys_match_cli_tokens() -> None:
    assert set(PASSIVE_SOURCES) == {"w", "cc", "urlscan", "otx"}
    async with httpx.AsyncClient() as client:
        for key, factory in PASSIVE_SOURCES.items():
            assert factory(client).key == key
