"""Browser verification replays the original probe request."""

from __future__ import annotations

import sys
from types import ModuleType, SimpleNamespace
from typing import Any

from redirectible.engine.browser_verify import browser_check
from redirectible.engine.inject import ProbeRequest


async def test_browser_check_skips_sensitive_headers() -> None:
    from redirectible.engine.verify import L3Outcome

    request = ProbeRequest(
        url="https://target.example/redirect",
        method="GET",
        headers={"x-session": "session-secret"},
    )
    result = await browser_check(request)
    assert result.outcome is L3Outcome.SKIPPED
    assert "auth/session headers" in result.detail


async def test_browser_check_replays_method_headers_and_body(monkeypatch: Any) -> None:
    captured: dict[str, Any] = {}

    class FakeRoute:
        request = SimpleNamespace(headers={"user-agent": "test-browser", "accept": "*/*"})

        async def continue_(self, **kwargs: Any) -> None:
            captured.update(kwargs)

    class FakePage:
        url = "https://canary.example/nonce"
        handler: Any

        async def route(self, _pattern: str, handler: Any) -> None:
            self.handler = handler

        async def goto(self, _url: str, **_kwargs: Any) -> None:
            await self.handler(FakeRoute())

    class FakeBrowser:
        async def new_page(self) -> FakePage:
            return FakePage()

        async def close(self) -> None:
            return None

    class FakeChromium:
        async def launch(self, **_kwargs: Any) -> FakeBrowser:
            return FakeBrowser()

    class FakePlaywrightManager:
        async def __aenter__(self) -> Any:
            return SimpleNamespace(chromium=FakeChromium())

        async def __aexit__(self, *_args: Any) -> None:
            return None

    package = ModuleType("playwright")
    package.__path__ = []  # type: ignore[attr-defined]
    api = ModuleType("playwright.async_api")
    api.async_playwright = FakePlaywrightManager  # type: ignore[attr-defined]
    package.async_api = api  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "playwright", package)
    monkeypatch.setitem(sys.modules, "playwright.async_api", api)

    request = ProbeRequest(
        url="https://target.example/redirect",
        method="POST",
        headers={"content-type": "application/json", "x-tenant-context": "tenant-marker"},
        body=b'{"next":"https://canary.example/nonce"}',
    )
    result = await browser_check(request)

    assert result.final_host == "canary.example"
    assert captured["method"] == "POST"
    assert captured["post_data"] == request.body
    assert captured["headers"]["x-tenant-context"] == "tenant-marker"
    assert captured["headers"]["content-type"] == "application/json"
    assert captured["headers"]["user-agent"] == "test-browser"
