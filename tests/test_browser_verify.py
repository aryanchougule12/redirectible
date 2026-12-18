"""Browser verification replays the original probe request."""

from __future__ import annotations

import sys
from types import ModuleType, SimpleNamespace
from typing import Any

from redirectible.engine.browser_verify import browser_check
from redirectible.engine.inject import ProbeRequest
from redirectible.engine.verify import L3Outcome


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
    captured: list[dict[str, Any]] = []
    marker_present = True

    class FakeRoute:
        def __init__(self, url: str, headers: dict[str, str]) -> None:
            self.request = SimpleNamespace(url=url, headers=headers)

        async def continue_(self, **kwargs: Any) -> None:
            captured.append(kwargs)

    class FakePage:
        url = "https://canary.example/nonce"
        handler: Any

        async def route(self, _pattern: str, handler: Any) -> None:
            self.handler = handler

        async def evaluate(self, _expression: str, marker: str) -> bool:
            return marker_present and marker == "browser-proof-marker"

        async def goto(self, url: str, **_kwargs: Any) -> None:
            await self.handler(
                FakeRoute(
                    url,
                    {
                        "user-agent": "test-browser",
                        "accept": "*/*",
                        "host": "target.example",
                        "content-length": "37",
                    },
                )
            )
            # Model Playwright's inherited route header overrides on redirect.
            redirected_headers = dict(captured[0]["headers"])
            await self.handler(
                FakeRoute("https://canary.example/nonce", redirected_headers)
            )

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
        script_marker="browser-proof-marker",
    )
    result = await browser_check(request)

    assert result.final_host == "canary.example"
    assert result.script_executed is True
    assert captured[0]["method"] == "POST"
    assert captured[0]["post_data"] == request.body
    assert captured[0]["headers"]["x-tenant-context"] == "tenant-marker"
    assert captured[0]["headers"]["content-type"] == "application/json"
    assert captured[0]["headers"]["user-agent"] == "test-browser"
    assert "host" not in captured[0]["headers"]
    assert "content-length" not in captured[0]["headers"]
    assert "x-tenant-context" not in captured[1]["headers"]
    assert "content-type" not in captured[1]["headers"]

    marker_present = False
    unconfirmed = await browser_check(request)
    assert unconfirmed.outcome is L3Outcome.FAILED
    assert unconfirmed.script_executed is False
    assert "marker was not observed" in unconfirmed.detail
