"""Active discovery: find URLs by touching the target host itself.

Each provider implements :class:`~redirectible.discovery.url_source.UrlSource`,
fetches through the shared scope-locked :class:`~redirectible.engine.probe.Fetcher`,
and drops off-scope URLs before enqueue. Registered by their ``--sources`` key.
"""

from __future__ import annotations

from collections.abc import Callable

from ...engine.probe import Fetcher
from ..url_source import UrlSource
from .crawler import CrawlSource
from .jsmine import JsMineSource
from .render import PageRenderer, render_links
from .sitemap import SitemapSource

ActiveFactory = Callable[[Fetcher], UrlSource]

# --sources key -> builder. Keys match the CLI tokens (crawl, sitemap, js).
ACTIVE_SOURCES: dict[str, ActiveFactory] = {
    "crawl": CrawlSource,
    "sitemap": SitemapSource,
    "js": JsMineSource,
}

__all__ = [
    "ACTIVE_SOURCES",
    "ActiveFactory",
    "CrawlSource",
    "JsMineSource",
    "PageRenderer",
    "SitemapSource",
    "render_links",
]
