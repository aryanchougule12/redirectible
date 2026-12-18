"""URL feeds: read URLs someone already gathered, for the same pipeline.

A *feed* is a :class:`~redirectible.discovery.url_source.UrlSource` that doesn't
discover anything of its own. It reads URLs a recon tool already produced --
``gau``, ``waybackurls``, ``katana``, or a saved list -- and streams them into
the hunt, so redirectible slots into an existing toolchain:

    gau target.com | redirectible hunt --stdin --stream
    redirectible hunt target.com --targets-file urls.txt

Two properties make a feed safe to trust as *input* without trusting it as
*authority*:

* **Scope is still enforced.** A feed deliberately does **not** scope-filter the
  lines it reads. It yields every syntactically valid URL and lets the hunt's
  one central scope gate drop (and count) off-scope or look-alike lines, exactly
  as that gate drops an off-scope *discovered* URL. So a piped-in
  ``https://evil.example/..`` is never fetched, and the recon's
  ``scope_dropped`` reflects how many lines were out of scope -- the drop is
  visible, not silent.
* **Intake is bounded.** Lines are read lazily and yielded one at a time, so the
  bounded intake queue applies backpressure: a fast ``cat huge.txt |`` blocks on
  the queue rather than loading the whole list ahead of the scanners.

``StdinSource`` reads its lines off the event loop (via a thread), so a slow
upstream producer that pauses between URLs never stalls the scanner pool.
"""

from __future__ import annotations

import asyncio
import sys
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from ..engine.scope import ScopeView

_SCHEMES = frozenset({"http", "https"})

#: A factory returning an async iterator of raw input lines. The test seam.
LineReader = Callable[[], AsyncIterator[str]]


def parse_feed_line(line: str) -> str | None:
    """Return the URL on one feed line, or ``None`` to skip it.

    Blank lines and ``#`` comments are skipped, as is anything that is not an
    absolute ``http(s)`` URL (a recon tool occasionally emits a stray host or a
    log line). Scope is **not** checked here -- that is the central gate's job,
    so an off-scope line is still yielded, dropped downstream, and counted.
    """
    text = line.strip()
    if not text or text.startswith("#"):
        return None
    parts = urlsplit(text)
    if parts.scheme.lower() not in _SCHEMES or not parts.netloc:
        return None
    return text


async def _urls_from_lines(lines: AsyncIterator[str]) -> AsyncIterator[str]:
    async for line in lines:
        url = parse_feed_line(line)
        if url is not None:
            yield url


async def _stdin_lines() -> AsyncIterator[str]:
    """Read standard input line by line, off the event loop.

    ``readline`` blocks until the upstream producer emits, so it runs in a
    worker thread; the scanner pool keeps working while input is awaited.
    """
    stream = sys.stdin
    while True:
        line = await asyncio.to_thread(stream.readline)
        if line == "":  # EOF
            return
        yield line


async def _file_lines(path: Path) -> AsyncIterator[str]:
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            yield line


@dataclass
class StdinSource:
    """A feed that reads URLs from standard input, one per line.

    ``reader`` is the line source; it defaults to real stdin and is overridden in
    tests to supply a deterministic list of lines.
    """

    key: str = "stdin"
    reader: LineReader = _stdin_lines

    async def urls(self, scope: ScopeView) -> AsyncIterator[str]:
        async for url in _urls_from_lines(self.reader()):
            yield url


@dataclass
class TargetsFileSource:
    """A feed that reads URLs from a file, one per line (``--targets-file``)."""

    path: Path
    key: str = "file"

    async def urls(self, scope: ScopeView) -> AsyncIterator[str]:
        async for url in _urls_from_lines(_file_lines(self.path)):
            yield url
