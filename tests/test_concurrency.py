"""Unit tests for the shared pipeline primitives.

The rate limiter must cap the *aggregate* request rate to one host across
several concurrent callers (a crawler and a scanner pool share one bucket), and
the seen-set must collapse template-equivalent URLs and be idempotent.
"""

from __future__ import annotations

import asyncio
import time

from redirectible.discovery.filter import candidate_key, url_template
from redirectible.engine.concurrency import HostRateLimiter, SeenSet


async def test_rate_limiter_caps_aggregate_rate_across_callers() -> None:
    # burst=1 => strict spacing of ~1/rate; two callers to the SAME host must
    # still share one budget, so 20 acquires take at least (20-1)/rate seconds.
    rate = 50.0
    limiter = HostRateLimiter(rate, burst=1.0)
    per_caller = 10

    async def caller() -> None:
        for _ in range(per_caller):
            await limiter.acquire("trusted.com")

    start = time.monotonic()
    await asyncio.gather(caller(), caller())
    elapsed = time.monotonic() - start

    lower = (2 * per_caller - 1) / rate  # 0.38s
    # Only a lower bound: CI slowness can only make it slower, never faster than
    # the bucket allows. Faster than this would mean the limit was not shared.
    assert elapsed >= lower * 0.8


async def test_rate_limiter_separate_hosts_do_not_share_budget() -> None:
    # Two different hosts each get their own bucket, so they run in parallel and
    # finish far faster than one shared host would.
    rate = 50.0
    limiter = HostRateLimiter(rate, burst=1.0)

    async def hammer(host: str) -> None:
        for _ in range(10):
            await limiter.acquire(host)

    start = time.monotonic()
    await asyncio.gather(hammer("a.com"), hammer("b.com"))
    elapsed = time.monotonic() - start

    # ~ (10-1)/50 = 0.18s each, in parallel; comfortably under the same-host 0.38s.
    assert elapsed < 0.34


async def test_rate_limiter_zero_rate_never_blocks() -> None:
    limiter = HostRateLimiter(0.0)
    start = time.monotonic()
    for _ in range(100):
        await limiter.acquire("trusted.com")
    assert time.monotonic() - start < 0.1


def test_seen_set_collapses_templates() -> None:
    seen = SeenSet()
    # Two URLs that differ only in a numeric id collapse to one candidate key.
    k1 = ("cand", *candidate_key("https://trusted.com/u/1/go?next=/a", "next"))
    k2 = ("cand", *candidate_key("https://trusted.com/u/2/go?next=/b", "next"))
    assert url_template("https://trusted.com/u/1/go?next=/a") == url_template(
        "https://trusted.com/u/2/go?next=/b"
    )
    assert seen.first_time(k1) is True
    assert seen.first_time(k2) is False  # same template+param => already seen


def test_seen_set_is_idempotent() -> None:
    seen = SeenSet()
    assert seen.first_time(("url", "https://trusted.com/x")) is True
    assert seen.first_time(("url", "https://trusted.com/x")) is False
    assert seen.first_time(("url", "https://trusted.com/x")) is False
    assert seen.seen(("url", "https://trusted.com/x")) is True
    assert len(seen) == 1


def test_seen_set_distinct_namespaces_do_not_collide() -> None:
    seen = SeenSet()
    # The scope stage (url keys) and filter stage (cand keys) share one set but
    # never collide, even for the same string payload.
    assert seen.first_time(("url", "trusted.com/x")) is True
    assert seen.first_time(("cand", "trusted.com/x", "next")) is True
    assert len(seen) == 2
