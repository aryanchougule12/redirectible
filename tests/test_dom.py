"""Part 5 DOM-sink detector tests.

A DOM-based redirect reads its destination at runtime from an
attacker-influenceable source (``location.hash``, ``document.URL``…) with no URL
literal in the response, so a header/chain scan is blind to it. The detector
flags the gadget as a *browser-required candidate* -- honestly distinct from a
confirmed redirect -- and is kept out of :func:`extract_targets` so the L0-L4
ladder is unchanged. These tests pin that contract, plus an integration pass
over the lab's unlisted ``/recon/dom_hash`` fixture.
"""

from __future__ import annotations

import pytest

from redirectible.detect import ProbeResponse, Surface, extract_dom_sinks, extract_targets
from redirectible.engine.probe import AsgiFetcher
from redirectible.lab.app import create_app


def _html(body: str) -> ProbeResponse:
    return ProbeResponse(status_code=200, headers={}, text=body)


@pytest.mark.parametrize(
    "script, needle",
    [
        ("<script>location.href = location.hash.slice(1)</script>", "location.hash"),
        ("<script>location = location.search.substring(1)</script>", "location.search"),
        ("<script>window.location = document.URL.split('#')[1]</script>", "document.URL"),
        ("<script>location.assign(location.hash.slice(1))</script>", "location.hash"),
        ("<script>location.replace(document.referrer)</script>", "document.referrer"),
        ("<script>window.open(window.name)</script>", "window.name"),
    ],
)
def test_detects_dom_source_to_nav_sink(script: str, needle: str) -> None:
    found = extract_dom_sinks(_html(script))
    assert found, f"no DOM gadget found in {script!r}"
    assert all(t.surface is Surface.DOM for t in found)
    assert any(needle in t.target for t in found)


@pytest.mark.parametrize(
    "script",
    [
        # A string-literal navigation is a JS sink, not a DOM gadget.
        '<script>location.href = "/dashboard"</script>',
        '<script>location.assign("https://trusted.com/home")</script>',
        # A DOM source read into a variable but never navigated to is inert.
        "<script>var x = location.hash; render(x);</script>",
        # No script at all.
        "<p>nothing to see</p>",
    ],
)
def test_ignores_non_dom_navigations(script: str) -> None:
    assert extract_dom_sinks(_html(script)) == []


def test_empty_body_yields_nothing() -> None:
    assert extract_dom_sinks(ProbeResponse(status_code=302, headers={})) == []


def test_duplicate_gadgets_collapse() -> None:
    body = (
        "<script>location.href = location.hash.slice(1)</script>"
        "<script>location.href = location.hash.slice(1)</script>"
    )
    assert len(extract_dom_sinks(_html(body))) == 1


def test_dom_sink_is_not_a_standard_target() -> None:
    # The ladder's static extractor must not treat a DOM gadget as a resolvable
    # redirect target: no URL literal is present, so it returns nothing and no
    # surface is DOM.
    body = "<script>location.href = location.hash.slice(1)</script>"
    targets = extract_targets(_html(body))
    assert targets == []
    assert all(t.surface is not Surface.DOM for t in targets)


async def test_detects_gadget_in_served_lab_fixture() -> None:
    # The unlisted recon fixture carries a real DOM-based redirect; the detector
    # finds it over the wire. It is not in the manifest, so it never counts
    # toward recall -- it is a browser-required candidate, not a confirmed bug.
    fetcher = AsgiFetcher(create_app(), "lab.test")
    resp = await fetcher.fetch("http://lab.test/recon/dom_hash")
    found = extract_dom_sinks(resp)
    assert found, "expected a DOM gadget in /recon/dom_hash"
    assert all(t.surface is Surface.DOM for t in found)
    sources = " ".join(t.target for t in found)
    assert "location.hash" in sources
    assert "document.URL" in sources
    # And the static ladder extractor stays blind to it (no URL literal).
    assert extract_targets(resp) == []
