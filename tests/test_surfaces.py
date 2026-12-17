"""Detection-surface extraction tests (Part 6).

``extract_targets`` reads a redirect target from every surface a response can
carry it on -- the ``Location``/``Refresh`` headers, an HTML meta-refresh, and
client-side JS navigation sinks. These pin that taxonomy, with particular
coverage of the broadened JS-sink set: a redirect is as real written
``document.location = "…"`` or ``self.location.href = "…"`` as the bare
``location.href`` form, since every window proxy points at the same location.
"""

from __future__ import annotations

import pytest

from redirectible.detect import ProbeResponse, Surface, extract_targets


def _resp(
    status: int = 200, headers: dict[str, str] | None = None, body: str = ""
) -> ProbeResponse:
    return ProbeResponse(status_code=status, headers=headers or {}, text=body)


def test_location_header_on_redirect_status() -> None:
    r = _resp(302, {"location": "https://evil.example/x"})
    out = extract_targets(r)
    assert out == [out[0]]
    assert out[0].surface is Surface.LOCATION
    assert out[0].target == "https://evil.example/x"


def test_location_header_ignored_without_redirect_status() -> None:
    assert extract_targets(_resp(200, {"location": "https://evil.example/x"})) == []


def test_refresh_header_and_meta_refresh() -> None:
    refresh = extract_targets(_resp(200, {"refresh": "0; url=https://evil.example/r"}))
    assert refresh and refresh[0].surface is Surface.REFRESH
    assert refresh[0].target == "https://evil.example/r"

    meta = extract_targets(
        _resp(body='<meta http-equiv="refresh" content="0; url=https://evil.example/m">')
    )
    assert meta and meta[0].surface is Surface.META_REFRESH
    assert meta[0].target == "https://evil.example/m"


@pytest.mark.parametrize(
    "script, target",
    [
        ('location.href = "https://evil.example/a"', "https://evil.example/a"),
        ('location = "https://evil.example/b"', None),  # bare `location =` is not a sink
        ('window.location = "https://evil.example/c"', "https://evil.example/c"),
        ('window.location.href = "https://evil.example/d"', "https://evil.example/d"),
        ('document.location = "https://evil.example/e"', "https://evil.example/e"),
        ('document.location.href = "https://evil.example/f"', "https://evil.example/f"),
        ('self.location = "https://evil.example/g"', "https://evil.example/g"),
        ('top.location = "https://evil.example/h"', "https://evil.example/h"),
        ('parent.location.href = "https://evil.example/i"', "https://evil.example/i"),
        ('location.assign("https://evil.example/j")', "https://evil.example/j"),
        ('document.location.replace("https://evil.example/k")', "https://evil.example/k"),
        ('window.open("https://evil.example/l")', "https://evil.example/l"),
        ('self.open("https://evil.example/m")', "https://evil.example/m"),
    ],
)
def test_js_navigation_sinks(script: str, target: str | None) -> None:
    found = extract_targets(_resp(body=f"<script>{script}</script>"))
    out = [t for t in found if t.surface is Surface.JS]
    if target is None:
        assert out == [], f"{script!r} should not be a JS sink"
    else:
        assert any(t.target == target for t in out), f"{script!r} -> {target!r} not detected"


def test_variable_named_location_is_not_a_sink() -> None:
    # A local/var `location` assignment is not a navigation: no window proxy and
    # no `.href`, so it must not be mistaken for a redirect sink.
    body = '<script>var location = "https://evil.example/not-a-redirect"; use(location);</script>'
    assert [t for t in extract_targets(_resp(body=body)) if t.surface is Surface.JS] == []


def test_same_target_on_two_surfaces_is_kept_once_per_surface() -> None:
    r = _resp(
        302,
        {"location": "https://evil.example/x"},
        body='<script>location.href = "https://evil.example/x"</script>',
    )
    out = extract_targets(r)
    surfaces = {t.surface for t in out}
    assert Surface.LOCATION in surfaces and Surface.JS in surfaces
    # One per (target, surface) pair -- no duplicate within a surface.
    assert len(out) == len({(t.target, t.surface) for t in out})
