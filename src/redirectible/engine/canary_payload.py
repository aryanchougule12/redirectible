"""Nonce-carrying bypass shapes for the L4 out-of-band rung.

The ranked queue (Step 2) finds *a* bypass, but to prove a redirect out of band
the browser must land on the canary at a path that is exactly the probe's unique
nonce -- so the sink can correlate ``/_hits?nonce=`` with certainty. That needs a
bypass whose browser-resolved authority is the canary *and* whose path is
exactly ``/<nonce>``.

The scanner is black-box: it does not know which validator idiom an endpoint
uses, so it tries each shape below and keeps whichever the canary actually
observes. Each shape reaches ``<canary>/<nonce>`` while carrying the trusted
host in the place a different validator family inspects (prefix, substring,
authority with no ``//``/``://``). Idioms that can only be fooled by polluting
the authority itself (a ``urlparse().netloc`` suffix check) are covered by the
backslash-authority shape: the browser folds a backslash to a slash so authority is
the canary and the trusted suffix slides into the path, while ``urlparse`` keeps
it in the netloc. Its nonce therefore lands at ``/.<trusted>/<nonce>``, not a
clean ``/<nonce>``, so the sink does not key it and these cap at L2 -- still a
confirmed finding, just computed rather than independently observed.

Every shape is pinned by ``tests/test_engine.py`` against the live lab + canary.
"""

from __future__ import annotations

#: Each shape resolves (browser-truth) to ``<scheme or base>://<canary>/<nonce>``
#: while fooling a different validator family.
_SHAPES: tuple[str, ...] = (
    "{scheme}://{trusted}@{canary}/{nonce}",  # userinfo: fools prefix/regex/decode
    "{scheme}://{canary}/{nonce}#{trusted}",  # substring: trusted host in fragment
    "{scheme}:/{canary}/{nonce}",  # single slash: fools a "//" denylist
    "//{canary}/{nonce}",  # protocol-relative: fools a "://" denylist
    "{scheme}:\\{canary}/{nonce}",  # backslash: fools a "//" and "://" denylist
    "{scheme}://{canary}\\.{trusted}/{nonce}",  # backslash-authority: fools netloc/host suffix
)


def nonce_payloads(
    canary_host: str,
    nonce: str,
    trusted_host: str,
    trusted_scheme: str = "https",
) -> list[str]:
    """Every nonce-carrying bypass shape, for the scanner to try in turn."""
    return [
        shape.format(
            scheme=trusted_scheme,
            trusted=trusted_host,
            canary=canary_host,
            nonce=nonce,
        )
        for shape in _SHAPES
    ]
