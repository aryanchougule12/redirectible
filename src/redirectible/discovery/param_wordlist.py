"""Curated wordlist of parameters that commonly carry a redirect target.

Drawn from real open-redirect reports and SSO/return flows. Order is not
significant -- discovery deduplicates and ranks -- but the list is kept stable
so test expectations and benchmark numbers stay explainable.
"""

from __future__ import annotations

#: Parameter names worth probing on any endpoint, even when absent from the URL.
REDIRECT_PARAMS: tuple[str, ...] = (
    "next",
    "url",
    "redirect",
    "redirect_uri",
    "redirectUrl",
    "return",
    "returnTo",
    "returnUrl",
    "ReturnUrl",
    "r",
    "u",
    "dest",
    "destination",
    "continue",
    "goto",
    "go",
    "redir",
    "rurl",
    "forward",
    "target",
    "to",
    "link",
    "out",
    "view",
    "callback",
    "cb",
    "path",
    "success_url",
    "cancel_url",
    "image_url",
    "RelayState",
    "wreply",
    "service",
    "SAMLRequest",
    "state",
)
