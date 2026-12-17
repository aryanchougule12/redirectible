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


#: A curated, ordered, high-signal subset used by the opt-in active-fuzz mode to
#: *inject* redirect params into endpoints that never carried one in the wild.
#: This is deliberately much smaller than :data:`REDIRECT_PARAMS` (which stays
#: the match wordlist for params observed in URLs): synthesis multiplies by every
#: discovered endpoint, so the cost is bounded by keeping the set tight and
#: ordered. Auth-flavoured names (``redirect_uri``, ``RelayState``, ``returnTo``,
#: ``continue``) come first so the token-theft cases are injected and tested
#: before the generic ones.
SYNTH_PARAMS: tuple[str, ...] = (
    "redirect_uri",
    "RelayState",
    "returnTo",
    "continue",
    "next",
    "url",
    "redirect",
    "redirect_url",
    "return",
    "return_url",
    "dest",
    "destination",
    "goto",
    "target",
    "redir",
    "r",
    "u",
    "to",
    "callback",
    "forward",
    "out",
    "go",
    "link",
    "image_url",
)
