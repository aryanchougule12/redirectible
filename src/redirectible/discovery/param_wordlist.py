"""Curated redirect-parameter intelligence, grouped by application context.

The groups classify observed query keys. They do not automatically inject
parameters: active synthesis remains separately opt-in and deliberately small.
Parameter names are matched case-insensitively, while original spellings are
retained for request construction and evidence.
"""

from __future__ import annotations

from collections.abc import Iterable

# Context families are ordered from more security-specific to generic navigation.
# Aliases may belong to more than one family. parameter_family returns the first
# match; parameter_families returns every matching group.
PARAMETER_GROUPS: dict[str, tuple[str, ...]] = {
    "oauth_oidc": (
        "redirect_uri", "redirectUri", "redirecturi",
        "redirect_url", "redirectUrl", "redirecturl",
        "callback_uri", "callbackUri", "callback_url", "callbackUrl", "callbackurl",
        "post_logout_redirect_uri", "postLogoutRedirectUri",
        "logout_redirect_uri", "logoutRedirectUri",
    ),
    "saml_sso": (
        "RelayState", "relay_state", "relayState", "wreply", "whr",
        "service", "SAMLRequest",
    ),
    "logout": (
        "logout_uri", "logoutUri", "logout_url", "logoutUrl", "logouturl",
        "logout_redirect", "logoutRedirect", "after_logout", "afterLogout",
        "logged_out_url", "loggedOutUrl",
        "post_logout_redirect_uri", "postLogoutRedirectUri",
    ),
    "framework_navigation": (
        "next", "next_url", "nextUrl", "return", "return_to", "returnTo",
        "return_url", "returnUrl", "ReturnUrl", "return_uri",
        "redirect_to", "redirectTo", "continue", "continue_to", "continueTo",
        "continue_url", "continueUrl", "back", "back_to", "backTo",
        "back_url", "backUrl", "after_login", "afterLogin",
        "redirect_after_login", "redirectAfterLogin",
    ),
    "api_callback": (
        "callback", "cb", "callback_url", "callbackUrl", "callback_uri",
        "endpoint_url", "endpointUrl", "service_url", "serviceUrl",
        "target_uri", "targetUri", "return_uri", "returnUri",
        "response_url", "responseUrl",
    ),
    "generic_navigation": (
        "url", "redirect", "redirectUrl", "redirect_url", "redirect_target",
        "redirectTarget", "r", "u", "dest", "dest_url", "destUrl",
        "destination", "destination_url", "destinationUrl", "goto",
        "goto_url", "gotoUrl", "go", "forward", "forward_to", "forwardTo",
        "forward_url", "forwardUrl", "target", "target_url", "targetUrl",
        "to", "link", "out", "out_url", "outUrl", "view", "path", "uri",
        "success_url", "successUrl", "cancel_url", "cancelUrl", "error_url",
        "errorUrl", "failure_url", "failureUrl", "default_url", "defaultUrl",
        "rurl", "redir", "redirect_uri", "redirectUri", "RelayState",
        "wreply", "SAMLRequest", "state", "image_url", "imageUrl",
    ),
}


def _unique_casefold(values: Iterable[str]) -> tuple[str, ...]:
    """Stable case-insensitive de-duplication preserving first spelling."""
    output: list[str] = []
    seen: set[str] = set()
    for value in values:
        key = value.casefold()
        if key not in seen:
            output.append(value)
            seen.add(key)
    return tuple(output)


# The flattened tuple remains the compatibility surface imported by the filter.
REDIRECT_PARAMS: tuple[str, ...] = _unique_casefold(
    name for group in PARAMETER_GROUPS.values() for name in group
)


def parameter_families(name: str | None) -> tuple[str, ...]:
    """Return all catalogue families that recognize a parameter name."""
    if not name:
        return ()
    key = name.casefold()
    return tuple(
        family
        for family, names in PARAMETER_GROUPS.items()
        if key in {candidate.casefold() for candidate in names}
    )


def parameter_family(name: str | None) -> str:
    """Return the highest-specificity family, or unknown for unclassified names."""
    families = parameter_families(name)
    return families[0] if families else "unknown"


# These families influence queue ordering only. Severity classification remains
# governed by the separate evidence/impact layer.
HIGH_PRIORITY_PARAMETER_FAMILIES = frozenset({"oauth_oidc", "saml_sso"})


# Keep synthesis intentionally small: its count multiplies by endpoint count.
# Expanding observed-name recognition above does not expand active injection.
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
