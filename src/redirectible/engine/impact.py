"""Impact classification: what a confirmed redirect actually enables.

A bare off-site redirect and an OAuth ``redirect_uri`` bypass are the same bug
class (CWE-601) but worlds apart in consequence. This module turns a
:class:`~redirectible.engine.finding.Finding` into a concrete impact statement
-- and, crucially, marks each one ``proven`` only when the scan *independently
established* it, never when it is inferred from the flow's shape alone.

The strongest, fully provable impact is credential exfiltration. The canary
sink records the full query string of every hit, so when that log shows a
secret-bearing parameter -- an OAuth ``code``, an ``access_token``/``id_token``,
a SAML assertion, a session ticket -- arriving at the attacker host, the token
theft is *observed*, not asserted: a real server appended the credential to the
attacker-controlled redirect target and the browser delivered it out of band.

When the redirect only lands off-site at a parameter that *looks* like an auth
return (``redirect_uri``, ``state``, ``RelayState``...) but no credential was
seen in the canary log, the token-theft risk is reported ``proven=False``: the
flow shape warrants raising it, the scan did not prove it, and the PoC says so
("manual verification required"). This is the honest line between the two.
"""

from __future__ import annotations

from enum import StrEnum
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, urlsplit

from pydantic import BaseModel

from .verify import Tier

if TYPE_CHECKING:  # pragma: no cover - typing only, no runtime import cycle
    from .finding import Finding

#: Parameters where an open redirect is not merely a nuisance: the redirect
#: target carries, or is returned to alongside, a credential or token, so
#: sending a user off-site there can leak it (OAuth/SSO/SAML return flows). Lives
#: here (the impact layer); ``finding`` re-exports it for backward compatibility.
AUTH_PARAMS: frozenset[str] = frozenset(
    {"redirect_uri", "redirecturi", "relaystate", "return", "returnurl", "callback", "state"}
)

#: Query keys whose value is an OAuth/OIDC bearer credential: if one of these
#: reaches the attacker host, the authorization code or token itself is stolen.
OAUTH_CODE_KEYS: frozenset[str] = frozenset({"code", "access_token", "id_token"})

#: The broader set of secret-bearing query keys. Seeing any of these in the
#: canary's hit log is proof a credential crossed to the attacker origin.
CREDENTIAL_QUERY_KEYS: frozenset[str] = OAUTH_CODE_KEYS | frozenset(
    {"token", "samlresponse", "assertion", "ticket", "jwt", "session", "sessionid", "sid"}
)

#: ``redirect_uri``-family parameters: an open redirect here is specifically an
#: OAuth/OIDC authorization-code (or implicit-token) theft primitive.
OAUTH_REDIRECT_PARAMS: frozenset[str] = frozenset(
    {"redirect_uri", "redirecturi", "redirect_url", "redirecturl", "callback", "callback_url"}
)

#: Query keys that mark a URL as an OAuth/OIDC authorization request. A
#: ``redirect_uri`` plus any of these is an authorize endpoint, where a redirect
#: bypass steals the code/token the server is about to mint.
OAUTH_FLOW_MARKERS: frozenset[str] = frozenset(
    {"response_type", "client_id", "scope", "code_challenge", "nonce", "response_mode"}
)


class ImpactClass(StrEnum):
    """What a finding enables, most to least severe."""

    CLIENT_SIDE_EXEC = "client_side_exec"  # dangerous scheme -> JS runs
    OAUTH_CODE_THEFT = "oauth_code_theft"  # redirect_uri leaks an OAuth code/token
    TOKEN_EXFILTRATION = "token_exfiltration"  # some credential leaves via the redirect
    OFFSITE_PHISHING = "offsite_phishing"  # attacker-chosen destination only


class Impact(BaseModel):
    """The concrete consequence of a finding, and whether the scan proved it."""

    category: ImpactClass
    #: True only when the scan independently established this consequence (a
    #: canary-logged credential, a confirmed off-site landing, a JS sink). False
    #: means the flow shape warrants it but a live flow is needed to confirm.
    proven: bool
    cwe: str
    #: Leaked credential query keys the canary actually logged, if any.
    leaked_params: list[str] = []
    #: Whether the target URL looks like an OAuth/OIDC authorization request.
    oauth_flow: bool = False
    headline: str
    detail: str

    model_config = {"frozen": True}


CWE_OPEN_REDIRECT = "CWE-601"
CWE_XSS = "CWE-79"


def detect_oauth_flow(url: str) -> bool:
    """True when *url*'s query looks like an OAuth/OIDC authorization request.

    Requires a ``redirect_uri``-family parameter *and* at least one flow marker
    (``response_type``, ``client_id``, ``scope``, ...), so a bare ``?callback=``
    link is not mistaken for an authorize endpoint.
    """
    keys = {k.lower() for k in parse_qs(urlsplit(url).query, keep_blank_values=True)}
    return bool(keys & OAUTH_REDIRECT_PARAMS) and bool(keys & OAUTH_FLOW_MARKERS)


def credentials_in_query(query: str) -> list[str]:
    """Credential-bearing keys present in a raw query string, in a stable order.

    Run against the canary sink's recorded hit query: any key returned is a
    secret the attacker host actually received.
    """
    values = parse_qs(query, keep_blank_values=False)
    present = {
        key.lower()
        for key, items in values.items()
        if any(value.strip() for value in items)
    }
    return [k for k in sorted(CREDENTIAL_QUERY_KEYS) if k in present]


def _param_is_oauth_redirect(param: str | None) -> bool:
    return param is not None and param.strip().lower() in OAUTH_REDIRECT_PARAMS


def _param_is_auth(param: str | None) -> bool:
    return param is not None and param.strip().lower() in AUTH_PARAMS


def classify_impact(finding: Finding) -> Impact:
    """Derive the concrete impact of *finding*, honest about what was proven."""
    oauth_flow = detect_oauth_flow(finding.target)

    # 1. Dangerous scheme reaching a client-side sink: code execution.
    if finding.dangerous:
        return Impact(
            category=ImpactClass.CLIENT_SIDE_EXEC,
            proven=finding.confirmed,
            cwe=CWE_XSS,
            oauth_flow=oauth_flow,
            headline="Client-side code execution",
            detail=(
                "A dangerous-scheme payload reaches a client-side sink, so the "
                "browser executes attacker-controlled script."
            ),
        )

    # 2. A credential is proven only when the exact nonce was independently
    #    observed at the exact canary path, and the finding is marked L4.
    hit = finding.canary_hit
    valid_canary_evidence = (
        finding.confidence_tier >= Tier.L4_OOB_PROVEN
        and finding.canary_seen
        and bool(finding.canary_nonce)
        and hit is not None
        and hit.get("nonce") == finding.canary_nonce
        and hit.get("path") == f"/{finding.canary_nonce}"
    )
    leaked = (
        credentials_in_query(str(hit.get("query", "")))
        if valid_canary_evidence and hit is not None
        else []
    )
    if leaked:
        keys = ", ".join(f"`{k}`" for k in leaked)
        proof = (
            f"The canary sink logged {keys} arriving at the attacker host "
            f"(nonce `{finding.canary_nonce}`) -- the credential was delivered "
            "out of band, not inferred."
        )
        if OAUTH_CODE_KEYS & set(leaked):
            return Impact(
                category=ImpactClass.OAUTH_CODE_THEFT,
                proven=True,
                cwe=CWE_OPEN_REDIRECT,
                leaked_params=leaked,
                oauth_flow=oauth_flow,
                headline="OAuth authorization code / token theft (proven)",
                detail=proof,
            )
        return Impact(
            category=ImpactClass.TOKEN_EXFILTRATION,
            proven=True,
            cwe=CWE_OPEN_REDIRECT,
            leaked_params=leaked,
            oauth_flow=oauth_flow,
            headline="Credential exfiltration (proven)",
            detail=proof,
        )

    # 3. Off-site at an auth-return parameter, but no credential observed:
    #    warranted by the flow shape, not proven.
    if oauth_flow or _param_is_oauth_redirect(finding.param):
        return Impact(
            category=ImpactClass.OAUTH_CODE_THEFT,
            proven=False,
            cwe=CWE_OPEN_REDIRECT,
            oauth_flow=oauth_flow,
            headline="OAuth code / token theft (manual verification required)",
            detail=(
                "The redirect lands off-site at an OAuth/OIDC return parameter. A "
                "live authorization flow would append the code or token to the "
                "attacker-controlled destination; the scan did not observe one, so "
                "confirm against a real flow."
            ),
        )
    if _param_is_auth(finding.param):
        return Impact(
            category=ImpactClass.TOKEN_EXFILTRATION,
            proven=False,
            cwe=CWE_OPEN_REDIRECT,
            oauth_flow=oauth_flow,
            headline="Token / session leak (manual verification required)",
            detail=(
                "The redirect lands off-site at an SSO/return parameter that can "
                "carry a session token or SAML assertion. No credential was seen "
                "in the scan; confirm against a real flow."
            ),
        )

    # 4. A plain attacker-chosen destination.
    return Impact(
        category=ImpactClass.OFFSITE_PHISHING,
        proven=finding.confirmed,
        cwe=CWE_OPEN_REDIRECT,
        oauth_flow=oauth_flow,
        headline="Off-site redirection (phishing)",
        detail=(
            "User input controls the redirect destination, sending victims to an "
            "attacker-chosen origin."
            if finding.confirmed
            else "Candidate: the parameter feeds the redirect sink; a browser is "
            "required to confirm the off-site landing."
        ),
    )
