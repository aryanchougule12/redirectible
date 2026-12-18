"""Curated, evidence-graded research catalogue for open-redirect testing.

This module is a version-controlled source index, not a live web scraper. Each
record links to a source actually reviewed during research; dates are recorded
only when the source states them. Research-only techniques are deliberately
separate from executable payload packs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date
from typing import Literal
from urllib.parse import urlsplit

from ..mutators.grammar import EXPERIMENTAL_MUTATORS, registered_mutators

ResearchKind = Literal[
    "research_paper",
    "vendor_advisory",
    "security_advisory",
    "researcher_writeup",
    "bug_bounty_aggregator",
    "penetration_test_sample",
    "standard",
    "testing_guide",
    "security_article",
]
EvidenceGrade = Literal[
    "primary_advisory",
    "researcher_original",
    "standards_body",
    "testing_guidance",
    "technical_research",
    "aggregated_summary",
    "sample_report",
]
TechniqueState = Literal[
    "implemented_stable",
    "implemented_experimental",
    "research_only",
    "safe_control",
]


@dataclass(frozen=True)
class ResearchSource:
    """One checked public source, with provenance quality made explicit."""

    id: str
    title: str
    publisher: str
    kind: ResearchKind
    evidence_grade: EvidenceGrade
    url: str
    published_date: str | None
    cve_ids: tuple[str, ...]
    tags: tuple[str, ...]
    summary: str
    caveat: str = ""


@dataclass(frozen=True)
class ResearchTechnique:
    """A research-derived test idea and its current implementation status."""

    id: str
    title: str
    summary: str
    state: TechniqueState
    source_ids: tuple[str, ...]
    mutator: str | None
    required_validation: str


RESEARCH_CATALOGUE_VERSION = "1.0.0"

RESEARCH_SOURCES: tuple[ResearchSource, ...] = (
    ResearchSource(
        id="parsers-of-babel",
        title="Parsers of Babel: URL parser differentials",
        publisher="Michael Blunt",
        kind="research_paper",
        evidence_grade="technical_research",
        url="https://mblunt.dev/papers/parsers-of-babel.pdf",
        published_date=None,
        cve_ids=(),
        tags=("url-parsers", "parser-differential", "browser-parsing", "open-redirect"),
        summary=(
            "Comparative study of URL parser behavior across language ecosystems; "
            "useful for identifying validation-versus-browser interpretation gaps."
        ),
        caveat="The catalogue does not describe this work as peer-reviewed.",
    ),
    ResearchSource(
        id="owasp-wstg-server-redirect",
        title="OWASP Web Security Testing Guide: Server-side URL Redirect",
        publisher="OWASP Foundation",
        kind="testing_guide",
        evidence_grade="testing_guidance",
        url="https://wstg.owasp.org/latest/11-Injection/21-Server-side_URL_Redirect/",
        published_date=None,
        cve_ids=(),
        tags=("location", "refresh", "meta-refresh", "path", "headers", "oauth", "saml"),
        summary=(
            "Testing guidance for server-side redirect sinks, redirect parameters, "
            "headers, and authentication-related redirect flows."
        ),
    ),
    ResearchSource(
        id="owasp-wstg-client-redirect",
        title="OWASP Web Security Testing Guide: Client-side URL Redirect",
        publisher="OWASP Foundation",
        kind="testing_guide",
        evidence_grade="testing_guidance",
        url="https://wstg.owasp.org/latest/15-Client-side/04-Client-side_URL_Redirect/",
        published_date=None,
        cve_ids=(),
        tags=("javascript", "dom-redirect", "client-side"),
        summary="Testing guidance for client-side redirects and DOM-based navigation sinks.",
    ),
    ResearchSource(
        id="owasp-redirect-cheat-sheet",
        title="Unvalidated Redirects and Forwards Cheat Sheet",
        publisher="OWASP Foundation",
        kind="testing_guide",
        evidence_grade="testing_guidance",
        url=(
            "https://cheatsheetseries.owasp.org/cheatsheets/"
            "Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"
        ),
        published_date=None,
        cve_ids=(),
        tags=("allowlist", "redirect-validation", "remediation"),
        summary=(
            "Defensive guidance for avoiding unvalidated redirects, including "
            "mapping identifiers to approved destinations."
        ),
    ),
    ResearchSource(
        id="rfc-9700",
        title="RFC 9700: Best Current Practice for OAuth 2.0 Security",
        publisher="IETF",
        kind="standard",
        evidence_grade="standards_body",
        url="https://www.rfc-editor.org/rfc/rfc9700.html",
        published_date=None,
        cve_ids=(),
        tags=("oauth", "redirect-uri", "exact-match", "security-best-practice"),
        summary=(
            "OAuth security best practice, including strict redirect URI matching "
            "and the limited localhost exception."
        ),
    ),
    ResearchSource(
        id="jenkins-advisory-cve-2026-53437",
        title="Jenkins Security Advisory 2026-06-10",
        publisher="Jenkins Project",
        kind="vendor_advisory",
        evidence_grade="primary_advisory",
        url="https://www.jenkins.io/security/advisory/2026-06-10/",
        published_date="2026-06-10",
        cve_ids=("CVE-2026-53437",),
        tags=("tab", "newline", "relative-path", "browser-preprocessing"),
        summary=(
            "Official advisory for an open redirect in the Jenkins login flow "
            "caused by tab/newline handling."
        ),
    ),
    ResearchSource(
        id="jenkins-researcher-cve-2026-53437",
        title="Open Redirect in Jenkins Core Login Flow",
        publisher="Michael Blunt",
        kind="researcher_writeup",
        evidence_grade="researcher_original",
        url="https://mblunt.org/writeups/cve-2026-53437/",
        published_date="2026-06-10",
        cve_ids=("CVE-2026-53437",),
        tags=("tab", "newline", "relative-path", "location-header"),
        summary=(
            "Researcher writeup explains the raw-prefix validation check and "
            "browser-side tab/newline normalization that causes the redirect."
        ),
    ),
    ResearchSource(
        id="ctfd-researcher-cve-2026-78145",
        title="Open Redirect in CTFd Login and Registration Flow",
        publisher="Michael Blunt",
        kind="researcher_writeup",
        evidence_grade="researcher_original",
        url="https://mblunt.dev/writeups/ctfd-open-redirect/",
        published_date="2026-05-13",
        cve_ids=("CVE-2026-78145",),
        tags=("tab", "urlsplit", "urljoin", "login-flow", "relative-path"),
        summary=(
            "Researcher writeup documents a tab-containing next value that Python "
            "validated as same-origin while a browser navigated to another host."
        ),
    ),
    ResearchSource(
        id="ctfd-ghsa-cve-2026-78145",
        title="CTFd open redirect in _is_safe_url",
        publisher="GitHub Advisory Database (unreviewed; CNA: VulDB)",
        kind="security_advisory",
        evidence_grade="aggregated_summary",
        url="https://github.com/advisories/GHSA-9x8r-fvqr-38vh",
        published_date="2026-08-24",
        cve_ids=("CVE-2026-78145",),
        tags=("ctfd", "next", "relative-path", "open-redirect"),
        summary=(
            "Unreviewed GitHub advisory record for the CTFd _is_safe_url open redirect; "
            "the related original researcher writeup is indexed separately."
        ),
        caveat=(
            "The advisory is explicitly marked unreviewed and lists VulDB as CNA. "
            "Treat this record as secondary metadata, not a vendor-reviewed advisory."
        ),
    ),
    ResearchSource(
        id="webob-cve-2026-44889",
        title="WebOb Location header normalization open redirect",
        publisher="GitHub Advisory Database / Pylons Project",
        kind="security_advisory",
        evidence_grade="primary_advisory",
        url="https://github.com/advisories/GHSA-fh3h-vg37-cc95",
        published_date="2026-06-02",
        cve_ids=("CVE-2026-44889",),
        tags=("location-header", "urljoin", "tab", "carriage-return", "newline"),
        summary=(
            "Advisory for a WebOb redirect normalization regression involving "
            "Python URL parsing and control-character stripping."
        ),
    ),
    ResearchSource(
        id="webob-cve-2026-54770",
        title="WebOb Location header normalization via leading C0 controls",
        publisher="GitHub Advisory Database / Pylons Project",
        kind="security_advisory",
        evidence_grade="primary_advisory",
        url="https://github.com/advisories/GHSA-6hx8-3wjj-gr8g",
        published_date="2026-08-02",
        cve_ids=("CVE-2026-54770",),
        tags=("c0-controls", "leading-space", "urljoin", "location-header"),
        summary=(
            "Follow-up advisory shows that leading C0 controls and spaces can be "
            "trimmed by urljoin/urlsplit after earlier redirect guards run."
        ),
    ),
    ResearchSource(
        id="next-intl-cve-2026-40299",
        title="next-intl open redirect vulnerability",
        publisher="GitHub Advisory Database / next-intl",
        kind="security_advisory",
        evidence_grade="primary_advisory",
        url="https://github.com/advisories/GHSA-8f24-v5vv-gm5j",
        published_date="2026-04-10",
        cve_ids=("CVE-2026-40299",),
        tags=("relative-path", "whatwg-url", "middleware", "parser-differential"),
        summary=(
            "Advisory describes middleware path handling that could be resolved "
            "by the WHATWG URL parser to another host."
        ),
    ),
    ResearchSource(
        id="authlib-cve-2026-41479",
        title="Authlib unsupported response_type error open redirect",
        publisher="GitHub Advisory Database / Authlib",
        kind="security_advisory",
        evidence_grade="primary_advisory",
        url="https://github.com/advisories/GHSA-w8p2-r796-3vmq",
        published_date="2026-06-08",
        cve_ids=("CVE-2026-41479",),
        tags=("oauth", "redirect-uri", "error-path", "validation-order"),
        summary=(
            "Advisory identifies an authorization error path that used an "
            "attacker-supplied redirect_uri before client lookup and validation."
        ),
    ),
    ResearchSource(
        id="authlib-cve-2026-44681",
        title="Authlib OIDC implicit/hybrid authorization open redirect",
        publisher="GitHub Advisory Database / Authlib",
        kind="security_advisory",
        evidence_grade="primary_advisory",
        url="https://github.com/advisories/GHSA-r95x-qfjj-fjj2",
        published_date="2026-05-13",
        cve_ids=("CVE-2026-44681",),
        tags=("oidc", "oauth", "redirect-uri", "error-path", "validation-order"),
        summary=(
            "Advisory describes invalid-scope errors that carried an unvalidated "
            "redirect_uri into an HTTP 302 response."
        ),
    ),
    ResearchSource(
        id="keycloak-cve-2026-7504",
        title="Keycloak wildcard redirect URI validation open redirect",
        publisher="GitHub Advisory Database / Keycloak",
        kind="security_advisory",
        evidence_grade="primary_advisory",
        url="https://github.com/advisories/GHSA-rp95-xpg9-c2cq",
        published_date="2026-05-19",
        cve_ids=("CVE-2026-7504",),
        tags=("userinfo", "multiple-at", "java-uri", "wildcard-redirect-uri", "oauth"),
        summary=(
            "Advisory describes a Java URI user-info parsing discrepancy involving "
            "multiple at-signs and wildcard redirect URI configuration."
        ),
        caveat=(
            "The specific Java parser condition has not yet been reproduced in "
            "Redirectible's lab; no active mutator is promoted from this record."
        ),
    ),
    ResearchSource(
        id="pocket-id-cve-2026-28512",
        title="Pocket ID OAuth redirect URI validation open redirect",
        publisher="Pocket ID",
        kind="security_advisory",
        evidence_grade="primary_advisory",
        url="https://github.com/pocket-id/pocket-id/security/advisories/GHSA-9h33-g3ww-mqff",
        published_date="2026-03-07",
        cve_ids=("CVE-2026-28512",),
        tags=("oauth", "userinfo", "redirect-uri", "at-sign"),
        summary=(
            "Project advisory describes a user-info ambiguity bypass in OAuth "
            "redirect URI validation."
        ),
    ),
    ResearchSource(
        id="symfony-cve-2024-50345",
        title="Symfony browser-sanitized URL open redirect",
        publisher="GitHub Advisory Database / Symfony",
        kind="security_advisory",
        evidence_grade="primary_advisory",
        url="https://github.com/advisories/GHSA-mrqx-rp3w-jpjp",
        published_date="2024-11-06",
        cve_ids=("CVE-2024-50345",),
        tags=("browser-sanitization", "special-characters", "url-parser"),
        summary=(
            "Advisory describes different special-character handling between "
            "Symfony Request parsing and browser URL parsing."
        ),
    ),
    ResearchSource(
        id="express-cve-2024-29041",
        title="Express malformed URL open redirect",
        publisher="GitHub Advisory Database / Express",
        kind="security_advisory",
        evidence_grade="primary_advisory",
        url="https://github.com/advisories/GHSA-rv95-896h-c2vc",
        published_date="2024-03-25",
        cve_ids=("CVE-2024-29041",),
        tags=("malformed-url", "location-header", "allowlist", "normalization"),
        summary=(
            "Advisory documents how Location header encoding could create an "
            "unexpected interpretation in redirect allowlist checks."
        ),
    ),
    ResearchSource(
        id="spring-cve-2024-22243",
        title="Spring Web URL parser differential open redirect / SSRF",
        publisher="GitHub Advisory Database / Spring",
        kind="security_advisory",
        evidence_grade="primary_advisory",
        url="https://github.com/advisories/GHSA-ccgv-vj62-xf9h",
        published_date="2024-02-23",
        cve_ids=("CVE-2024-22243",),
        tags=("spring", "uri-components-builder", "parser-differential", "redirect-uri"),
        summary=(
            "Advisory describes a mismatch between UriComponentsBuilder and "
            "other URL parsers when validating user-provided URLs."
        ),
    ),
    ResearchSource(
        id="harbor-cve-2024-22244",
        title="Harbor OIDC redirect_url open redirect",
        publisher="GitHub Advisory Database / Harbor",
        kind="security_advisory",
        evidence_grade="primary_advisory",
        url="https://github.com/advisories/GHSA-5757-v49g-f6r7",
        published_date="2024-05-31",
        cve_ids=("CVE-2024-22244",),
        tags=("oidc", "redirect-url", "local-path", "authentication-flow"),
        summary=(
            "Advisory describes a user-controlled OIDC redirect_url that could "
            "send users to an external destination."
        ),
    ),
    ResearchSource(
        id="follow-redirects-cve-2023-26159",
        title="follow-redirects URL parsing open redirect",
        publisher="GitHub Advisory Database / follow-redirects",
        kind="security_advisory",
        evidence_grade="primary_advisory",
        url="https://github.com/advisories/GHSA-jchw-25xp-jwwc",
        published_date="2024-01-02",
        cve_ids=("CVE-2023-26159",),
        tags=("url-parser", "redirect-chain", "nodejs"),
        summary=(
            "Advisory describes a URL parser fallback that could misinterpret "
            "the host of a redirect target."
        ),
    ),
    ResearchSource(
        id="portswigger-url-validation-research",
        title="New URL validation bypass research and payload cheat sheet",
        publisher="PortSwigger Research",
        kind="security_article",
        evidence_grade="technical_research",
        url=(
            "https://portswigger.net/research/"
            "new-crazy-payloads-in-the-url-validation-bypass-cheat-sheet"
        ),
        published_date=None,
        cve_ids=(),
        tags=("userinfo", "spring", "url-parser", "validation-bypass"),
        summary=(
            "Research article discusses parser differences affecting URL validation, "
            "including user-info interpretation."
        ),
    ),
    ResearchSource(
        id="sonarsource-url-parsing-differentials",
        title="Security implications of URL parsing differentials",
        publisher="SonarSource",
        kind="security_article",
        evidence_grade="technical_research",
        url="https://www.sonarsource.com/blog/security-implications-of-url-parsing-differentials/",
        published_date=None,
        cve_ids=("CVE-2021-32786",),
        tags=("parser-differential", "openid-connect", "oauth", "redirect"),
        summary=(
            "Technical article explains how parser inconsistencies can affect "
            "redirect and OpenID Connect validation."
        ),
    ),
    ResearchSource(
        id="bugbounty-shopify-oauth-2015",
        title="Open redirection in OAuth: Shopify bug bounty report",
        publisher="bugbounty.wiki (HackerOne report summary)",
        kind="bug_bounty_aggregator",
        evidence_grade="aggregated_summary",
        url="https://bugbounty.wiki/r/shopify-open-redirection-in-oauth",
        published_date="2015-07-03",
        cve_ids=(),
        tags=("oauth", "invalid-scope", "redirect-uri", "error-path"),
        summary=(
            "Secondary summary of a HackerOne disclosure describing an OAuth "
            "invalid-scope error that still redirected to the supplied redirect_uri."
        ),
        caveat="The original HackerOne report is the authoritative record.",
    ),
    ResearchSource(
        id="bugbounty-ibb-rfc6749-2015",
        title="Open redirect in RFC 6749: Internet Bug Bounty report",
        publisher="bugbounty.wiki (HackerOne report summary)",
        kind="bug_bounty_aggregator",
        evidence_grade="aggregated_summary",
        url="https://bugbounty.wiki/r/ibb-open-redirect-in-rfc6749",
        published_date="2015-04-06",
        cve_ids=(),
        tags=("oauth", "invalid-scope", "redirect-uri", "error-path"),
        summary=(
            "Secondary summary of an Internet Bug Bounty disclosure about "
            "redirecting on authorization errors before requiring consent."
        ),
        caveat=(
            "The source describes the original as a discussion; validate "
            "applicability per provider."
        ),
    ),
    ResearchSource(
        id="bugbounty-oauth-chain-2026",
        title="$8,800 for a Redirect Nobody Validated: Stealing OAuth Tokens",
        publisher="bugbounty.wiki (Medium writeup summary)",
        kind="bug_bounty_aggregator",
        evidence_grade="aggregated_summary",
        url=(
            "https://bugbounty.wiki/r/"
            "writeups-8-800-for-a-redirect-nobody-validated-stealing-oauth-tokens-thr"
        ),
        published_date="2026-10-12",
        cve_ids=(),
        tags=("oauth", "same-domain-redirect", "implicit-flow", "token-fragment"),
        summary=(
            "Secondary summary of an OAuth chain where domain-level redirect URI "
            "validation and a same-domain open redirect exposed a token fragment."
        ),
        caveat=(
            "The original Medium writeup belongs to its author; this catalogue "
            "links rather than copies it."
        ),
    ),
    ResearchSource(
        id="bugbounty-respondly-oauth-2014",
        title="Respondly OAuth open redirect bug bounty report",
        publisher="bugbounty.wiki (HackerOne report summary)",
        kind="bug_bounty_aggregator",
        evidence_grade="aggregated_summary",
        url="https://bugbounty.wiki/r/respondly-oauth-open-redirect",
        published_date="2014-04-22",
        cve_ids=(),
        tags=("oauth", "redirect-uri", "token-leakage"),
        summary=(
            "Secondary summary of an OAuth redirect disclosure involving a "
            "trusted service redirecting to an attacker-controlled destination."
        ),
        caveat="Original HackerOne disclosure should be consulted before relying on exact details.",
    ),
    ResearchSource(
        id="ox-sample-pentest-report-2026",
        title="OX Security Sample Penetration Test Report",
        publisher="OX Security",
        kind="penetration_test_sample",
        evidence_grade="sample_report",
        url=(
            "https://www.ox.security/wp-content/uploads/2024/12/"
            "SAMPLE_Penetration_Test_Report.pdf"
        ),
        published_date=None,
        cve_ids=(),
        tags=("penetration-test", "open-redirect", "api", "remediation"),
        summary=(
            "Public sample penetration-test report includes an open-redirect finding "
            "and demonstrates report structure, impact analysis and remediation."
        ),
        caveat=(
            "The PDF carries confidentiality markings. Only public source metadata "
            "is indexed here; no target details, proof-of-concept text or report "
            "passages are copied into Redirectible."
        ),
    ),
)

RESEARCH_TECHNIQUES: tuple[ResearchTechnique, ...] = (
    ResearchTechnique(
        id="relative-control-stripping",
        title="Relative URL control-character stripping",
        summary=(
            "Raw tab/newline characters in relative redirect values can be handled "
            "differently by the server-side guard and browser URL parser."
        ),
        state="implemented_experimental",
        source_ids=(
            "parsers-of-babel",
            "jenkins-advisory-cve-2026-53437",
            "jenkins-researcher-cve-2026-53437",
            "ctfd-researcher-cve-2026-78145",
            "ctfd-ghsa-cve-2026-78145",
        ),
        mutator="whatwg_relative_authority_strip",
        required_validation=(
            "Reproduce request decoding, raw Location response, and actual browser "
            "navigation in an authorized lab; a local parser result alone is insufficient."
        ),
    ),
    ResearchTechnique(
        id="absolute-url-control-stripping",
        title="Absolute URL tab/newline preprocessing",
        summary=(
            "Absolute URL authority strings containing tab, LF or CR may be "
            "normalized by browsers before navigation."
        ),
        state="implemented_experimental",
        source_ids=("parsers-of-babel", "webob-cve-2026-44889"),
        mutator="whatwg_ascii_control_strip",
        required_validation=(
            "Verify whether the target's framework preserves decoded control bytes "
            "through validation and Location construction, then use a real browser."
        ),
    ),
    ResearchTechnique(
        id="leading-c0-space-normalization",
        title="Leading C0 control and space normalization",
        summary=(
            "A redirect guard can inspect a leading space/control character before "
            "urljoin/urlsplit trims it and turns the remaining value into an authority."
        ),
        state="research_only",
        source_ids=("webob-cve-2026-54770",),
        mutator=None,
        required_validation=(
            "Add a dedicated WebOb-compatible lab fixture and test raw C0/space input "
            "through the actual header-normalization path before adding a mutator."
        ),
    ),
    ResearchTechnique(
        id="multi-at-userinfo-parser-differential",
        title="Multiple at-sign user-info parser differential",
        summary=(
            "A Java URI parser can handle malformed multi-at user-info differently "
            "from browser parsing, affecting wildcard redirect URI validation."
        ),
        state="research_only",
        source_ids=("keycloak-cve-2026-7504", "portswigger-url-validation-research"),
        mutator=None,
        required_validation=(
            "Reproduce the specific Java URI and Keycloak wildcard-check behavior in "
            "a controlled fixture; do not promote generic multi-at strings by assumption."
        ),
    ),
    ResearchTechnique(
        id="oauth-error-branch-validation-order",
        title="OAuth/OIDC error-path redirect URI validation order",
        summary=(
            "Unsupported response types or invalid scopes can reach an error response "
            "that redirects to redirect_uri before client or redirect URI validation."
        ),
        state="research_only",
        source_ids=(
            "authlib-cve-2026-41479",
            "authlib-cve-2026-44681",
            "bugbounty-shopify-oauth-2015",
            "bugbounty-ibb-rfc6749-2015",
        ),
        mutator=None,
        required_validation=(
            "Add explicit valid-client, invalid-client, unsupported-response_type and "
            "invalid-scope cases; assert unregistered redirect URIs never appear in Location."
        ),
    ),
    ResearchTechnique(
        id="same-domain-open-redirect-oauth-chain",
        title="Same-domain open redirect chained into OAuth",
        summary=(
            "A domain-level OAuth redirect URI rule can be insufficient when a path "
            "on the approved domain itself redirects to an untrusted host."
        ),
        state="research_only",
        source_ids=("bugbounty-oauth-chain-2026", "rfc-9700"),
        mutator=None,
        required_validation=(
            "Test a multi-hop chain with the exact OAuth client registration model; "
            "distinguish URL-fragment token exposure from query parameters and codes."
        ),
    ),
    ResearchTechnique(
        id="strict-oauth-redirect-uri-matching",
        title="Exact registered OAuth redirect URI matching",
        summary=(
            "A defensive control: compare the full registered redirect URI rather "
            "than a host substring, broad wildcard or caller-controlled prefix."
        ),
        state="safe_control",
        source_ids=("rfc-9700", "pocket-id-cve-2026-28512"),
        mutator=None,
        required_validation=(
            "Keep a positive exact-match case and negative scheme, host, port, path, "
            "userinfo and wildcard edge cases."
        ),
    ),
    ResearchTechnique(
        id="malformed-location-header-normalization",
        title="Location header normalization differential",
        summary=(
            "Frameworks may normalize, encode or join a Location value after an "
            "application allowlist has already examined a different representation."
        ),
        state="research_only",
        source_ids=(
            "webob-cve-2026-44889",
            "webob-cve-2026-54770",
            "express-cve-2024-29041",
        ),
        mutator=None,
        required_validation=(
            "Model the framework's precise response-header normalization, then "
            "assert the final emitted Location and browser destination."
        ),
    ),
)


def validate_research_catalogue() -> None:
    """Raise ValueError when records, source links or technique evidence drift."""
    source_ids = [source.id for source in RESEARCH_SOURCES]
    if len(source_ids) != len(set(source_ids)):
        raise ValueError("duplicate research source id")

    known_sources = set(source_ids)
    known_mutators = set(registered_mutators())
    experimental_mutators = set(EXPERIMENTAL_MUTATORS)

    valid_kinds = {
        "research_paper",
        "vendor_advisory",
        "security_advisory",
        "researcher_writeup",
        "bug_bounty_aggregator",
        "penetration_test_sample",
        "standard",
        "testing_guide",
        "security_article",
    }
    valid_grades = {
        "primary_advisory",
        "researcher_original",
        "standards_body",
        "testing_guidance",
        "technical_research",
        "aggregated_summary",
        "sample_report",
    }
    for source in RESEARCH_SOURCES:
        parts = urlsplit(source.url)
        if parts.scheme != "https" or not parts.netloc:
            raise ValueError(f"research source {source.id} must use an HTTPS URL")
        if source.kind not in valid_kinds or source.evidence_grade not in valid_grades:
            raise ValueError(f"research source {source.id} has an unknown kind or evidence grade")
        if (
            not source.title.strip()
            or not source.publisher.strip()
            or not source.summary.strip()
        ):
            raise ValueError(f"research source {source.id} is missing descriptive metadata")
        if source.published_date is not None:
            try:
                date.fromisoformat(source.published_date)
            except ValueError as exc:
                raise ValueError(
                    f"research source {source.id} has an invalid publication date"
                ) from exc
        if len(source.cve_ids) != len(set(source.cve_ids)):
            raise ValueError(f"research source {source.id} has duplicate CVE identifiers")
        if any(re.fullmatch(r"CVE-\d{4}-\d{4,}", cve) is None for cve in source.cve_ids):
            raise ValueError(f"research source {source.id} has an invalid CVE identifier")

    technique_ids = [technique.id for technique in RESEARCH_TECHNIQUES]
    if len(technique_ids) != len(set(technique_ids)):
        raise ValueError("duplicate research technique id")

    for technique in RESEARCH_TECHNIQUES:
        if not technique.source_ids or not set(technique.source_ids) <= known_sources:
            raise ValueError(f"research technique {technique.id} references an unknown source")
        if technique.mutator is not None and technique.mutator not in known_mutators:
            raise ValueError(f"research technique {technique.id} references an unknown mutator")
        if technique.state == "implemented_experimental":
            if technique.mutator not in experimental_mutators:
                raise ValueError(
                    f"research technique {technique.id} must use an experimental mutator"
                )
        elif technique.state == "implemented_stable":
            if technique.mutator is None or technique.mutator not in known_mutators:
                raise ValueError(
                    f"stable research technique {technique.id} requires a registered mutator"
                )
            if technique.mutator in experimental_mutators:
                raise ValueError(
                    f"stable research technique {technique.id} cannot use an experimental mutator"
                )
        elif technique.state in {"research_only", "safe_control"}:
            if technique.mutator is not None:
                raise ValueError(
                    f"{technique.state} technique {technique.id} must not expose an active mutator"
                )
        else:
            raise ValueError(f"research technique {technique.id} has an unknown state")


def research_catalogue_document() -> dict[str, object]:
    """Return the validated source and technique catalogue as JSON-compatible data."""
    validate_research_catalogue()
    return {
        "schema_version": RESEARCH_CATALOGUE_VERSION,
        "sources": [
            {
                "id": source.id,
                "title": source.title,
                "publisher": source.publisher,
                "kind": source.kind,
                "evidence_grade": source.evidence_grade,
                "url": source.url,
                "published_date": source.published_date,
                "cve_ids": list(source.cve_ids),
                "tags": list(source.tags),
                "summary": source.summary,
                "caveat": source.caveat,
            }
            for source in RESEARCH_SOURCES
        ],
        "techniques": [
            {
                "id": technique.id,
                "title": technique.title,
                "summary": technique.summary,
                "state": technique.state,
                "source_ids": list(technique.source_ids),
                "mutator": technique.mutator,
                "required_validation": technique.required_validation,
            }
            for technique in RESEARCH_TECHNIQUES
        ],
    }
