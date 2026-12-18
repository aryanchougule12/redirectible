"""Versioned, evidence-linked payload packs over the compositional mutator registry.

Packs describe why a technique exists, its research provenance, its intended
verification rung, and the regression test that pins its current behavior.
Selecting a pack generates values only; callers still own scope, authorization,
rate limiting, and verification before any network request is made.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from .grammar import MutationContext, generate, registered_mutators

PackStatus = Literal["stable", "experimental"]


@dataclass(frozen=True)
class PayloadTechnique:
    """Metadata for one compositional mutator."""

    id: str
    mutator: str
    family: str
    summary: str
    source_urls: tuple[str, ...]
    verification: str
    requires_browser: bool
    regression_test: str
    status: PackStatus = "stable"


@dataclass(frozen=True)
class PayloadPack:
    """A versioned, selectable group of related techniques."""

    id: str
    version: str
    title: str
    status: PackStatus
    description: str
    technique_ids: tuple[str, ...]


OWASP_REDIRECT_CHEAT_SHEET = (
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"
)
OWASP_WSTG_REDIRECT = (
    "https://wstg.owasp.org/latest/11-Injection/21-Server-side_URL_Redirect/"
)
PORTSWIGGER_OAUTH = "https://portswigger.net/web-security/oauth"
PARSERS_OF_BABEL = "https://mblunt.dev/papers/parsers-of-babel.pdf"
JENKINS_TAB_REDIRECT = "https://www.jenkins.io/security/advisory/2026-06-10/"
CTFD_TAB_REDIRECT = "https://github.com/advisories/GHSA-9x8r-fvqr-38vh"
PORTSWIGGER_NEW_PAYLOADS = (
    "https://portswigger.net/research/new-crazy-payloads-in-the-url-validation-bypass-cheat-sheet"
)


PAYLOAD_TECHNIQUES: tuple[PayloadTechnique, ...] = (
    PayloadTechnique(
        id="scheme-authority-confusion",
        mutator="scheme_confusion",
        family="url-structure",
        summary="Vary slash count and scheme delimiters to exercise authority parsing.",
        source_urls=(OWASP_REDIRECT_CHEAT_SHEET, OWASP_WSTG_REDIRECT),
        verification="L2_CHAIN",
        requires_browser=False,
        regression_test="tests/test_mutators.py::test_scheme_confusion_emits_protocol_relative",
    ),
    PayloadTechnique(
        id="userinfo-abuse",
        mutator="userinfo_abuse",
        family="authority-userinfo",
        summary="Place a trusted-looking value in URL userinfo before a different host.",
        source_urls=(OWASP_REDIRECT_CHEAT_SHEET, PORTSWIGGER_OAUTH, PORTSWIGGER_NEW_PAYLOADS),
        verification="L2_CHAIN",
        requires_browser=False,
        regression_test="tests/test_mutators.py::test_userinfo_abuse_emits_at_bypass",
    ),
    PayloadTechnique(
        id="trusted-host-affixes",
        mutator="host_affix",
        family="host-boundary",
        summary="Exercise prefix, suffix, fragment, query and delimiter confusion.",
        source_urls=(OWASP_REDIRECT_CHEAT_SHEET, PORTSWIGGER_OAUTH),
        verification="L2_CHAIN",
        requires_browser=False,
        regression_test="tests/test_mutators.py::test_host_affix_emits_label_prefix_and_not_prefix",
    ),
    PayloadTechnique(
        id="relative-path-authority",
        mutator="path_traversal",
        family="relative-url",
        summary="Exercise dot-segment and mixed-slash relative URL interpretation.",
        source_urls=(PARSERS_OF_BABEL, OWASP_WSTG_REDIRECT),
        verification="L2_CHAIN",
        requires_browser=False,
        regression_test="tests/test_mutators.py::test_path_traversal_emits_traversal_prefix",
    ),
    PayloadTechnique(
        id="percent-encoding-depth",
        mutator="encoding_layers",
        family="normalization",
        summary="Vary percent-encoding depth and hex case around URL delimiters.",
        source_urls=(OWASP_REDIRECT_CHEAT_SHEET, PORTSWIGGER_OAUTH),
        verification="L2_CHAIN",
        requires_browser=False,
        regression_test="tests/test_mutators.py::test_encoding_layers_emits_encoded_slashes",
    ),
    PayloadTechnique(
        id="encoded-control-whitespace",
        mutator="control_whitespace",
        family="normalization",
        summary="Exercise encoded NUL, tab, CR, LF and space handling in URL values.",
        source_urls=(PARSERS_OF_BABEL,),
        verification="L2_CHAIN",
        requires_browser=False,
        regression_test="tests/test_mutators.py::test_control_whitespace_injects_encoded_controls",
    ),
    PayloadTechnique(
        id="idna-host-normalization",
        mutator="idn_unicode",
        family="host-normalization",
        summary="Exercise Unicode full-stop and IDNA hostname canonicalization.",
        source_urls=(PARSERS_OF_BABEL,),
        verification="L2_CHAIN",
        requires_browser=True,
        regression_test="tests/test_mutators.py::test_idn_unicode_uses_unicode_full_stop",
    ),
    PayloadTechnique(
        id="alternate-ip-literals",
        mutator="ip_encodings",
        family="host-normalization",
        summary="Exercise alternate IPv4 and IPv6-mapped literal parsing.",
        source_urls=(PARSERS_OF_BABEL,),
        verification="L2_CHAIN",
        requires_browser=True,
        regression_test="tests/test_mutators.py::test_ip_encodings_emits_dword_and_ipv6_mapped",
    ),
    PayloadTechnique(
        id="dangerous-navigation-schemes",
        mutator="dangerous_scheme",
        family="client-navigation",
        summary="Identify script-capable URL schemes; findings require an actual browser sink.",
        source_urls=(OWASP_WSTG_REDIRECT,),
        verification="L3_BROWSER",
        requires_browser=True,
        regression_test="tests/test_mutators.py::test_dangerous_scheme_emits_javascript",
    ),
    PayloadTechnique(
        id="whatwg-ascii-control-stripping",
        mutator="whatwg_ascii_control_strip",
        family="parser-differential",
        summary=(
            "Experimental raw tab/LF/CR variants: browsers strip these code points "
            "during URL preprocessing, while application validation may inspect "
            "the original string."
        ),
        source_urls=(PARSERS_OF_BABEL,),
        verification="L2_CHAIN",
        requires_browser=True,
        regression_test=(
            "tests/test_mutators.py::test_whatwg_ascii_controls_are_experimental_and_differential"
        ),
        status="experimental",
    ),
    PayloadTechnique(
        id="whatwg-relative-authority-control-stripping",
        mutator="whatwg_relative_authority_strip",
        family="parser-differential",
        summary=(
            "Experimental relative-path redirect forms containing raw tab/newline "
            "characters; based on the Jenkins and CTFd validation differentials."
        ),
        source_urls=(PARSERS_OF_BABEL, JENKINS_TAB_REDIRECT, CTFD_TAB_REDIRECT),
        verification="L2_CHAIN",
        requires_browser=True,
        regression_test=(
            "tests/test_mutators.py::test_whatwg_relative_path_controls_are_experimental_and_differential"
        ),
        status="experimental",
    ),
)


PAYLOAD_PACKS: tuple[PayloadPack, ...] = (
    PayloadPack(
        id="url-authority",
        version="1.0.0",
        title="URL authority and relative-path confusion",
        status="stable",
        description=(
            "Slash/scheme ambiguity, userinfo, host affixes and relative-path "
            "authority parsing."
        ),
        technique_ids=(
            "scheme-authority-confusion",
            "userinfo-abuse",
            "trusted-host-affixes",
            "relative-path-authority",
        ),
    ),
    PayloadPack(
        id="canonicalization",
        version="1.0.0",
        title="Encoding and hostname canonicalization",
        status="stable",
        description=(
            "Percent-encoding layers, encoded control whitespace, IDNA and "
            "alternate IP-literal forms."
        ),
        technique_ids=(
            "percent-encoding-depth",
            "encoded-control-whitespace",
            "idna-host-normalization",
            "alternate-ip-literals",
        ),
    ),
    PayloadPack(
        id="browser-navigation",
        version="1.0.0",
        title="Browser navigation schemes",
        status="stable",
        description=(
            "Dangerous URL schemes. A generated value is only a candidate; "
            "script execution must be verified in a real browser sink."
        ),
        technique_ids=("dangerous-navigation-schemes",),
    ),
    PayloadPack(
        id="whatwg-control-strip",
        version="0.1.0",
        title="WHATWG ASCII control stripping (experimental)",
        status="experimental",
        description=(
            "Raw tab/LF/CR parser differential. Keep disabled in production "
            "defaults until the target's request/response path is shown to "
            "preserve the controls in an authorized lab."
        ),
        technique_ids=(
            "whatwg-ascii-control-stripping",
            "whatwg-relative-authority-control-stripping",
        ),
    ),
)


def validate_payload_catalogue() -> None:
    """Raise ValueError when the technique, pack, or mutator registry drifts."""
    technique_ids = [technique.id for technique in PAYLOAD_TECHNIQUES]
    if len(technique_ids) != len(set(technique_ids)):
        raise ValueError("duplicate payload technique id")

    mutator_names = [technique.mutator for technique in PAYLOAD_TECHNIQUES]
    if len(mutator_names) != len(set(mutator_names)):
        raise ValueError("each mutator must map to exactly one payload technique")

    if set(mutator_names) != set(registered_mutators()):
        missing = sorted(set(registered_mutators()) - set(mutator_names))
        stale = sorted(set(mutator_names) - set(registered_mutators()))
        raise ValueError(f"payload catalogue/mutator mismatch: missing={missing}, stale={stale}")

    pack_ids = [pack.id for pack in PAYLOAD_PACKS]
    if len(pack_ids) != len(set(pack_ids)):
        raise ValueError("duplicate payload pack id")

    known_techniques = set(technique_ids)
    memberships: dict[str, int] = {technique_id: 0 for technique_id in technique_ids}
    techniques_by_id = {technique.id: technique for technique in PAYLOAD_TECHNIQUES}
    for pack in PAYLOAD_PACKS:
        if re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", pack.version) is None:
            raise ValueError(f"invalid semantic version for payload pack {pack.id}")
        if (
            not pack.technique_ids
            or len(pack.technique_ids) != len(set(pack.technique_ids))
            or not set(pack.technique_ids) <= known_techniques
        ):
            raise ValueError(
                f"payload pack {pack.id} has missing or duplicate technique references"
            )
        for technique_id in pack.technique_ids:
            memberships[technique_id] += 1
            if pack.status == "stable" and techniques_by_id[technique_id].status != "stable":
                raise ValueError(
                    f"stable payload pack {pack.id} includes experimental technique {technique_id}"
                )
    orphaned = sorted(technique_id for technique_id, count in memberships.items() if count == 0)
    multiply_registered = sorted(
        technique_id for technique_id, count in memberships.items() if count > 1
    )
    if orphaned or multiply_registered:
        raise ValueError(
            "payload techniques must belong to exactly one pack: "
            f"unassigned={orphaned}, multiply_assigned={multiply_registered}"
        )

    repository_root = Path(__file__).resolve().parents[3]
    check_regression_paths = (repository_root / "tests").is_dir()
    for technique in PAYLOAD_TECHNIQUES:
        if not technique.source_urls or not all(
            urlsplit(source).scheme == "https" and bool(urlsplit(source).netloc)
            for source in technique.source_urls
        ):
            raise ValueError(f"payload technique {technique.id} has invalid provenance URLs")
        test_parts = technique.regression_test.split("::")
        if (
            len(test_parts) != 2
            or not test_parts[0].startswith("tests/")
            or not test_parts[1]
        ):
            raise ValueError(
                f"payload technique {technique.id} has invalid regression test reference"
            )
        if check_regression_paths:
            test_path = repository_root / test_parts[0]
            if not test_path.is_file():
                raise ValueError(
                    f"payload technique {technique.id} references missing test file {test_parts[0]}"
                )
            test_source = test_path.read_text(encoding="utf-8")
            function_pattern = rf"(?m)^\s*(?:async\s+)?def\s+{re.escape(test_parts[1])}\s*\("
            if re.search(function_pattern, test_source) is None:
                raise ValueError(
                    f"payload technique {technique.id} references missing test "
                    f"{technique.regression_test}"
                )


def resolve_mutators(pack_ids: Sequence[str]) -> list[str]:
    """Resolve an explicit ordered list of pack IDs to stable mutator names."""
    if not pack_ids:
        raise ValueError("select at least one payload pack")
    packs_by_id = {pack.id: pack for pack in PAYLOAD_PACKS}
    unknown = [pack_id for pack_id in pack_ids if pack_id not in packs_by_id]
    if unknown:
        raise ValueError(f"unknown payload pack(s): {', '.join(unknown)}")
    techniques_by_id = {technique.id: technique for technique in PAYLOAD_TECHNIQUES}
    names: list[str] = []
    seen: set[str] = set()
    for pack_id in pack_ids:
        for technique_id in packs_by_id[pack_id].technique_ids:
            name = techniques_by_id[technique_id].mutator
            if name not in seen:
                names.append(name)
                seen.add(name)
    return names


def payload_packs_require_browser(pack_ids: Sequence[str]) -> bool:
    """Whether any selected technique requires a real browser verification."""
    selected = set(resolve_mutators(pack_ids))
    techniques = {
        technique.mutator: technique for technique in PAYLOAD_TECHNIQUES
    }
    return any(
        techniques[name].requires_browser
        for name in selected
        if name in techniques
    )


def payload_packs_require_script_execution(pack_ids: Sequence[str]) -> bool:
    """Whether selected packs include a browser-required dangerous-scheme mutator."""
    selected = set(resolve_mutators(pack_ids))
    return any(
        technique.mutator == "dangerous_scheme" and technique.mutator in selected
        and technique.requires_browser
        for technique in PAYLOAD_TECHNIQUES
    )


def validate_payload_pack_selection(
    pack_ids: Sequence[str], *, browser_enabled: bool
) -> None:
    """Validate pack IDs and reject browser-required packs without L3 enabled."""
    if not pack_ids:
        return
    resolve_mutators(pack_ids)
    if payload_packs_require_browser(pack_ids) and not browser_enabled:
        raise ValueError(
            "selected payload pack contains browser-required techniques; pass --browser"
        )


def generate_from_packs(
    context: MutationContext,
    pack_ids: Sequence[str],
    *,
    depth: int = 2,
    max_candidates: int = 500,
) -> list[str]:
    """Generate values from explicitly selected packs; no network requests occur."""
    names = resolve_mutators(pack_ids)
    return generate(
        context,
        enabled=names,
        depth=depth,
        max_candidates=max_candidates,
    )


def payload_pack_document() -> dict[str, object]:
    """Return a JSON-serializable catalogue for CLI, reports and research tools."""
    validate_payload_catalogue()
    return {
        "schema_version": "1.0.0",
        "packs": [
            {
                "id": pack.id,
                "version": pack.version,
                "title": pack.title,
                "status": pack.status,
                "description": pack.description,
                "technique_ids": list(pack.technique_ids),
            }
            for pack in PAYLOAD_PACKS
        ],
        "techniques": [
            {
                "id": technique.id,
                "mutator": technique.mutator,
                "family": technique.family,
                "summary": technique.summary,
                "source_urls": list(technique.source_urls),
                "verification": technique.verification,
                "requires_browser": technique.requires_browser,
                "regression_test": technique.regression_test,
                "status": technique.status,
            }
            for technique in PAYLOAD_TECHNIQUES
        ],
    }
