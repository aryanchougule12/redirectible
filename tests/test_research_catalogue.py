"""Tests for the curated research-source and technique catalogue."""

from __future__ import annotations

import json
from datetime import date

from redirectible.mutators.grammar import EXPERIMENTAL_MUTATORS, registered_mutators
from redirectible.research.catalogue import (
    RESEARCH_SOURCES,
    RESEARCH_TECHNIQUES,
    research_catalogue_document,
    validate_research_catalogue,
)


def test_research_catalogue_has_unique_records_and_valid_provenance() -> None:
    validate_research_catalogue()
    source_ids = [source.id for source in RESEARCH_SOURCES]
    technique_ids = [technique.id for technique in RESEARCH_TECHNIQUES]
    assert len(source_ids) == len(set(source_ids))
    assert len(technique_ids) == len(set(technique_ids))
    assert len(RESEARCH_SOURCES) >= 20
    assert len(RESEARCH_TECHNIQUES) >= 7
    for source in RESEARCH_SOURCES:
        assert source.url.startswith("https://")
        if source.published_date is not None:
            date.fromisoformat(source.published_date)


def test_research_catalogue_distinguishes_primary_and_aggregated_sources() -> None:
    by_id = {source.id: source for source in RESEARCH_SOURCES}
    assert by_id["jenkins-advisory-cve-2026-53437"].evidence_grade == "primary_advisory"
    assert by_id["bugbounty-shopify-oauth-2015"].evidence_grade == "aggregated_summary"
    assert by_id["ox-sample-pentest-report-2026"].evidence_grade == "sample_report"
    assert "confidential" in by_id["ox-sample-pentest-report-2026"].caveat.lower()


def test_ctfd_cve_advisory_is_separate_and_marked_unreviewed() -> None:
    by_id = {source.id: source for source in RESEARCH_SOURCES}
    researcher = by_id["ctfd-researcher-cve-2026-78145"]
    advisory = by_id["ctfd-ghsa-cve-2026-78145"]
    assert researcher.published_date == "2026-05-13"
    assert advisory.published_date == "2026-08-24"
    assert advisory.evidence_grade == "aggregated_summary"
    assert "unreviewed" in advisory.caveat.lower()


def test_pentest_report_assessment_date_is_not_mislabelled_as_publication_date() -> None:
    by_id = {source.id: source for source in RESEARCH_SOURCES}
    assert by_id["ox-sample-pentest-report-2026"].published_date is None


def test_research_catalogue_records_unverified_ideas_without_promoting_mutators() -> None:
    mutators = set(registered_mutators())
    techniques = {technique.id: technique for technique in RESEARCH_TECHNIQUES}
    assert techniques["relative-control-stripping"].mutator in mutators
    assert techniques["relative-control-stripping"].state == "implemented_experimental"
    assert techniques["leading-c0-space-normalization"].mutator is None
    assert techniques["multi-at-userinfo-parser-differential"].mutator is None
    assert techniques["oauth-error-branch-validation-order"].mutator is None
    assert techniques["same-domain-open-redirect-oauth-chain"].mutator is None
    assert techniques["strict-oauth-redirect-uri-matching"].state == "safe_control"
    assert "whatwg_relative_authority_strip" in EXPERIMENTAL_MUTATORS


def test_research_catalogue_json_is_stable_and_machine_readable() -> None:
    document = research_catalogue_document()
    encoded = json.dumps(document, sort_keys=True)
    decoded = json.loads(encoded)
    assert decoded["schema_version"] == "1.0.0"
    source_ids = {source["id"] for source in decoded["sources"]}
    assert "webob-cve-2026-54770" in source_ids
    assert "authlib-cve-2026-41479" in source_ids
    assert any(
        technique["id"] == "oauth-error-branch-validation-order"
        for technique in decoded["techniques"]
    )
