"""Tests for the composable mutation grammar.

Each base mutator must emit its signature payload; composition must layer
transforms deterministically, dedup, and stay bounded; the registry must behave.
"""

from __future__ import annotations

import pytest

from redirectible.differential.origin import Origin
from redirectible.differential.panel import evaluate
from redirectible.mutators.grammar import (
    DEFAULT_MUTATORS,
    EXPERIMENTAL_MUTATORS,
    MutationContext,
    _ip_forms,
    compose,
    generate,
    get_mutator,
    layer_control,
    layer_encode,
    mutator,
    registered_mutators,
)
from redirectible.mutators.packs import (
    PAYLOAD_PACKS,
    PAYLOAD_TECHNIQUES,
    generate_from_packs,
    payload_pack_document,
    resolve_mutators,
    validate_payload_catalogue,
    validate_payload_pack_selection,
)

CTX = MutationContext(trusted_host="trusted.com", canary_host="evil.example")

BASE_MUTATORS = (
    "scheme_confusion",
    "userinfo_abuse",
    "host_affix",
    "encoding_layers",
    "control_whitespace",
    "idn_unicode",
    "ip_encodings",
    "path_traversal",
    "dangerous_scheme",
)


def test_registry_lists_every_base_mutator() -> None:
    assert set(BASE_MUTATORS) <= set(registered_mutators())


def test_get_mutator_roundtrip_and_missing() -> None:
    assert get_mutator("userinfo_abuse")(CTX)  # callable, non-empty
    with pytest.raises(KeyError):
        get_mutator("does_not_exist")


def test_duplicate_registration_raises_and_leaves_registry_intact() -> None:
    before = registered_mutators()
    with pytest.raises(ValueError, match="duplicate mutator name"):

        @mutator("userinfo_abuse")
        def _clash(_ctx: MutationContext) -> list[str]:
            return []

    assert registered_mutators() == before


# --- signature payloads -----------------------------------------------------


def test_scheme_confusion_emits_protocol_relative() -> None:
    assert "//evil.example" in get_mutator("scheme_confusion")(CTX)


def test_userinfo_abuse_emits_at_bypass() -> None:
    out = get_mutator("userinfo_abuse")(CTX)
    assert "https://trusted.com@evil.example" in out
    assert "https://trusted.com%2540evil.example" in out  # double-encoded @


def test_host_affix_emits_label_prefix_and_not_prefix() -> None:
    out = get_mutator("host_affix")(CTX)
    assert "https://trusted.com.evil.example" in out
    assert "https://nottrusted.com" in out


def test_encoding_layers_emits_encoded_slashes() -> None:
    out = get_mutator("encoding_layers")(CTX)
    assert "https:%2f%2fevil.example" in out
    assert any("%2540" in p for p in out)


def test_control_whitespace_injects_encoded_controls() -> None:
    out = get_mutator("control_whitespace")(CTX)
    assert "https://%00evil.example" in out
    assert "https://trusted.com%09.evil.example" in out


def test_idn_unicode_uses_unicode_full_stop() -> None:
    out = get_mutator("idn_unicode")(CTX)
    assert f"https://evil{chr(0x3002)}example" in out


def test_ip_encodings_emits_dword_and_ipv6_mapped() -> None:
    out = get_mutator("ip_encodings")(CTX)
    assert "https://3221225985" in out
    assert "https://[::ffff:192.0.2.1]" in out


def test_path_traversal_emits_traversal_prefix() -> None:
    assert "/..//evil.example" in get_mutator("path_traversal")(CTX)


def test_dangerous_scheme_emits_javascript() -> None:
    assert "javascript:alert(1)" in get_mutator("dangerous_scheme")(CTX)


def test_ip_forms_are_the_five_canonical_encodings() -> None:
    assert _ip_forms("192.0.2.1") == [
        "3221225985",
        "0300.00.02.01",
        "0xc0.0x00.0x02.0x01",
        "0xc0000201",
        "[::ffff:192.0.2.1]",
    ]


# --- composition layer ------------------------------------------------------


def test_layer_encode_mixed_case_and_double_encode() -> None:
    out = layer_encode("https://trusted.com@evil.example")
    assert "https:%2f%2ftrusted.com@evil.example" in out  # lower
    assert "https:%2F%2Ftrusted.com@evil.example" in out  # upper
    assert "https:%252f%252ftrusted.com@evil.example" in out  # double-encoded
    assert "https://trusted.com%2540evil.example" in out  # @ double-encoded


def test_layer_control_injects_after_double_slash() -> None:
    assert layer_control("https://evil.example") == [
        "https://%09evil.example",
        "https://%00evil.example",
        "https://%0devil.example",
    ]


def test_layer_control_noop_without_authority_marker() -> None:
    assert layer_control("javascript:alert(1)") == []


def test_compose_depth1_is_base_payloads_only() -> None:
    out = compose(CTX, [get_mutator("userinfo_abuse")], depth=1)
    assert out == [
        "https://trusted.com@evil.example",
        "https://trusted.com%40evil.example",
        "https://trusted.com%2540evil.example",
        "https://trusted.com:password@evil.example",
    ]


def test_compose_depth2_layers_double_encoding_and_dedups() -> None:
    depth1 = compose(CTX, [get_mutator("userinfo_abuse")], depth=1)
    depth2 = compose(CTX, [get_mutator("userinfo_abuse")], depth=2)
    assert len(depth2) > len(depth1)
    assert len(depth2) == len(set(depth2))  # no duplicates survive
    assert any("%252f" in p or "%252540" in p for p in depth2)  # a layered variant


def test_compose_respects_max_candidates() -> None:
    out = compose(CTX, [get_mutator(n) for n in BASE_MUTATORS], max_candidates=7)
    assert len(out) <= 7


def test_payload_catalogue_covers_every_registered_mutator() -> None:
    validate_payload_catalogue()
    assert {technique.mutator for technique in PAYLOAD_TECHNIQUES} == set(
        registered_mutators()
    )
    assert len({pack.id for pack in PAYLOAD_PACKS}) == len(PAYLOAD_PACKS)
    assert all(pack.version.count(".") == 2 for pack in PAYLOAD_PACKS)
    assert all(
        source.startswith("https://")
        for technique in PAYLOAD_TECHNIQUES
        for source in technique.source_urls
    )
    assert payload_pack_document()["schema_version"] == "1.0.0"


def test_pack_selection_is_ordered_deduplicated_and_rejects_unknown_ids() -> None:
    selected = resolve_mutators(["url-authority", "canonicalization", "url-authority"])
    assert selected == list(dict.fromkeys(selected))
    assert selected[0] == "scheme_confusion"
    assert selected[-1] == "ip_encodings"
    with pytest.raises(ValueError, match="unknown payload pack"):
        resolve_mutators(["not-a-pack"])


def test_browser_required_pack_needs_explicit_browser_verification() -> None:
    with pytest.raises(ValueError, match="--browser"):
        validate_payload_pack_selection(
            ["whatwg-control-strip"], browser_enabled=False
        )
    validate_payload_pack_selection(
        ["whatwg-control-strip"], browser_enabled=True
    )


def test_default_generation_excludes_experimental_mutators() -> None:
    assert "whatwg_ascii_control_strip" in EXPERIMENTAL_MUTATORS
    assert set(EXPERIMENTAL_MUTATORS).isdisjoint(DEFAULT_MUTATORS)
    generated = generate(CTX, depth=1)
    experimental = set(get_mutator("whatwg_ascii_control_strip")(CTX))
    assert experimental.isdisjoint(generated)


def test_whatwg_ascii_controls_are_experimental_and_differential() -> None:
    payloads = generate_from_packs(CTX, ["whatwg-control-strip"], depth=1)
    assert payloads[:3] == [
        "https://trusted.com\t@evil.example/",
        "https://trusted.com\n@evil.example/",
        "https://trusted.com\r@evil.example/",
    ]
    results = [evaluate(payload, Origin("https", "trusted.com")) for payload in payloads]
    assert all(result.crosses_site for result in results)
    assert all(result.disagreement_score > 0 for result in results)


def test_explicit_pack_generation_respects_candidate_cap() -> None:
    generated = generate_from_packs(
        CTX, ["url-authority", "canonicalization"], depth=3, max_candidates=9
    )
    assert len(generated) <= 9
    assert len(generated) == len(set(generated))


def test_whatwg_relative_path_controls_are_experimental_and_differential() -> None:
    from redirectible.differential.browser import resolve_origin

    generated = generate_from_packs(CTX, ["whatwg-control-strip"], depth=1)
    expected = {
        f"/\\t/\\t/{CTX.canary_host}".replace("\\t", "\t"),
        f"//\\t/{CTX.canary_host}".replace("\\t", "\t"),
        f"/\\n/\\n/{CTX.canary_host}".replace("\\n", "\n"),
        f"//\\n/{CTX.canary_host}".replace("\\n", "\n"),
    }
    assert expected <= set(generated)
    for payload in expected:
        origin = resolve_origin(payload, "https://trusted.com/")
        assert origin is not None
        assert origin.host == CTX.canary_host


def test_generate_enabled_filters_to_selected_class() -> None:
    out = generate(CTX, enabled=["dangerous_scheme"], depth=1)
    assert out == get_mutator("dangerous_scheme")(CTX)


def test_generate_ignores_unknown_mutator_names() -> None:
    out = generate(CTX, enabled=["dangerous_scheme", "not_a_mutator"], depth=1)
    assert out == get_mutator("dangerous_scheme")(CTX)


def test_generate_is_deterministic_and_deduplicated() -> None:
    first = generate(CTX)
    second = generate(CTX)
    assert first == second
    assert len(first) == len(set(first))
