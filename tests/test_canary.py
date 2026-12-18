"""Canary / OOB sink tests.

The canary serves normal, well-formed paths, so unlike the lab it is driven
through httpx's ASGI transport -- the same way an embedded beacon or an
external scanner would reach it.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from redirectible.canary.sink import canary_url, create_sink_app, mint_nonce
from redirectible.engine.canary_payload import nonce_payloads


def _client(app: object) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=app)  # type: ignore[arg-type]
    return httpx.AsyncClient(transport=transport, base_url="http://canary.test")


def test_mint_nonce_is_unique_and_hex() -> None:
    nonces = {mint_nonce() for _ in range(1000)}
    assert len(nonces) == 1000
    for nonce in nonces:
        assert len(nonce) == 32
        int(nonce, 16)  # raises if not hex


def test_nonce_payloads_include_non_default_canary_port() -> None:
    payloads = nonce_payloads(
        "canary.example",
        "0123456789abcdef0123456789abcdef",
        "trusted.example",
        canary_ip="192.0.2.1",
        canary_port=8099,
    )
    assert len(payloads) == 10
    assert "canary\u3002example:8099" in payloads[6]
    assert "canary\u3002example:8099" in payloads[6]
    assert "/\\canary.example:8099/" in payloads[7]
    assert ":8099/" in payloads[8]
    assert ":8099/" in payloads[9]


def test_canary_url_embeds_the_nonce() -> None:
    nonce = mint_nonce()
    url = canary_url(nonce, base="http://127.0.0.1:8099")
    assert url == f"http://127.0.0.1:8099/{nonce}"


async def test_hit_is_recorded_with_referer() -> None:
    app = create_sink_app()
    nonce = mint_nonce()
    async with _client(app) as client:
        resp = await client.get(
            f"/{nonce}",
            headers={"referer": "https://victim.example/login?next=...", "user-agent": "probe/1"},
        )
        assert resp.status_code == 200
        hits = await client.get("/_hits", params={"nonce": nonce})
    body = hits.json()
    assert body["seen"] is True
    assert len(body["hits"]) == 1
    recorded = body["hits"][0]
    assert recorded["nonce"] == nonce
    assert recorded["referer"] == "https://victim.example/login?next=..."
    assert recorded["user_agent"] == "probe/1"


async def test_unknown_nonce_is_not_seen() -> None:
    app = create_sink_app()
    async with _client(app) as client:
        hits = await client.get("/_hits", params={"nonce": mint_nonce()})
    body = hits.json()
    assert body["seen"] is False
    assert body["hits"] == []


async def test_hits_endpoint_does_not_self_register() -> None:
    app = create_sink_app()
    async with _client(app) as client:
        await client.get("/_hits", params={"nonce": "anything"})
        # A second call over a fresh store would show a hit for "_hits" if the
        # correlation endpoint fell through to the recorder.
        hits = await client.get("/_hits", params={"nonce": "_hits"})
    assert hits.json()["seen"] is False


async def test_internal_paths_are_not_recorded() -> None:
    app = create_sink_app()
    async with _client(app) as client:
        resp = await client.get("/_internal")
        assert resp.status_code == 404
        hits = await client.get("/_hits", params={"nonce": "_internal"})
    assert hits.json()["seen"] is False


async def test_correlation_demo_matches_minted_nonce() -> None:
    # The usage pattern: mint -> embed in a payload -> a browser fetches it ->
    # /_hits proves which payload fired by its nonce alone.
    app = create_sink_app()
    nonce = mint_nonce()
    embedded = canary_url(nonce, base="http://canary.test")
    async with _client(app) as client:
        await client.get(httpx.URL(embedded).path, headers={"referer": "https://target/x"})
        correlated = (await client.get("/_hits", params={"nonce": nonce})).json()
    assert correlated["seen"] is True
    assert correlated["hits"][0]["referer"] == "https://target/x"


async def test_hits_are_appended_to_jsonl_log(tmp_path: Path) -> None:
    log_path = tmp_path / "hits.jsonl"
    app = create_sink_app(log_path=log_path)
    nonce = mint_nonce()
    async with _client(app) as client:
        await client.get(f"/{nonce}", headers={"referer": "https://t/x"})
    lines = log_path.read_text().splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["nonce"] == nonce
    assert record["referer"] == "https://t/x"
