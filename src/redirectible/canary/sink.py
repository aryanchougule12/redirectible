"""Out-of-band canary sink: proof that a real navigation happened.

The verification ladder's top rung (L4) needs an attacker-controlled endpoint
that records when a browser actually fetched it. Offline there is no wildcard
DNS, so nonces are path-based: ``http://127.0.0.1:<port>/<nonce>``. Any request
to ``/<nonce>`` is logged with the ``Referer`` (which proves the source page)
and correlated later by nonce through ``/_hits``.

The app is embeddable: tests drive it with ``httpx.ASGITransport`` without
binding a real port.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response


@dataclass(frozen=True)
class CanaryHit:
    """One recorded fetch of a canary nonce."""

    nonce: str
    timestamp: str
    source_ip: str | None
    user_agent: str | None
    referer: str | None
    path: str
    query: str


def mint_nonce() -> str:
    """A cryptographically unique, URL-safe nonce."""
    return secrets.token_hex(16)


def canary_url(nonce: str, base: str = "http://127.0.0.1:8099") -> str:
    """Build the canary URL a payload should redirect to."""
    return f"{base.rstrip('/')}/{nonce}"


class HitStore:
    """In-memory hit log, optionally mirrored to a JSONL file."""

    def __init__(self, log_path: Path | None = None) -> None:
        self._hits: dict[str, list[CanaryHit]] = {}
        self._log_path = log_path

    def record(self, hit: CanaryHit) -> None:
        self._hits.setdefault(hit.nonce, []).append(hit)
        if self._log_path is not None:
            with self._log_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(asdict(hit)) + "\n")

    def get(self, nonce: str) -> list[CanaryHit]:
        return list(self._hits.get(nonce, ()))

    def seen(self, nonce: str) -> bool:
        return nonce in self._hits


def create_sink_app(log_path: Path | None = None) -> FastAPI:
    """Build the canary sink application.

    ``/_hits`` is registered first and on its own route, so it correlates by
    nonce and never counts as a canary hit itself. The catch-all ``/{nonce}``
    records every other request; paths beginning with ``_`` are treated as
    internal and are not recorded.
    """
    app = FastAPI(title="redirectible canary sink", docs_url=None, redoc_url=None)
    store = HitStore(log_path)
    app.state.store = store

    async def hits(nonce: str) -> JSONResponse:
        recorded = store.get(nonce)
        return JSONResponse(
            {
                "seen": store.seen(nonce),
                "hits": [asdict(hit) for hit in recorded],
            }
        )

    async def record(nonce: str, request: Request) -> Response:
        if nonce.startswith("_") or nonce == "":
            return PlainTextResponse("not found", status_code=404)
        hit = CanaryHit(
            nonce=nonce,
            timestamp=datetime.now(UTC).isoformat(),
            source_ip=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
            referer=request.headers.get("referer"),
            path=request.url.path,
            query=request.url.query,
        )
        store.record(hit)
        return PlainTextResponse("ok")

    app.add_api_route("/_hits", hits, methods=["GET"], name="hits")
    app.add_api_route("/{nonce:path}", record, methods=["GET"], name="record")
    return app


app = create_sink_app()
