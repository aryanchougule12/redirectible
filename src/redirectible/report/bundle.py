"""Write submittable evidence bundles and aggregate reports to disk.

Each confirmed finding becomes a directory ``findings/<host+path>__<param>__<class>/``
holding everything a triager needs: the PoC, the raw request/response, the full
redirect chain, the out-of-band canary proof (when L4), and a repro script. The
whole scan also emits ``findings.json`` (the Finding model) and ``report.sarif``
(for GitHub code scanning), plus a console summary elsewhere.
"""

from __future__ import annotations

import base64
import json
import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from ..engine.finding import Finding
from ..engine.verify import Tier
from .poc import render_poc
from .sarif import to_sarif

_SURFACE_HEADER = {"location_header": "Location", "refresh_header": "Refresh"}
_SLUG = re.compile(r"[^A-Za-z0-9._-]+")


def _slug(value: str, fallback: str) -> str:
    cleaned = _SLUG.sub("-", value).strip("-")
    return cleaned or fallback


def _finding_class(finding: Finding) -> str:
    if finding.dangerous:
        return "dangerous-scheme"
    if finding.fooled_validators:
        return finding.fooled_validators[0]
    return finding.surface or "redirect"


def bundle_dirname(finding: Finding) -> str:
    # host + endpoint path, so two endpoints on one host (common in real apps and
    # in the lab) never collide and silently overwrite each other's evidence.
    parts = urlsplit(finding.target)
    host = parts.hostname or "target"
    path = parts.path.strip("/")
    endpoint = f"{host}/{path}" if path else host
    param = finding.param or "none"
    cls = _slug(_finding_class(finding), "redirect")
    return f"{_slug(endpoint, 'target')}__{_slug(param, 'none')}__{cls}"


def _request_parts(finding: Finding) -> tuple[str, dict[str, str], bytes | None]:
    url = finding.chain[0].url if finding.chain else finding.target
    parts = urlsplit(url)
    body = base64.b64decode(finding.request_body_b64) if finding.request_body_b64 else None
    headers = {
        "Host": parts.netloc,
        "User-Agent": "redirectible",
        "Accept": "*/*",
        "Connection": "close",
    }
    headers.update(finding.request_headers)
    if body is not None:
        headers["Content-Length"] = str(len(body))
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    return path, headers, body


def _request_http(finding: Finding) -> str:
    path, headers, body = _request_parts(finding)
    lines = [f"{finding.request_method.upper()} {path} HTTP/1.1"]
    lines.extend(f"{name}: {value}" for name, value in headers.items())
    body_text = ""
    if body is not None:
        try:
            body_text = body.decode("utf-8")
        except UnicodeDecodeError:
            body_text = "[binary request body saved as request-body.bin]"
    return "\r\n".join(lines) + "\r\n\r\n" + body_text


def _response_http(finding: Finding) -> str:
    if not finding.chain:
        return "HTTP/1.1 000 (no response recorded)\r\n\r\n"
    hop = finding.chain[0]
    lines = [f"HTTP/1.1 {hop.status}"]
    header = _SURFACE_HEADER.get(hop.surface or "")
    if header and hop.target is not None:
        lines.append(f"{header}: {hop.target}")
        body = ""
    elif hop.surface == "meta_refresh" and hop.target is not None:
        body = f'<meta http-equiv="refresh" content="0;url={hop.target}">'
    elif hop.surface == "js_sink" and hop.target is not None:
        body = f"<script>location.href={hop.target!r}</script>"
    else:
        body = ""
    head = "\r\n".join(lines)
    return f"{head}\r\n\r\n{body}"


def _repro_sh(finding: Finding) -> str:
    url = finding.chain[0].url if finding.chain else finding.target
    args = ["curl", "-sS", "-i", "--request", finding.request_method.upper()]
    redacted_headers = [
        name
        for name, value in finding.request_headers.items()
        if value == "[REDACTED]"
    ]
    for name, value in finding.request_headers.items():
        if value != "[REDACTED]":
            args.extend(["--header", f"{name}: {value}"])
    if finding.request_body_b64:
        args.extend(["--data-binary", "@request-body.bin"])
    args.append(url)
    note = ""
    if finding.surface in {"js_sink", "meta_refresh"}:
        note = (
            "# This sink is client-side; curl shows the payload but a real browser\n"
            "# is required to execute/follow it. See poc.md.\n"
        )
    if redacted_headers:
        note += (
            "# Authentication/session header values were redacted from this bundle.\n"
            f"# Supply them manually before replaying: {', '.join(redacted_headers)}\n"
        )
    if finding.request_body_b64:
        note += "# Request body is saved in request-body.bin beside this script.\n"
    return "#!/usr/bin/env bash\nset -euo pipefail\n" + note + " ".join(
        shlex.quote(arg) for arg in args
    ) + "\n"


@dataclass(frozen=True)
class BundlePaths:
    directory: Path
    files: list[str]


def write_finding_bundle(
    finding: Finding, findings_root: Path, *, screenshot: bytes | None = None
) -> BundlePaths:
    """Write one finding's evidence directory; return its path and file list."""
    directory = findings_root / bundle_dirname(finding)
    directory.mkdir(parents=True, exist_ok=True)

    written: list[str] = []

    def _write(name: str, content: str) -> None:
        (directory / name).write_text(content, encoding="utf-8")
        written.append(name)

    _write("poc.md", render_poc(finding))
    _write("request.http", _request_http(finding))
    if finding.request_body_b64:
        body = base64.b64decode(finding.request_body_b64)
        (directory / "request-body.bin").write_bytes(body)
        written.append("request-body.bin")
    _write("response.http", _response_http(finding))
    _write(
        "chain.json",
        json.dumps([hop.model_dump() for hop in finding.chain], indent=2),
    )
    _write("repro.sh", _repro_sh(finding))

    if finding.confidence_tier >= Tier.L4_OOB_PROVEN and finding.canary_hit is not None:
        _write("canary_hit.json", json.dumps(finding.canary_hit, indent=2))

    if screenshot is not None:  # only when a real browser (L3) ran
        (directory / "screenshot.png").write_bytes(screenshot)
        written.append("screenshot.png")

    return BundlePaths(directory, written)


@dataclass(frozen=True)
class ReportPaths:
    out_dir: Path
    findings_json: Path
    sarif: Path
    bundles: list[BundlePaths]


def write_report(
    findings: list[Finding],
    out_dir: Path,
    *,
    screenshots: dict[str, bytes] | None = None,
) -> ReportPaths:
    """Write bundles for confirmed (L2+) findings plus aggregate outputs.

    ``findings.json`` and ``report.sarif`` include *every* finding (so L0/L1
    lower-confidence signals are not lost); per-finding evidence bundles are
    written only for confirmed (L2+) findings, which are the submittable ones.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    findings_root = out_dir / "findings"

    bundles: list[BundlePaths] = []
    for finding in findings:
        if not finding.confirmed:
            continue
        shot = (screenshots or {}).get(bundle_dirname(finding))
        bundles.append(write_finding_bundle(finding, findings_root, screenshot=shot))

    findings_json = out_dir / "findings.json"
    findings_json.write_text(
        json.dumps([f.model_dump(mode="json") for f in findings], indent=2),
        encoding="utf-8",
    )

    sarif = out_dir / "report.sarif"
    sarif.write_text(json.dumps(to_sarif(findings), indent=2), encoding="utf-8")

    return ReportPaths(out_dir, findings_json, sarif, bundles)
