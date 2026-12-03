"""Writes scan results as JSON (for other tools) or Markdown (for people)."""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone

from . import __version__
from .classify import ERROR, PARTIAL, READY, VULNERABLE, Assessment

ORDER = [VULNERABLE, PARTIAL, READY, ERROR]       # worst first in summaries
LABELS = {READY: "Ready", PARTIAL: "Partly ready", VULNERABLE: "Quantum-vulnerable",
          ERROR: "Error"}
MEANING = {
    READY: "Post-quantum key exchange and a post-quantum certificate.",
    PARTIAL: "Post-quantum key exchange, classic certificate. Recorded traffic is protected; "
             "the certificate still needs to move to ML-DSA.",
    VULNERABLE: "Classic key exchange. Traffic recorded today could be decrypted by a future "
                "quantum computer (harvest now, decrypt later).",
    ERROR: "No TLS session could be made.",
}


def summary(results: list[Assessment]) -> dict[str, int]:
    counts = Counter(a.status for a in results)
    return {status: counts.get(status, 0) for status in ORDER}


def to_dict(a: Assessment) -> dict:
    hs = a.handshake
    leaf = None
    if hs.leaf:
        leaf = asdict(hs.leaf)
        leaf["not_after"] = hs.leaf.not_after.isoformat() if hs.leaf.not_after else None
    return {
        "target": a.target,
        "status": a.status,
        "key_exchange": {"group": hs.group, "kind": a.kex},
        "certificate": dict(leaf or {}, kind=a.cert) if leaf else None,
        "protocol": hs.protocol,
        "cipher": hs.cipher,
        "handshake_signature": hs.peer_signature,
        "verified": hs.verified,
        "error": hs.error,
        "findings": [asdict(f) for f in a.findings],
    }


def to_json(results: list[Assessment], scanned_at: datetime | None = None) -> str:
    scanned_at = scanned_at or datetime.now(timezone.utc)
    doc = {
        "tool": "pqscan",
        "version": __version__,
        "scanned_at": scanned_at.isoformat(timespec="seconds"),
        "summary": summary(results),
        "results": [to_dict(a) for a in results],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def to_markdown(results: list[Assessment], scanned_at: datetime | None = None) -> str:
    scanned_at = scanned_at or datetime.now(timezone.utc)
    counts = summary(results)
    lines = [
        "# Post-quantum TLS readiness report",
        "",
        f"Scanned {len(results)} target(s) on {scanned_at:%Y-%m-%d %H:%M} UTC with "
        f"pqscan {__version__}.",
        "",
        " · ".join(f"**{LABELS[s]}:** {counts[s]}" for s in ORDER if counts[s]),
        "",
        "| Target | TLS | Key exchange | Certificate | Status |",
        "| --- | --- | --- | --- | --- |",
    ]
    for a in sorted(results, key=lambda r: ORDER.index(r.status)):
        hs = a.handshake
        cert = f"{hs.leaf.key_type} {hs.leaf.key_detail}".strip() if hs.leaf else "-"
        tls = (hs.protocol or "-").replace("TLSv", "")
        lines.append(f"| {a.target} | {tls} | {hs.group or '-'} | {cert} | {LABELS[a.status]} |")

    lines += ["", "## Findings", ""]
    for a in sorted(results, key=lambda r: ORDER.index(r.status)):
        lines.append(f"### {a.target} — {LABELS[a.status]}")
        lines.append("")
        for f in a.findings:
            lines.append(f"- **{f.severity}**: {f.message}")
        lines.append("")

    lines += ["## What the statuses mean", ""]
    lines += [f"- **{LABELS[s]}**: {MEANING[s]}" for s in ORDER]
    lines.append("")
    return "\n".join(lines)
