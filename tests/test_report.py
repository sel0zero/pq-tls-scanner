"""JSON and Markdown reports built from the real fixtures."""
import json
from datetime import datetime, timezone
from pathlib import Path

from pqscan.classify import assess
from pqscan.parse import parse_s_client
from pqscan.report import summary, to_json, to_markdown

FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)
NAMES = ["lab-mldsa-hybrid", "cloudflare", "github"]


def results():
    return [assess(n, parse_s_client((FIXTURES / f"{n}.txt").read_text()), now=NOW)
            for n in NAMES]


def test_summary_counts():
    assert summary(results()) == {"vulnerable": 1, "partial": 1, "ready": 1, "error": 0}


def test_json_report():
    doc = json.loads(to_json(results(), scanned_at=NOW))
    assert doc["tool"] == "pqscan"
    assert doc["scanned_at"] == "2026-12-03T12:00:00+00:00"
    first = doc["results"][0]
    assert first["target"] == "lab-mldsa-hybrid"
    assert first["key_exchange"] == {"group": "X25519MLKEM768", "kind": "hybrid"}
    assert first["certificate"]["key_type"] == "ML-DSA-65"
    assert first["certificate"]["kind"] == "post-quantum"


def test_markdown_report_lists_worst_first():
    md = to_markdown(results(), scanned_at=NOW)
    assert md.startswith("# Post-quantum TLS readiness report")
    rows = [line for line in md.splitlines() if line.startswith("| ") and "---" not in line]
    assert [r.split(" | ")[0] for r in rows[1:]] == ["| github", "| cloudflare", "| lab-mldsa-hybrid"]
    assert "harvest now, decrypt later" in md
