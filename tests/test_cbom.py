"""CycloneDX CBOM built from the real fixtures."""
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from pqscan.cbom import to_cbom
from pqscan.classify import assess
from pqscan.parse import Handshake, parse_s_client

FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)


def bom_for(*names, extra=()):
    results = [assess(n, parse_s_client((FIXTURES / f"{n}.txt").read_text()), now=NOW)
               for n in names]
    return json.loads(to_cbom(results + list(extra), scanned_at=NOW))


def by_ref(bom):
    return {c["bom-ref"]: c for c in bom["components"]}


def test_header():
    bom = bom_for("cloudflare")
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    assert re.fullmatch(r"urn:uuid:[0-9a-f-]{36}", bom["serialNumber"])
    assert bom["metadata"]["tools"]["components"][0]["name"] == "pqscan"


def test_post_quantum_server_assets():
    comps = by_ref(bom_for("lab-mldsa-hybrid"))
    proto = comps["crypto/protocol/lab-mldsa-hybrid"]["cryptoProperties"]["protocolProperties"]
    assert proto["type"] == "tls" and proto["version"] == "1.3"
    assert "crypto/algorithm/X25519MLKEM768" in proto["cipherSuites"][0]["algorithms"]

    kem = comps["crypto/algorithm/X25519MLKEM768"]["cryptoProperties"]["algorithmProperties"]
    assert kem == {"primitive": "kem", "parameterSetIdentifier": "768",
                   "nistQuantumSecurityLevel": 3}

    cert = comps["crypto/certificate/lab-mldsa-hybrid"]["cryptoProperties"]["certificateProperties"]
    assert cert["signatureAlgorithmRef"] == "crypto/algorithm/ML-DSA-65"


def test_classic_algorithms_have_quantum_level_zero():
    comps = by_ref(bom_for("github"))
    level = comps["crypto/algorithm/X25519"]["cryptoProperties"]["algorithmProperties"]
    assert level["primitive"] == "key-agree" and level["nistQuantumSecurityLevel"] == 0


def test_shared_algorithms_listed_once():
    bom = bom_for("cloudflare", "github", "lab-ecdsa-classic")
    refs = [c["bom-ref"] for c in bom["components"]]
    assert len(refs) == len(set(refs))
    assert refs.count("crypto/algorithm/ECDSA-SHA256") == 1


def test_unreachable_targets_are_skipped():
    down = assess("down", Handshake(connected=False, error="connection refused"))
    bom = bom_for("github", extra=[down])
    assert not any("down" in c["bom-ref"] for c in bom["components"])
