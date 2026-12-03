"""Readiness decisions for the four real handshakes in tests/fixtures/."""
from datetime import datetime, timezone
from pathlib import Path

import pytest

from pqscan.classify import ERROR, PARTIAL, READY, VULNERABLE, assess, cert_kind, kex_kind
from pqscan.parse import Handshake, parse_s_client
from pqscan.probe import split_target

FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 3, tzinfo=timezone.utc)   # fixed "today" so tests don't age


def assess_fixture(name):
    hs = parse_s_client((FIXTURES / f"{name}.txt").read_text(encoding="utf-8"))
    return assess(name, hs, now=NOW)


@pytest.mark.parametrize("name, status, kex, cert", [
    ("lab-mldsa-hybrid", READY, "hybrid", "post-quantum"),
    ("cloudflare", PARTIAL, "hybrid", "classic"),
    ("github", VULNERABLE, "classic", "classic"),
    ("lab-ecdsa-classic", VULNERABLE, "classic", "classic"),
])
def test_real_servers(name, status, kex, cert):
    a = assess_fixture(name)
    assert (a.status, a.kex, a.cert) == (status, kex, cert)


def test_classic_key_exchange_is_high_severity():
    a = assess_fixture("github")
    assert any(f.severity == "high" and "X25519" in f.message for f in a.findings)


def test_connection_error():
    a = assess("down.example", Handshake(connected=False, error="connection refused"))
    assert a.status == ERROR


def test_expiring_certificate_is_flagged():
    a = assess("lab", parse_s_client((FIXTURES / "lab-ecdsa-classic.txt").read_text()),
               now=datetime(2027, 2, 20, tzinfo=timezone.utc))   # ~11 days before expiry
    assert any("expires in" in f.message for f in a.findings)


@pytest.mark.parametrize("group, kind", [
    ("X25519MLKEM768", "hybrid"), ("MLKEM1024", "post-quantum"),
    ("X25519", "classic"), ("secp384r1", "classic"), ("FOO", "unknown"), (None, "unknown"),
])
def test_kex_kind(group, kind):
    assert kex_kind(group) == kind


@pytest.mark.parametrize("key, kind", [
    ("ML-DSA-65", "post-quantum"), ("SLH-DSA-SHA2-128s", "post-quantum"),
    ("EC", "classic"), ("RSA", "classic"), ("id-ecPublicKey", "classic"), (None, "unknown"),
])
def test_cert_kind(key, kind):
    assert cert_kind(key) == kind


@pytest.mark.parametrize("target, expected", [
    ("example.com", ("example.com", 443)),
    ("localhost:8443", ("localhost", 8443)),
])
def test_split_target(target, expected):
    assert split_target(target) == expected


def test_split_target_rejects_bad_port():
    with pytest.raises(ValueError):
        split_target("example.com:https")
