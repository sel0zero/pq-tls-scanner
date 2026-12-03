"""Parser tests against real `openssl s_client` outputs saved in tests/fixtures/."""
from pathlib import Path

import pytest

from pqscan.parse import parse_s_client

FIXTURES = Path(__file__).parent / "fixtures"


def load(name: str):
    return parse_s_client((FIXTURES / f"{name}.txt").read_text(encoding="utf-8"))


def test_lab_full_post_quantum():
    hs = load("lab-mldsa-hybrid")
    assert hs.connected and hs.verified
    assert hs.protocol == "TLSv1.3"
    assert hs.group == "X25519MLKEM768"
    assert hs.peer_signature == "mldsa65"
    assert hs.bytes_read == 10284
    assert hs.leaf.key_type == "ML-DSA-65"
    assert hs.leaf.key_detail == "15616 bit"     # 1,952-byte public key x 8
    assert hs.leaf.signature == "ML-DSA-65"
    assert hs.leaf.subject == "CN=localhost"


def test_lab_classic():
    hs = load("lab-ecdsa-classic")
    assert hs.group == "X25519"                 # from "Peer Temp Key: X25519, 253 bits"
    assert hs.peer_signature == "ecdsa_secp256r1_sha256"
    assert hs.leaf.key_type == "EC"
    assert hs.leaf.key_detail == "prime256v1"
    assert hs.leaf.signature == "ecdsa-with-SHA256"


def test_cloudflare_hybrid_with_full_chain():
    hs = load("cloudflare")
    assert hs.group == "X25519MLKEM768"
    assert len(hs.chain) == 3
    assert hs.leaf.subject == "CN=cloudflare.com"
    assert hs.chain[2].signature == "sha256WithRSAEncryption"
    assert hs.leaf.not_after.year == 2027


def test_github_classic_key_exchange():
    hs = load("github")
    assert hs.group == "X25519"
    assert hs.cipher == "TLS_AES_128_GCM_SHA256"


@pytest.mark.parametrize("text, expected", [
    ("connect:errno=111\nConnection refused", "connection refused"),
    ("CONNECTED(00000003)\nssl/tls alert handshake failure\nCipher is (NONE)", "handshake failure"),
    ("", "no output"),
])
def test_failed_connections(text, expected):
    hs = parse_s_client(text)
    assert not hs.connected
    assert expected in hs.error
