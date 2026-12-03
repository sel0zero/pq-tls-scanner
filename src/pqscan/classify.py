"""Decides how ready a server is for post-quantum cryptography.

Two separate questions, because TLS has two separate jobs:
  1. Key exchange  - is the session key protected against "harvest now, decrypt later"?
  2. Certificate   - is the server's identity proven with a post-quantum signature?
Key exchange is the urgent one: recorded traffic can be decrypted later, while a forged
signature only helps an attacker who has a quantum computer at connection time.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from .parse import Handshake

# Key exchange groups (TLS "supported groups"), by name as openssl prints them.
PQ_HYBRID_GROUPS = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
PQ_PURE_GROUPS = {"MLKEM512", "MLKEM768", "MLKEM1024"}
CLASSIC_GROUPS = {"X25519", "X448", "secp256r1", "prime256v1", "secp384r1", "secp521r1",
                  "ffdhe2048", "ffdhe3072", "ffdhe4096", "ECDH", "DH"}

# Certificate key types (from "a:PKEY: <type>, ...").
PQ_KEY_PREFIXES = ("ML-DSA", "SLH-DSA")
CLASSIC_KEYS = {"EC", "RSA", "RSA-PSS", "ED25519", "ED448", "DSA",
                "ID-ECPUBLICKEY", "RSAENCRYPTION"}   # older OpenSSL prints the OID names

READY, PARTIAL, VULNERABLE, ERROR = "ready", "partial", "vulnerable", "error"


@dataclass
class Finding:
    severity: str    # "high", "medium", "low", "info"
    message: str


@dataclass
class Assessment:
    target: str
    status: str                  # READY / PARTIAL / VULNERABLE / ERROR
    kex: str                     # "hybrid", "post-quantum", "classic", "unknown"
    cert: str                    # "post-quantum", "classic", "unknown"
    handshake: Handshake
    findings: list[Finding] = field(default_factory=list)


def kex_kind(group: str | None) -> str:
    if group in PQ_HYBRID_GROUPS:
        return "hybrid"
    if group in PQ_PURE_GROUPS:
        return "post-quantum"
    if group in CLASSIC_GROUPS:
        return "classic"
    return "unknown"


def cert_kind(key_type: str | None) -> str:
    if key_type and key_type.upper().startswith(PQ_KEY_PREFIXES):
        return "post-quantum"
    if key_type and key_type.upper() in CLASSIC_KEYS:
        return "classic"
    return "unknown"


def assess(target: str, hs: Handshake, now: datetime | None = None) -> Assessment:
    if not hs.connected:
        return Assessment(target, ERROR, "unknown", "unknown", hs,
                          [Finding("info", f"No TLS session: {hs.error}")])

    kex = kex_kind(hs.group)
    cert = cert_kind(hs.leaf.key_type if hs.leaf else None)
    findings: list[Finding] = []

    if kex in ("hybrid", "post-quantum"):
        findings.append(Finding("info", f"Post-quantum key exchange ({hs.group})."))
    elif kex == "classic":
        findings.append(Finding(
            "high", f"Classic key exchange ({hs.group}): recorded traffic could be decrypted "
                    "by a future quantum computer. Enable X25519MLKEM768."))
    else:
        findings.append(Finding("medium", f"Unrecognised key exchange group: {hs.group}."))

    if cert == "classic":
        findings.append(Finding(
            "low", f"Classic certificate ({hs.leaf.key_type} {hs.leaf.key_detail}). "
                   "Less urgent than key exchange; plan a move to ML-DSA."))
    elif cert == "post-quantum":
        findings.append(Finding("info", f"Post-quantum certificate ({hs.leaf.key_type})."))

    if hs.protocol and hs.protocol != "TLSv1.3":
        findings.append(Finding(
            "medium", f"{hs.protocol} negotiated: hybrid key exchange needs TLS 1.3."))

    if hs.verified is False:
        findings.append(Finding("medium", f"Certificate did not verify: {hs.verify_message}."))

    if hs.leaf and hs.leaf.not_after:
        days = (hs.leaf.not_after - (now or datetime.now(timezone.utc))).days
        if days < 0:
            findings.append(Finding("high", f"Certificate expired {-days} days ago."))
        elif days < 30:
            findings.append(Finding("medium", f"Certificate expires in {days} days."))

    if kex in ("hybrid", "post-quantum") and cert == "post-quantum":
        status = READY
    elif kex in ("hybrid", "post-quantum"):
        status = PARTIAL
    else:
        status = VULNERABLE

    return Assessment(target, status, kex, cert, hs, findings)
