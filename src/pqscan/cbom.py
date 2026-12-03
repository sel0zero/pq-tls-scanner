"""Writes scan results as a CBOM: a CycloneDX 1.6 Cryptography Bill of Materials.

A CBOM lists the cryptography a system uses as "cryptographic-asset" components, so that
an organisation can see what has to move to post-quantum algorithms. For every target we
record three kinds of asset:

  protocol     - the TLS session (version and cipher suite), pointing to its algorithms
  certificate  - the server certificate, pointing to its signature algorithm
  algorithm    - each algorithm seen (key exchange, signature, symmetric cipher), listed once

nistQuantumSecurityLevel follows NIST's categories: 1 = as hard to break as AES-128,
3 = AES-192, 5 = AES-256; 0 = broken by a quantum computer (RSA, ECC).
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from . import __version__
from .classify import Assessment

# name openssl prints -> (asset name, primitive, extra algorithmProperties)
ALGORITHMS = {
    # key exchange
    "X25519MLKEM768": ("X25519MLKEM768", "kem", {"parameterSetIdentifier": "768",
                                                 "nistQuantumSecurityLevel": 3}),
    "SecP256r1MLKEM768": ("SecP256r1MLKEM768", "kem", {"parameterSetIdentifier": "768",
                                                       "nistQuantumSecurityLevel": 3}),
    "SecP384r1MLKEM1024": ("SecP384r1MLKEM1024", "kem", {"parameterSetIdentifier": "1024",
                                                         "nistQuantumSecurityLevel": 5}),
    "X25519": ("X25519", "key-agree", {"curve": "Curve25519", "nistQuantumSecurityLevel": 0}),
    "secp256r1": ("ECDH-P256", "key-agree", {"curve": "secp256r1", "nistQuantumSecurityLevel": 0}),
    "prime256v1": ("ECDH-P256", "key-agree", {"curve": "secp256r1", "nistQuantumSecurityLevel": 0}),
    "secp384r1": ("ECDH-P384", "key-agree", {"curve": "secp384r1", "nistQuantumSecurityLevel": 0}),
    # certificate signatures
    "ML-DSA-44": ("ML-DSA-44", "signature", {"parameterSetIdentifier": "44",
                                             "nistQuantumSecurityLevel": 2}),
    "ML-DSA-65": ("ML-DSA-65", "signature", {"parameterSetIdentifier": "65",
                                             "nistQuantumSecurityLevel": 3}),
    "ML-DSA-87": ("ML-DSA-87", "signature", {"parameterSetIdentifier": "87",
                                             "nistQuantumSecurityLevel": 5}),
    "ecdsa-with-SHA256": ("ECDSA-SHA256", "signature", {"nistQuantumSecurityLevel": 0}),
    "ecdsa-with-SHA384": ("ECDSA-SHA384", "signature", {"nistQuantumSecurityLevel": 0}),
    "sha256WithRSAEncryption": ("RSA-SHA256", "signature", {"nistQuantumSecurityLevel": 0}),
    "sha384WithRSAEncryption": ("RSA-SHA384", "signature", {"nistQuantumSecurityLevel": 0}),
    # TLS 1.3 cipher suites -> their symmetric cipher
    "TLS_AES_128_GCM_SHA256": ("AES-128-GCM", "ae", {"mode": "gcm", "nistQuantumSecurityLevel": 1}),
    "TLS_AES_256_GCM_SHA384": ("AES-256-GCM", "ae", {"mode": "gcm", "nistQuantumSecurityLevel": 5}),
    "TLS_CHACHA20_POLY1305_SHA256": ("ChaCha20-Poly1305", "ae", {}),
}


def _algorithm(name: str) -> tuple[str, dict]:
    """Return (bom-ref, component) for an algorithm name as openssl prints it."""
    asset, primitive, extra = ALGORITHMS.get(name, (name, "unknown", {}))
    ref = f"crypto/algorithm/{asset}"
    component = {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": asset,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {"primitive": primitive, **extra},
        },
    }
    return ref, component


def to_cbom(results: list[Assessment], scanned_at: datetime | None = None) -> str:
    scanned_at = scanned_at or datetime.now(timezone.utc)
    algorithms: dict[str, dict] = {}   # bom-ref -> component, each algorithm listed once
    components: list[dict] = []

    def use(name: str | None) -> str | None:
        if not name:
            return None
        ref, component = _algorithm(name)
        algorithms.setdefault(ref, component)
        return ref

    for a in results:
        hs = a.handshake
        if not hs.connected:
            continue

        kex_ref, cipher_ref = use(hs.group), use(hs.cipher)
        suite = {"name": hs.cipher or "unknown",
                 "algorithms": [r for r in (kex_ref, cipher_ref) if r]}
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto/protocol/{a.target}",
            "name": f"TLS {(hs.protocol or '').replace('TLSv', '')} on {a.target}".strip(),
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": {
                    "type": "tls",
                    "version": (hs.protocol or "").replace("TLSv", ""),
                    "cipherSuites": [suite],
                },
            },
            "properties": [{"name": "pqscan:status", "value": a.status},
                           {"name": "pqscan:key-exchange", "value": a.kex}],
        })

        if hs.leaf:
            cert = {"subjectName": hs.leaf.subject, "issuerName": hs.leaf.issuer,
                    "certificateFormat": "X.509"}
            if hs.leaf.not_after:
                cert["notValidAfter"] = hs.leaf.not_after.isoformat()
            if sig_ref := use(hs.leaf.signature):
                cert["signatureAlgorithmRef"] = sig_ref
            components.append({
                "type": "cryptographic-asset",
                "bom-ref": f"crypto/certificate/{a.target}",
                "name": f"Certificate {hs.leaf.subject} ({a.target})",
                "cryptoProperties": {"assetType": "certificate",
                                     "certificateProperties": cert},
                "properties": [{"name": "pqscan:certificate", "value": a.cert}],
            })

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": scanned_at.isoformat(timespec="seconds"),
            "tools": {"components": [{"type": "application", "name": "pqscan",
                                      "version": __version__}]},
        },
        "components": components + sorted(algorithms.values(), key=lambda c: c["name"]),
    }
    return json.dumps(bom, indent=2, ensure_ascii=False) + "\n"
