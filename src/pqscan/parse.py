"""Turns the text output of `openssl s_client` into structured data.

openssl prints a human-readable summary of each handshake. This module picks out the
lines we need with regular expressions; it does not judge whether anything is secure
(that is classify.py's job).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class Certificate:
    """One certificate from the "Certificate chain" section."""

    subject: str
    issuer: str
    key_type: str          # "EC", "RSA", "ML-DSA-65", ...
    key_detail: str        # "prime256v1", "2048 bit", "15616 bit", ...
    signature: str         # "ecdsa-with-SHA256", "ML-DSA-65", ...
    not_after: datetime | None = None


@dataclass
class Handshake:
    """What one TLS handshake negotiated."""

    connected: bool
    error: str | None = None
    protocol: str | None = None        # "TLSv1.3"
    cipher: str | None = None          # "TLS_AES_256_GCM_SHA384"
    group: str | None = None           # key exchange: "X25519MLKEM768", "X25519", ...
    peer_signature: str | None = None  # handshake signature: "mldsa65", "ecdsa_secp256r1_sha256"
    verified: bool | None = None       # did the certificate chain verify?
    verify_message: str | None = None
    bytes_read: int | None = None
    bytes_written: int | None = None
    chain: list[Certificate] = field(default_factory=list)

    @property
    def leaf(self) -> Certificate | None:
        """The server's own certificate (first in the chain)."""
        return self.chain[0] if self.chain else None


# Errors openssl prints when no TLS session could be made, most specific first.
_ERRORS = [
    ("Connection refused", "connection refused (nothing listening on that port)"),
    ("Name or service not known", "host name could not be resolved"),
    ("nodename nor servname", "host name could not be resolved"),
    ("Connection timed out", "connection timed out"),
    ("alert handshake failure", "handshake failure (no common TLS settings)"),
    ("alert protocol version", "server does not support the offered TLS versions"),
    ("wrong version number", "not a TLS server on that port"),
]

_DATE_FORMAT = "%b %d %H:%M:%S %Y GMT"   # e.g. "Feb  1 23:47:08 2027 GMT"


def parse_s_client(output: str) -> Handshake:
    """Parse the full stdout+stderr of one `openssl s_client` run."""
    # Session tickets may follow the summary; they repeat fields we don't want.
    output = output.split("Post-Handshake New Session Ticket", 1)[0]

    if "CONNECTED(" not in output or "Cipher is (NONE)" in output:
        return Handshake(connected=False, error=_find_error(output))

    hs = Handshake(connected=True)

    if m := re.search(r"^New, (\S+), Cipher is (\S+)", output, re.M):
        hs.protocol, hs.cipher = m.group(1), m.group(2)

    # OpenSSL 3.5+ prints the TLS 1.3 group on its own line; older output and
    # TLS 1.2 show it as the "temp key".
    if m := re.search(r"^Negotiated TLS1\.3 group: (\S+)", output, re.M):
        hs.group = m.group(1)
    elif m := re.search(r"^(?:Peer|Server) Temp Key: ([^,\s]+)", output, re.M):
        hs.group = m.group(1)

    if m := re.search(r"^Peer signature type: (\S+)", output, re.M):
        hs.peer_signature = m.group(1)

    if m := re.search(r"^Verification: (.+)$", output, re.M):
        hs.verify_message = m.group(1).strip()
        hs.verified = hs.verify_message == "OK"

    if m := re.search(r"SSL handshake has read (\d+) bytes and written (\d+) bytes", output):
        hs.bytes_read, hs.bytes_written = int(m.group(1)), int(m.group(2))

    hs.chain = _parse_chain(output)
    return hs


def _find_error(output: str) -> str:
    for needle, message in _ERRORS:
        if needle in output:
            return message
    last = [line for line in output.strip().splitlines() if line.strip()]
    return last[-1].strip() if last else "no output from openssl"


def _parse_chain(output: str) -> list[Certificate]:
    """Read the "Certificate chain" block:

     0 s:CN=localhost
       i:CN=PQ Lab Root CA (mldsa)
       a:PKEY: ML-DSA-65, 15616 (bit); sigalg: ML-DSA-65
       v:NotBefore: Dec  3 10:36:57 2026 GMT; NotAfter: Mar  3 10:36:57 2027 GMT
    """
    # The block ends at a line that is exactly "---". (With -showcerts, PEM lines such
    # as "-----BEGIN CERTIFICATE-----" also start with dashes, so match the whole line.)
    block = re.search(r"^Certificate chain\n(.*?)^---$", output, re.M | re.S)
    if not block:
        return []

    certs = []
    for entry in re.split(r"^\s*\d+ s:", block.group(1), flags=re.M)[1:]:
        lines = entry.splitlines()
        cert = Certificate(subject=lines[0].strip(), issuer="", key_type="?",
                           key_detail="", signature="?")
        for line in lines[1:]:
            line = line.strip()
            if line.startswith("i:"):
                cert.issuer = line[2:]
            elif m := re.match(r"a:PKEY: ([^,;]+),?\s*(.*?); sigalg: (\S+)", line):
                cert.key_type = m.group(1).strip()
                cert.key_detail = m.group(2).replace(" (bit)", " bit").strip("() ")
                cert.signature = m.group(3)
            elif m := re.search(r"NotAfter: (.+? GMT)", line):
                cert.not_after = datetime.strptime(m.group(1), _DATE_FORMAT).replace(
                    tzinfo=timezone.utc)
        certs.append(cert)
    return certs
