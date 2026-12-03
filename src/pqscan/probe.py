"""Runs one TLS handshake against a target using the openssl command-line tool."""
from __future__ import annotations

import subprocess

from .parse import Handshake, parse_s_client

# Offered in this order: hybrid post-quantum first, then classic fallbacks, the way
# browsers do. The server picks one; what it picks is what we report.
DEFAULT_GROUPS = "X25519MLKEM768:X25519:secp256r1:secp384r1"


def split_target(target: str) -> tuple[str, int]:
    """"example.com" -> ("example.com", 443); "localhost:8443" -> ("localhost", 8443)."""
    host, sep, port = target.rpartition(":")
    if not sep:
        return target, 443
    if not port.isdigit():
        raise ValueError(f"invalid port in target: {target}")
    return host, int(port)


def probe(target: str, groups: str = DEFAULT_GROUPS, cafile: str | None = None,
          timeout: float = 15) -> Handshake:
    host, port = split_target(target)
    cmd = ["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host,
           "-groups", groups]
    if cafile:
        cmd += ["-CAfile", cafile]
    try:
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, timeout=timeout)
    except FileNotFoundError:
        return Handshake(connected=False, error="openssl not found on PATH")
    except subprocess.TimeoutExpired:
        return Handshake(connected=False, error=f"no answer within {timeout:g} s")
    return parse_s_client(result.stdout + result.stderr)
