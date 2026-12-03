# pq-tls-scanner

[![tests](https://github.com/sel0zero/pq-tls-scanner/actions/workflows/tests.yml/badge.svg)](https://github.com/sel0zero/pq-tls-scanner/actions/workflows/tests.yml)

**English** · [Türkçe](README.tr.md)

`pqscan` checks TLS servers and reports how ready they are for post-quantum cryptography:
which key exchange they negotiate (hybrid X25519MLKEM768 or classic), what their certificate
is signed with, and what is still exposed to a future quantum computer.

Built as the follow-up to [pq-hybrid-tls-lab](https://github.com/sel0zero/pq-hybrid-tls-lab):
the lab shows how post-quantum TLS works; this tool finds the servers that don't use it yet.

> **Only scan systems you own or have written permission to test.**

## Example

```
$ pqscan localhost:8443 localhost:8444 cloudflare.com github.com --cafile lab-cas.pem
TARGET          TLS  KEY EXCHANGE    CERTIFICATE          STATUS
localhost:8443  1.3  X25519MLKEM768  ML-DSA-65 15616 bit  READY
localhost:8444  1.3  X25519          EC prime256v1        VULNERABLE
cloudflare.com  1.3  X25519MLKEM768  EC prime256v1        PARTIAL
github.com      1.3  X25519          EC prime256v1        VULNERABLE
```

Scanned on 3 December 2026. `localhost:8443` and `:8444` are the two servers from the lab.
Full report: [`examples/sample-report.md`](examples/sample-report.md) ·
JSON: [`examples/sample-report.json`](examples/sample-report.json) ·
CBOM: [`examples/sample-cbom.json`](examples/sample-cbom.json).

## What the statuses mean

| Status | Key exchange | Certificate | Meaning |
| --- | --- | --- | --- |
| **READY** | Hybrid or post-quantum | ML-DSA / SLH-DSA | Fully post-quantum |
| **PARTIAL** | Hybrid or post-quantum | Classic | Recorded traffic is protected; the certificate still has to move |
| **VULNERABLE** | Classic | Any | Traffic recorded today could be decrypted later |
| **ERROR** | — | — | No TLS session (port closed, not TLS, name not found) |

Key exchange decides the status because it is the urgent half: an attacker can record traffic
now and decrypt it once a quantum computer exists ("harvest now, decrypt later"). A forged
certificate signature only helps someone who has a quantum computer at connection time, so a
classic certificate is reported as a lower-severity finding.

## Install and use

Requires Python 3.10+ and OpenSSL **3.5 or newer** (`openssl version`).

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

pqscan example.com internal.example:8443          # table + findings
pqscan -f targets.txt --markdown report.md        # targets from a file, Markdown report
pqscan example.com --json report.json             # machine-readable report
pqscan -f targets.txt --cbom cbom.json            # CycloneDX 1.6 CBOM
pqscan -f targets.txt --fail-on-vulnerable        # exit code 2 if anything is vulnerable (CI)
```

Other options: `--cafile` (trust an extra CA, e.g. a lab CA), `--groups` (key exchange groups
to offer), `--timeout`.

## How it works

1. **probe** — runs `openssl s_client` against the target, offering
   `X25519MLKEM768:X25519:secp256r1:secp384r1` (hybrid first, like current browsers).
2. **parse** — reads the handshake summary: protocol, cipher, negotiated group, handshake
   signature and the certificate chain.
3. **classify** — decides the key exchange kind, the certificate kind and the overall status,
   and adds findings (classic key exchange, classic certificate, old TLS version, failed
   verification, certificate expiring within 30 days).
4. **report** — prints a table, and optionally writes JSON, Markdown and a
   [CycloneDX 1.6 CBOM](https://cyclonedx.org/capabilities/cbom/) (cryptography bill of
   materials): every TLS session, certificate and algorithm as a `cryptographic-asset`,
   with its NIST quantum security level (0 for RSA/ECC, 3 for ML-KEM-768 and ML-DSA-65).

Using the OpenSSL CLI keeps the tool dependency-free and its results easy to check by hand.

## Tests

```bash
python3 -m pytest -q
```

The parser and classifier are tested against **real handshakes** saved in
[`tests/fixtures/`](tests/fixtures/): the lab's post-quantum and classic servers, Cloudflare
and GitHub. New fixtures are captured with `scripts/capture-fixture.sh`, which drops the
session tickets so no per-session secrets end up in the repo.

## Limitations

- It reports the group the server **picked** from the ones offered, not every group it supports.
- TLS over TCP only (HTTPS and similar); no QUIC, no STARTTLS.
- It depends on the text format of `openssl s_client`, which can change between versions.

## Roadmap

- [x] Parse one handshake: protocol, cipher, key exchange group, certificate chain
- [x] Classify: ready / partly ready / quantum-vulnerable
- [x] Scan many targets, print a table
- [x] JSON and Markdown reports, `--fail-on-vulnerable`
- [x] CBOM (CycloneDX 1.6) output
- [x] CI with GitHub Actions (Python 3.10, 3.12, 3.13)
