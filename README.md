# pq-tls-scanner

**English** · [Türkçe](README.tr.md)

`pqscan` checks TLS servers and reports how ready they are for post-quantum cryptography:
which key exchange they negotiate (hybrid X25519MLKEM768 or classic), what their certificate
is signed with, and what is still vulnerable to a future quantum computer.

> Status: work in progress. Companion to
> [pq-hybrid-tls-lab](https://github.com/sel0zero/pq-hybrid-tls-lab), which it uses as a test target.

**Only scan systems you own or have written permission to test.**

## Requirements

- Python 3.10+
- OpenSSL **3.5 or newer** on the PATH (`openssl version`)

## Roadmap

- [ ] Parse one handshake: protocol, cipher, key exchange group, certificate
- [ ] Classify: post-quantum ready / partly ready / quantum-vulnerable
- [ ] Scan many targets, print a table
- [ ] JSON and Markdown reports
- [ ] CBOM (CycloneDX) output
- [ ] Tests against the lab servers, CI with GitHub Actions
