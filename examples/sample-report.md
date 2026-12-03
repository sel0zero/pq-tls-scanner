# Post-quantum TLS readiness report

Scanned 4 target(s) on 2026-12-03 12:31 UTC with pqscan 0.1.0.

**Quantum-vulnerable:** 2 · **Partly ready:** 1 · **Ready:** 1

| Target | TLS | Key exchange | Certificate | Status |
| --- | --- | --- | --- | --- |
| localhost:8444 | 1.3 | X25519 | EC prime256v1 | Quantum-vulnerable |
| github.com | 1.3 | X25519 | EC prime256v1 | Quantum-vulnerable |
| cloudflare.com | 1.3 | X25519MLKEM768 | EC prime256v1 | Partly ready |
| localhost:8443 | 1.3 | X25519MLKEM768 | ML-DSA-65 15616 bit | Ready |

## Findings

### localhost:8444 — Quantum-vulnerable

- **high**: Classic key exchange (X25519): recorded traffic could be decrypted by a future quantum computer. Enable X25519MLKEM768.
- **low**: Classic certificate (EC prime256v1). Less urgent than key exchange; plan a move to ML-DSA.

### github.com — Quantum-vulnerable

- **high**: Classic key exchange (X25519): recorded traffic could be decrypted by a future quantum computer. Enable X25519MLKEM768.
- **low**: Classic certificate (EC prime256v1). Less urgent than key exchange; plan a move to ML-DSA.

### cloudflare.com — Partly ready

- **info**: Post-quantum key exchange (X25519MLKEM768).
- **low**: Classic certificate (EC prime256v1). Less urgent than key exchange; plan a move to ML-DSA.

### localhost:8443 — Ready

- **info**: Post-quantum key exchange (X25519MLKEM768).
- **info**: Post-quantum certificate (ML-DSA-65).

## What the statuses mean

- **Quantum-vulnerable**: Classic key exchange. Traffic recorded today could be decrypted by a future quantum computer (harvest now, decrypt later).
- **Partly ready**: Post-quantum key exchange, classic certificate. Recorded traffic is protected; the certificate still needs to move to ML-DSA.
- **Ready**: Post-quantum key exchange and a post-quantum certificate.
- **Error**: No TLS session could be made.
