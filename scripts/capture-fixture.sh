#!/usr/bin/env bash
# Saves the raw output of one `openssl s_client` handshake as a test fixture.
# The parser is written and tested against these real outputs.
# Usage: scripts/capture-fixture.sh <host[:port]> <name> [cafile]
#   scripts/capture-fixture.sh localhost:8443 lab-mldsa-hybrid ../pq-hybrid-tls-lab/out/pki-mldsa/ca.crt
#   scripts/capture-fixture.sh cloudflare.com cloudflare
set -euo pipefail

TARGET="$1"
NAME="$2"
CAFILE="${3:-}"

HOST="${TARGET%%:*}"
PORT="${TARGET##*:}"
[ "$PORT" = "$TARGET" ] && PORT=443   # no port given -> HTTPS default

# The same groups pqscan will offer: hybrid first, then classic fallbacks.
ARGS=(-connect "$HOST:$PORT" -servername "$HOST" -showcerts
      -groups X25519MLKEM768:X25519:secp256r1:secp384r1)
[ -n "$CAFILE" ] && ARGS+=(-CAfile "$CAFILE")

mkdir -p tests/fixtures
OUT="tests/fixtures/$NAME.txt"
# Keep only the handshake summary: cut the session tickets that follow it,
# since they carry per-session secrets (Resumption PSK) we never publish.
timeout 15 openssl s_client "${ARGS[@]}" </dev/null 2>&1 \
  | sed '/^Post-Handshake New Session Ticket/,$d' >"$OUT" || true
echo "saved $OUT ($(wc -l <"$OUT") lines)"
