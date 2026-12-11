#!/usr/bin/env bash
set -euo pipefail

TMP_DEMO=$(mktemp -d)
trap 'rm -rf "$TMP_DEMO"' EXIT

export PQSSH_CONFIG="$TMP_DEMO/pqssh.toml"
export PQSSH_PASSPHRASE="demo-strong-passphrase"

echo "=== 1. Generating Argon2id-encrypted ML-KEM-768, ML-DSA-65, and SLH-DSA keys ==="
npx tsx bin/pqssh.ts keygen --type all --owner demo --label ci-demo

echo "=== 2. Running Handshake Benchmarks (PQC vs Classical) ==="
npx tsx bin/pqssh.ts benchmark

echo "=== 3. Running Unit + Loopback/WebSocket Integration & Audit Tamper Tests ==="
npx tsx tests/pqssh.test.ts

echo "=== 4. Checking Python 3 Mobile Reference Agent syntax ==="
python3 -m py_compile agent/pqssh_mobile_agent.py

echo "=== All pqssh acceptance checks passed ==="
