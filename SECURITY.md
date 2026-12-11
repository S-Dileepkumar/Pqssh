# Security Policy

## Reporting a Vulnerability

If you discover a cryptographic flaw, authentication bypass, policy enforcement bug, or memory/injection vulnerability in `pqssh`:

1. **Do not open a public GitHub issue** with exploit details.
2. Report privately to the maintainers with affected module (`src/core/crypto.ts`, `src/core/protocol.ts`, `src/core/certs.ts`, `src/core/terminal-hub.ts`, `server.ts`), minimal reproduction steps, and `pqssh.toml` policy state.
3. Reports are triaged fail-closed and patched with regression tests in `tests/pqssh.test.ts`.

## Supported Cryptographic & Hardening Controls

- **Key Encapsulation:** `ML-KEM-768` (FIPS 203), hybrid `X25519 + ML-KEM-768`, in-session ephemeral rekeying (`REKEY_REQ`/`ACK`)
- **Signatures & Certificates:** `ML-DSA-65` (FIPS 204), `SLH-DSA-SHA2-128s` (FIPS 205), composite `Ed25519 + ML-DSA-65`, short-lived ML-DSA-65 CA certs with live revocation
- **AEAD & KDF:** `ChaCha20-Poly1305` and `AES-256-GCM` with `HKDF-SHA-384` and monotonic sequence-XOR nonces
- **Vault & Operator Auth:** `Argon2id` (64 MiB, t=3, p=1) + `AES-256-GCM`, RFC 6238 TOTP 2FA, sliding-window rate limits
- **Audit & Self-Tests:** Power-on KAT self-tests (`runCryptoSelfTests`), append-only `SHA-384` audit hash chain, Prometheus `/metrics`
- **Signed Artifacts:** `/downloads/manifest.json` + `.sig` signed by host `ML-DSA-65` key and verified in `scripts/install-linux.sh`
