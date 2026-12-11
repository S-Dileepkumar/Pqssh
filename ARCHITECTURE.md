# pqssh Architecture & Per-Milestone Design Notes

## 1. Implementation Stack & Rationale

- **Core Daemon, Wire Protocol, & CLI (`TypeScript / Node.js v22`)**:
  - Uses `@noble/post-quantum` for **FIPS 203 (`ML-KEM-768`)**, **FIPS 204 (`ML-DSA-65`)**, and **FIPS 205 (`SLH-DSA-SHA2-128s`)** alongside Node.js `crypto` (`X25519`, `Ed25519`, `ChaCha20-Poly1305`, `AES-256-GCM`, `HKDF-SHA-384`), `hash-wasm` (`Argon2id`), and built-in `node:sqlite` (WAL mode).
  - *Why this stack*: Delivers deterministic, zero-native-build FIPS 203/204/205 primitives inside a unified daemon hosting TCP (`:2222`), WebSocket (`wss://.../pqssh`), blind encrypted relay (`/pqssh-relay`), STUN (`:3478`), UDP P2P, Prometheus `/metrics`, and the React operator console.

## 2. File Layout & Separation of Concerns (`E-1`)

- **Crypto Core (`src/core/crypto.ts`, `src/core/certs.ts`)**: KEM/signature primitives, composite `Ed25519+ML-DSA-65`, `HKDF-SHA-384`, AEAD framing, `zeroize()`, `runCryptoSelfTests()`, Argon2id vault wrapping, ML-DSA-65 CA cert issue/verify.
- **Policy & Storage (`src/core/policy.ts`, `src/core/store.ts`)**: Fail-closed negotiation, TOML persistence, SQLite WAL tables (`sessions`, `audit_logs`, `managed_keys`, `authorized_keys`, `known_hosts`, `pqc_certs`) with SHA-384 hash chaining.
- **Protocol & Collaboration (`src/core/protocol.ts`, `src/core/terminal-hub.ts`)**: `PQSSH/1.0` handshake, rekey ratcheting, `pqscp`, loopback forwarding channels, shared terminal rooms, secret redaction, four-eyes approval, and asciicast v2 export.
- **Transports & NAT (`src/core/nat.ts`, `gateway/pqssh_ws_gateway.ts`, `agent/pqssh_mobile_agent.py`)**: STUN server/client, chunked UDP P2P transport, PQC-signed blind ciphertext relay, and `PQSSH-AGENT/1.0` mobile bridge.
- **Daemon & Dashboard (`src/core/daemon.ts`, `server.ts`, `src/components/`)**: Orchestration, compliance controls, Prometheus metrics, signed download manifest, and React + WebSocket UI.

## 3. Cryptographic Handshake & Rekeying (`PQSSH/1.0`)

See [docs/HANDSHAKE-SPEC.md](./docs/HANDSHAKE-SPEC.md) for byte-level wire definitions and [docs/pqssh.pv](./docs/pqssh.pv) for the ProVerif formal model.

1. **Transcript-Bound Negotiation (M1/M2)**: `CLIENT_HELLO` and `SERVER_HELLO` are committed to SHA-384 and signed by the host key before `ML-KEM-768` encapsulation.
2. **Mutual Authentication (M1/M2/M7)**: `CLIENT_KEX_AUTH` verifies either a fingerprint in `authorized_keys` or a non-expired, non-revoked short-lived `ML-DSA-65` CA certificate matching the target `username` principal.
3. **In-Session Ratcheting (M2)**: `REKEY_REQ` -> `REKEY_CHALLENGE` -> `REKEY_FINISH` -> `REKEY_ACK` rotates directional AEAD keys and resets sequence numbers atomically using fresh ephemeral ML-KEM-768 encapsulation chained to `prevSessionBinding`.

## 4. Multiplexing, Collaboration, Relay & Packaging (M3–M9)

- **M3 (`pqscp` & `-L` forwarding)**: `FILE_PUT`/`FILE_GET` enforce `data/transfers/` confinement and SHA-384 integrity; `CHAN_OPEN`/`CHAN_DATA` restrict TCP forwards to loopback `127.0.0.1` / `::1`.
- **M4 (`SharedTerminalHub`)**: Mirrors host PTY/stream to Linux/mobile/browser observers, filters output and chat with `redactSecrets()`, enforces `owner`/`driver`/`observer` roles, holds dangerous commands (`rm -rf`, `sudo`, etc.) in a second-operator four-eyes queue, and exports ML-DSA-65 signed `.cast` recordings.
- **M5 (`nat.ts`)**: Blind WebSocket relay verifies PQC host registration proofs and never sees plaintext; optional CSPRNG packet padding, timing jitter, and cover-traffic chaff protect against traffic analysis.
- **M6–M9 (Dashboard, Certs, Compliance, Signed Downloads)**: Dashboard provides Argon2id + TOTP 2FA, sliding-window lockouts, compliance posture (`GET /api/compliance`), `/metrics`, and ML-DSA-65 signed downloads verified by `scripts/install-linux.sh`.
