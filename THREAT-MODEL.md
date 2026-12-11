# pqssh Threat Model & Milestone Security Review

## 1. Assets, Trust Boundaries & Attackers

- **Protected Assets:** Ephemeral session keys, long-term PQC vault private keys (`.pqkey.json`), ML-DSA-65 CA signing key, audit log chain integrity (`audit_logs`), shared terminal command execution, transferred `pqscp` files, and operator credentials/TOTP secrets.
- **Trust Boundaries:**
  1. Untrusted public internet / NAT / Blind Relay / Reverse Proxy (`wss://`) <-> `PQSSH/1.0` end-to-end encrypted pipe.
  2. Authenticated remote observer session <-> Host `SharedTerminalHub` (role check, secret redaction, four-eyes approval).
  3. Remote `pqscp` / `CHAN_OPEN` peer <-> Local filesystem (`data/transfers/` confinement) & loopback network (`127.0.0.1`/`::1` only).
  4. Browser client <-> Express dashboard API (Argon2id + TOTP, `SameSite` + CSRF header checks, strict CSP).
- **Adversary Capabilities:** Passive HNDL quantum recording, active MitM attempting cipher/KEM stripping, malicious or compromised remote observer attempting secret exfiltration or `rm -rf`/`sudo`, path traversal in `pqscp`, SSRF in port forwarding, and post-compromise SQLite audit tampering.

## 2. Mitigations Across Milestones M1–M9

1. **Harvest-Now, Decrypt-Later (M1, M2):** Ephemeral `ML-KEM-768` (plus optional `X25519` hybrid combiner) via `HKDF-SHA-384`, chained periodic `rekey` ratcheting (`C-8`), and `zeroize()` of all KEM secrets.
2. **Algorithm Downgrade / Stripping (M1, M2):** `evaluatePolicyNegotiation()` fails closed against classical-only peers; `CLIENT_HELLO` algorithm lists are hashed into `transcriptHash` and signed by both host and client (`docs/HANDSHAKE-SPEC.md`, `docs/pqssh.pv`).
3. **Host & Client Forgery (M1, M2, M7):** Optional composite `Ed25519 + ML-DSA-65` dual signatures require both classical and PQC signatures to pass. Client authentication verifies `known_hosts`, `authorized_keys`, or short-lived ML-DSA-65 CA certificates checked against live CRL revocation.
4. **Remote Command & Secret Leakage (M4, M8):** `redactSecrets()` scrubs PEM keys, JWTs, bearer tokens, and `password=/api_key=` strings before observer fan-out and `.cast` recording; `detectDangerousCommand()` quarantines destructive commands until a distinct second operator approves.
5. **Filesystem Escape & SSRF (M3):** `resolveSafeTransferPath()` rejects null bytes and `..` directory escapes outside `data/transfers/`; `isAllowedLoopbackHost()` blocks non-loopback `CHAN_OPEN` destinations.
6. **Audit & Artifact Tampering (M1, M8, M9):** SQLite `audit_logs` chain sequential rows via `SHA-384`; downloadable installers and `.cast` recordings carry detached `ML-DSA-65` signatures verified via `manifest.json` before extraction.

## 3. Residual Risks & Out-of-Scope Threats

- **Compromised Host OS / Root Memory Access:** Malware with root/ptrace privileges on an endpoint while keys are unlocked in RAM cannot be defeated purely by wire-level PQC.
- **V8 GC Heap Retention:** JavaScript `Uint8Array` buffers are zeroized explicitly via `zeroize()`, but V8 strings/GC compaction cannot provide kernel `mlock(2)` guarantees.
- **Traffic Metadata Beyond Padding:** IP addresses, session duration, and coarse burst patterns remain visible at the network layer despite constant-size AEAD cells, jitter, and cover chaff.
- **Weak User Passphrases:** Offline Argon2id brute-force resistance depends on user passphrase entropy.
