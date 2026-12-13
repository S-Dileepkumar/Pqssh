# pqssh — Post-Quantum Secure Shell & Live Terminal Platform

`pqssh` is a post-quantum SSH CLI, daemon, blind ciphertext WebSocket/NAT relay gateway, live shared-terminal collaboration platform, and `xterm.js` web workspace built on standardized NIST Post-Quantum Cryptography (**FIPS 203 ML-KEM-768**, **FIPS 204 ML-DSA-65**, **FIPS 205 SLH-DSA**).

> **Installation Guide:** [INSTALL.md](./INSTALL.md) · **User Guide:** [HOW_TO_USE.md](./HOW_TO_USE.md) · **Release Guide:** [RELEASING.md](./RELEASING.md)

---

## Quickstart

### Zero-Pressure 1-Command Auto-Install (Linux / macOS / WSL / Termux)

```bash
# Automatically installs Node.js 22+ & system tools (via requirement.sh),
# builds pqssh, configures local secrets/policy, runs PQC self-tests, and adds `pqssh` + `pqssh-server`:
chmod +x requirement.sh install.sh uninstall.sh
./install.sh

# Or install and launch the dashboard + relay + PQC daemon immediately:
./install.sh --start

# Or install as a hardened systemd background service (Linux):
sudo ./install.sh --service
```

Run `./requirement.sh --check` anytime to inspect prerequisites or `./uninstall.sh` to remove.

### Manual Development Run

```bash
# 1. Check/install requirements & npm dependencies
./requirement.sh && npm install

# 2. Run power-on PQC known-answer self-tests (KAT)
npm run pqssh -- selftest

# 3. Start the daemon & web dashboard (port 3000 HTTP/WSS/relay, TCP :2222, STUN :3478)
npm run dev

# 4. Generate Argon2id-encrypted PQC keys via CLI
npm run pqssh -- keygen --type all --owner operator --passphrase "strong-passphrase"

# 5. Connect over pure PQC (--no-hybrid) with 1024B packet padding via WebSocket or Blind Relay
npm run pqssh -- connect operator@127.0.0.1 --mode ws --url ws://127.0.0.1:3000/pqssh --no-hybrid --exec "pqssh-info"
npm run pqssh -- connect operator@127.0.0.1 --mode relay --relay-url ws://127.0.0.1:3000/pqssh-relay --peer-id local-daemon --exec "ping"

# 6. Issue & verify a short-lived ML-DSA-65 CA certificate (8h TTL)
npm run pqssh -- cert issue --principals operator --ttl 8 --out operator.cert.json
npm run pqssh -- cert verify operator.cert.json --principal operator

# 7. Encrypted file transfer (pqscp) & confined loopback port forwarding (-L)
npm run pqssh -- scp operator@127.0.0.1 put ./local.txt remote.txt --mode ws --url ws://127.0.0.1:3000/pqssh

# 8. Live shared terminal collaboration (Linux 1 -> Linux 2 + Mobile + Web Console)
npm run pqssh -- share --id prod-shell --relay ws://127.0.0.1:3000/pqssh-relay --peer-id linux1
npm run pqssh -- observe operator@127.0.0.1 --mode relay --relay-url ws://127.0.0.1:3000/pqssh-relay --peer-id linux1 --room prod-shell

# 9. Verify SHA-384 audit ledger & run automated test suite
npm run pqssh -- audit verify
npm test
```

---

## Web Interface & Architecture Overview

The web dashboard is designed **terminal-first** under a strict Content Security Policy (all fonts via `@fontsource-variable/*`, QR code generation via `qrcode`, and `xterm.js` addons bundled locally with zero external CDN requests):

- **Terminal Workspace (`src/components/terminal/`):**
  - Powered by `@xterm/xterm` (`FitAddon`, `SearchAddon`, `WebLinksAddon`, `WebglAddon` with `CanvasAddon` fallback), 10,000-line scrollback, copy-on-select, multi-line paste confirmation, pinch-to-zoom, and automatic reconnect countdown.
  - Multi-tab strip with drag reordering, middle-click close, inline rename, side-by-side / top-bottom split panes, quick command snippets, mobile extra-keys bar, and zen/fullscreen mode.
  - Calm bottom status bar opening a **Connection Details Drawer** with suite info, SHA-384 host fingerprint + emoji/Drunken Bishop randomart, and one-click in-session key rotation (`REKEY_REQ`).
  - Live **Share Popover** + **Collaboration Drawer** (Two-Person Approvals, Live Chat, Scratchpad Notes, Signed `.cast` Recordings) and **Files Drawer** (`pqscp`).
- **App Shell & Navigation (`src/components/AppShell.tsx`, `src/lib/store.tsx`):**
  - Collapsible/pinnable left icon rail (`Terminal`, `Devices`, `Sessions`, `Activity`, `Keys & Access`, `Settings`), mobile bottom bar + sheet, global Command Palette (`Ctrl/Cmd+K`), Keyboard Shortcuts overlay (`?`), Dark/Light/System theme persistence, and notifications popover.
- **Devices, QR Pairing & Network Health (`src/components/devices/`):**
  - 3-step guided **Add Device Wizard** with platform commands, local QR pairing code, and live peer polling; dedicated **QR Pair Generator Modal** (`Mobile Bootstrap`, `Hardware / Edge`, `Pairing URI`, fingerprint pinning, one-time tokens, temporary `ML-DSA-65` passes, `.png` / `.pairing.json` / `.cert.json` exports); and interactive **Connection & Network Health** diagnostics (`STUN` / `UDP P2P` / `/pqssh-relay`).
- **Sessions, Activity, Keys & Settings (`src/components/*View.tsx`):**
  - Live session monitor + Session Details Drawer, SHA-384 hash-chain Activity Log inspector, segmented Keys & Access console (`My keys`, `Allowed users`, `Trusted servers`, `Temporary passes`), and tabbed Settings with TOTP QR enrollment, KAT self-tests, and `BenchmarksPanel`.

---

## Backend Milestones (M1–M9)

| Milestone | Scope Implemented | Primary Modules |
| :--- | :--- | :--- |
| **M1** | PQC Handshake (`ML-KEM-768`, `ML-DSA-65`, `SLH-DSA`), AEAD Record Layer, Argon2id Vault, `known_hosts`, `authorized_keys`, SHA-384 Audit Chain | `src/core/crypto.ts`, `src/core/store.ts`, `src/core/protocol.ts` |
| **M2** | Transcript-bound Downgrade Proof, Composite `Ed25519 + ML-DSA-65`, Power-on KAT Self-Tests, In-Session Ephemeral Rekeying (`REKEY_REQ`/`ACK`) | `src/core/crypto.ts`, `src/core/protocol.ts`, `docs/HANDSHAKE-SPEC.md`, `docs/pqssh.pv` |
| **M3** | Channel Multiplexing, Confined Loopback Port Forwarding (`CHAN_OPEN`/`DATA`), Resumable SHA-384 `pqscp` File Transfer (`FILE_PUT`/`GET`) | `src/core/protocol.ts`, `bin/pqssh.ts` |
| **M4** | Live Shared Terminal (`pqssh share` / `observe`), Observer Roles (`owner`/`driver`/`observer`), Four-Eyes Command Approval, Chat Sidebar, Secret Redaction | `src/core/terminal-hub.ts`, `src/components/terminal/` |
| **M5** | STUN Discovery (`:3478`), UDP P2P Hole-Punching, Blind Ciphertext WebSocket Relay (`/pqssh-relay`), Constant-Size AEAD Padding, Jitter & Cover Chaff | `src/core/nat.ts`, `gateway/pqssh_ws_gateway.ts` |
| **M6** | Hardened Operator Dashboard (Argon2id + RFC 6238 TOTP 2FA, Sliding-Window Rate Limiting, CSP/SameSite Headers, xterm.js Workspace, Audit Viewer) | `server.ts`, `src/components/` |
| **M7** | Short-Lived ML-DSA-65 CA Certificates (`pqc_certs`), Principal + Expiry Verification, Instant Serial/Fingerprint Revocation | `src/core/certs.ts`, `src/components/KeysView.tsx` |
| **M8** | Asciicast v2 Signed Session Recordings (`.cast` + ML-DSA-65 Signature), Secret Redaction, Prometheus `/metrics` & CNSA 2.0 Compliance Matrix | `src/core/daemon.ts`, `src/components/SettingsView.tsx`, `deploy/prometheus-pqssh.yml` |
| **M9** | Signed Download Manifest (`/downloads/manifest.json` + `.sig`), Verified `install-linux.sh`, Systemd Unit, Nginx Proxy Config, `Dockerfile` | `scripts/install-linux.sh`, `Dockerfile`, `deploy/` |

---

## Security-Review Checklist

- [x] **Fail Closed on Classical-Only Offers:** `evaluatePolicyNegotiation` rejects classical suites by default and writes `policy_exception` to the SHA-384 audit chain.
- [x] **Host Key Pinning Before Encapsulation:** `CLIENT_KEX_AUTH` only runs after `SERVER_HELLO` host fingerprint + PQC signature verify cleanly.
- [x] **Zeroization & Constant-Time Comparisons:** `zeroize()` overwrites ephemeral shared secrets and private key buffers; token/MAC checks use `crypto.timingSafeEqual`.
- [x] **Confinement & SSRF Prevention:** `pqscp` strictly confines paths inside `<data_dir>/transfers`; `CHAN_OPEN` allows loopback targets (`127.0.0.1` / `::1`) only.
- [x] **Dashboard & Artifact Verification:** Argon2id passwords, RFC 6238 TOTP, rate limiting, security headers, strict local asset bundling, and ML-DSA-65 signed downloadable bundles (`manifest.json` SHA-384 check).

---

## Known Limitations & Pending Web Endpoints

1. **JavaScript/Node.js Runtime Memory Management:** Running in V8/Node.js provides `Buffer.fill(0)` zeroization (`zeroize()`), but cannot guarantee OS-level `mlock(2)` page locking or prevent V8 GC heap copies of short-lived strings; native production deployments requiring FIPS 140-3 Level 2+ RAM isolation should pair with an `mlock`-backed Rust/C agent (`liboqs` / `PQClean`).
2. **Hardware Security Modules:** PKCS#11 smartcards, TPM 2.0, YubiKey PIV, Android Keystore, and iOS Secure Enclave bindings are represented via software-wrapped Argon2id + AES-256-GCM vaults and short-lived certs in this Node.js build.
3. **Draft / Alternate Transports & Primitives:** Standardized FIPS 203 (`ML-KEM-768`), FIPS 204 (`ML-DSA-65`), and FIPS 205 (`SLH-DSA-SHA2-128s`) are shipped; draft HQC, FIPS 206 (`FN-DSA`), native QUIC, and Tor `.onion` pluggable transports are not bundled.
4. **Stubbed Web UI Controls Requiring Future Backend Endpoints (`TODO`):**
   - Browser-native file browser/upload (`GET /api/pipe/:id/files`, `POST /api/pipe/:id/files`): staged in `FilesDrawer.tsx` with a copyable `pqssh scp` fallback command.
   - Server-enforced observer kick (`POST /api/terminals/:id/observers/:sessionId/kick`) and expiring web share invite tokens (`POST /api/terminals/:id/invites`): UI controls stubbed in `SharePopover.tsx`.

---

## License

Apache-2.0 — see [LICENSE](./LICENSE).
