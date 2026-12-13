# How to Use `pqssh` — User Guide

`pqssh` provides quantum-safe remote terminal access (`ML-KEM-768`, `ML-DSA-65`, `SLH-DSA`) and live screen/command sharing between Linux PCs, servers, mobile devices, and the web dashboard — without router port forwarding.

> Need setup instructions? See **[INSTALL.md](./INSTALL.md)** or run `./install.sh` from the repository root.

---

## 1. Install & Launch in One Command

On your main host (Linux, macOS, WSL):

```bash
chmod +x requirement.sh install.sh uninstall.sh
./install.sh --start
```

This automatically verifies/installs Node.js 22+ and system prerequisites, builds the dashboard, runs FIPS 203/204/205 self-tests, installs the `pqssh` and `pqssh-server` commands, and starts the server at `http://localhost:3000` (or `http://<your-lan-ip>:3000` from other devices on your local network).

For Linux background service deployment:

```bash
sudo ./install.sh --service
```

---

## 2. First-Time Sign In

1. Open `http://localhost:3000` in your browser.
2. Create your local **Administrator Account** (username + passphrase of at least 10 characters, hashed with Argon2id).
3. **(Recommended)** Enable **Two-Factor Authentication (2FA)**:
   - Open **Settings → Two-factor**.
   - Click **Enable 2FA**, scan the QR code in your authenticator app, and confirm with a 6-digit code.
4. Switch between **Dark** (default), **Light**, or **System** theme from the user menu (bottom-left) or **Settings → Appearance**.

---

## 3. Pair a Device (Wizard or QR Pair Modal)

You can connect to `This Server (local-daemon)` right away, or pair remote Linux machines, edge nodes, and phones.

### Option A: Guided Add Device Wizard
1. Open **Devices → Add device** (or click **Add device** at the bottom of the left navigation rail).
2. Choose **Linux PC / Server**, **Android (Termux)**, **iPhone / iPad (iSH)**, or **Other / Container**, and enter a friendly name and `peer-id` (for example `linux-2`).
3. Copy or scan the generated one-line install/run command and execute it on the target device.
4. Wait on Step 3 — the wizard detects the peer automatically once it registers on `/pqssh-relay` and pins its SHA-384 host fingerprint.

### Option B: QR Code Pairing Generator (`QR Pair`)
1. Open **Devices → QR Pair**, click the **QR** icon on any device card/row, or open the Command Palette (`Ctrl/Cmd + K`) and run **Generate QR pairing code**.
2. Choose a bootstrap tab:
   - **Mobile Bootstrap:** Generates a QR code and command for either the Python Termux/iSH bridge (`pqssh-mobile-agent.py` with an optional auto-generated one-time agent token) or `pqssh observe`.
   - **Hardware / Edge:** Generates a single headless bootstrap command (`pqssh share`, `pqssh serve`, or `pqssh observe`).
   - **Pairing URI:** Generates a compact `pqssh://pair?...` URI or minimal JSON config.
3. Optional security controls inside the modal:
   - Toggle **Read-only session** (`--read-only`) to prevent remote keyboard input.
   - Toggle **Pin SHA-384 host fingerprint** (`--host-fingerprint`) to lock the QR command to a verified host key.
   - Click **Issue Temporary Pass** (`1h` / `8h` / `24h`) to mint a short-lived ML-DSA-65 certificate and download `.cert.json`.
4. Use **Copy Payload**, **Save QR (.png)**, or **Download `.pairing.json` Bundle** (includes the full transport metadata and issued certificate without bloating the QR code).

---

## 4. Connect to a Terminal in 2 Clicks

1. The **Terminal Workspace** opens as your default view.
2. Click any device card (such as **This Server (local-daemon)**) or press **`Ctrl/Cmd + T`** to pick a device and security preset:
   - **Recommended:** WebSocket gateway with quantum-safe encryption and 1 KB packet padding.
   - **Maximum privacy:** Blind relay route with dual `Ed25519 + ML-DSA-65` signatures and 2 KB padding.
   - **Fastest on local network:** Direct TCP (`:2222`) with minimal latency.
3. Expand **Advanced** only if you need to override the relay URL, enter an explicit `SHA384:` host fingerprint, change AEAD cipher (`ChaCha20-Poly1305` / `AES-256-GCM`), or force pure PQC (`--no-hybrid`).

### Working Inside the Terminal
- **Search scrollback:** `Ctrl/Cmd + Shift + F`
- **Split panes:** `Ctrl/Cmd + Shift + D` (side-by-side or stacked)
- **Quick snippets bar:** Click saved one-click commands (`pqssh-info`, `whoami`, `uname -a`) or add your own
- **Multi-line paste safety:** Pasting multiple lines prompts for confirmation before sending
- **Auto-reconnect:** Reconnects automatically with a countdown if a network drops
- **Inspect encryption & rotate keys:** Click the status badge in the bottom bar to view the cipher suite, emoji check, SHA-384 Drunken Bishop randomart, and rotate ephemeral ML-KEM-768 keys live (`REKEY_REQ`)
- **Mobile touch controls:** Use the extra-keys bar (`Esc`, `Tab`, `Ctrl+C`, arrows, `|`, `~`, `/`), pinch to zoom font size, and swipe horizontally between tabs

---

## 5. Watch & Share Live Terminals Across Devices

`pqssh` mirrors a running terminal (`Linux 1`) to observers (`Linux 2`, mobile Termux, and browser tabs) over encrypted post-quantum tunnels.

### From the CLI (`Linux 1` → `Linux 2` & Browser)
1. On **Linux 1** (host):
   ```bash
   pqssh share --id prod-shell --relay wss://<dashboard-host>/pqssh-relay --peer-id linux-1
   ```
2. On **Linux 2** or **Mobile** (observer):
   ```bash
   pqssh observe operator@linux-1 --mode relay --relay-url wss://<dashboard-host>/pqssh-relay --peer-id linux-1 --terminal prod-shell
   ```
   Add `--read-only` to watch without sending commands.

### From the Web Console
1. Click **Share** in the terminal tab strip (or press **`Ctrl/Cmd + Shift + S`**).
2. Click **Start sharing**, toggle **Can type / Read-only**, and copy the join link or CLI observe command.
3. Open the right-hand **Collaboration Drawer**:
   - **Approvals (Two-Person Lock):** High-risk commands (`sudo`, `rm -rf`, etc.) pause until a second operator clicks **Approve & Run** or **Block**.
   - **Chat:** Real-time messages and keyboard control requests between observers.
   - **Notes:** Per-session scratchpad notes.
   - **Record:** Export a redacted, ML-DSA-65 signed `.cast` asciinema recording.

---

## 6. Encrypted File Transfers (`pqscp`)

- Drag files onto the terminal canvas or open the **Files** drawer in the tab strip to stage uploads and copy the exact `pqssh scp` command:
  ```bash
  pqssh scp operator@linux-1 put ./local.txt remote.txt --mode relay --peer-id linux-1
  pqssh scp operator@linux-1 get remote.txt ./downloaded.txt --mode relay --peer-id linux-1
  ```
- Files are confined inside `<data_dir>/transfers` and verified with SHA-384 digests.

---

## 7. Keys, Allowed Users, Trusted Servers & Passes

Open **Keys & Access** from the left rail:
- **My keys:** Generate Argon2id-encrypted `ML-DSA-65`, `Ed25519 + ML-DSA-65`, `SLH-DSA`, or `ML-KEM-768` keys, rotate keys, or revoke compromised keys.
- **Allowed users:** Manage `authorized_keys` fingerprints (enable strict enforcement under **Settings → Security policy**).
- **Trusted servers:** Pin remote host `SHA384:` fingerprints (`known_hosts`) and visually compare emoji + randomart signatures.
- **Temporary passes:** Issue short-lived (default 8-hour) ML-DSA-65 certificates (`pqssh cert issue`) or revoke them immediately.

---

## 8. Keyboard Shortcuts

Press **`?`** anywhere outside the terminal input to view all shortcuts:
- `Ctrl/Cmd + K` — Open global Command Palette (jump to any device, tab, QR pairing, or view)
- `Ctrl/Cmd + T` — New terminal connection dialog
- `Ctrl/Cmd + W` — Close current terminal tab
- `Ctrl/Cmd + Shift + D` — Split terminal side-by-side
- `Ctrl/Cmd + Shift + F` — Search inside active terminal
- `Ctrl/Cmd + Shift + S` — Start live sharing for active terminal
- `?` — Show keyboard shortcuts

---

## 9. Troubleshooting

| Symptom | Fix |
| :--- | :--- |
| **Missing Node.js 22+ or system tools** | Run `./requirement.sh` (installs missing utilities & Node 22 automatically, including non-root `nvm` fallback) or `./requirement.sh --check` to inspect. |
| **NAT / Firewall blocks direct connection** | Open the **Relay ready** chip in the top bar and click **Check Network / NAT**. Use the **Recommended** or **Maximum privacy** preset to route over `/pqssh-relay`. |
| **Warning: Classical fallback permitted** | Open **Settings → Security policy** and click **Use Recommended Defaults** to enforce fail-closed PQC. |
| **Verify audit log tamper resistance** | Open **Activity** and click **Verify Log Integrity** (or run `pqssh audit verify`) to validate the SHA-384 hash chain. |
| **Run offline PQC crypto self-test** | Run `pqssh selftest` (or `npm test` in the source checkout) to verify all FIPS 203/204/205 KAT checks locally. |
