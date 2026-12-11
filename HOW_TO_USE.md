# How to Use `pqssh`

`pqssh` gives you quantum-safe remote terminal access and live screen/command sharing between Linux PCs, mobile devices, and the web dashboard — without router port forwarding.

---

## 1. First-Time Sign In

1. Start the server (or open your hosted dashboard URL on port `3000`):
   ```bash
   npm run dev
   ```
2. On first visit, create your local **Administrator Account** (username + passphrase of at least 10 characters, hashed with Argon2id).
3. **(Recommended)** Enable **Two-Factor Authentication (2FA)**:
   - Open **Settings → Two-factor**.
   - Click **Enable 2FA**, scan the QR code in your authenticator app, and verify with a 6-digit code.
4. Click **Theme** inside the user menu (bottom-left) or **Settings → Appearance** to switch between **Dark** (default), **Light**, or **System**.

---

## 2. Pair a Linux PC or Mobile Device

You only need to install the agent on machines you want to reach or share.

### Option A: Guided Wizard in the Dashboard
1. Click **Add device** at the bottom of the left rail (or go to **Devices → Add device**).
2. Choose **Linux PC / Server**, **Android (Termux)**, or **iPhone / iPad (iSH)** and give it a friendly name (e.g., `linux-2`).
3. Copy the one-line command (or scan the QR code on your phone) and run it on the target device:
   - **Linux:**
     ```bash
     curl -fsSL https://<your-dashboard>/downloads/pqssh-install.sh | bash
     pqssh share --relay wss://<your-dashboard>/pqssh-relay --peer-id linux-2
     ```
   - **Android (Termux) / Mobile Python:**
     ```bash
     curl -fsSL https://<your-dashboard>/downloads/pqssh-mobile-agent.py -o pqssh-agent.py
     python3 pqssh-agent.py
     ```
4. The wizard automatically detects the device when it joins the blind relay and lets you open a terminal in one click.

---

## 3. Connect to a Terminal in 2 Clicks

1. The **Terminal Workspace** opens as your landing page.
2. Click any device tile (for example **This Server (local-daemon)**) — or press **`Ctrl/Cmd + T`** to pick a device and choose a preset:
   - **Recommended:** Browser WebSocket gateway with quantum-safe encryption and 1 KB packet padding.
   - **Maximum privacy:** Blind relay route with dual Ed25519 + ML-DSA-65 signatures and 2 KB stealth padding.
   - **Fastest on local network:** Direct TCP (`:2222`) with minimal latency.
3. Expand **Advanced** only if you need to override the relay URL, pin an explicit `SHA384:` host fingerprint, change cipher (`ChaCha20-Poly1305` / `AES-256-GCM`), or switch to pure PQC (`--no-hybrid`).

### Working Inside the Terminal
- **Search scrollback:** `Ctrl/Cmd + Shift + F`
- **Split side-by-side:** `Ctrl/Cmd + Shift + D` (or use the split buttons in the tab strip)
- **Quick commands bar:** Click saved one-click snippets (`pqssh-info`, `whoami`, `uname -a`) or add your own custom snippets
- **Multi-line paste safety:** Pasting multiple lines prompts a confirmation modal before running
- **Auto-reconnect:** If a network drops, `pqssh` counts down and reconnects automatically
- **Inspect encryption:** Click the status badge in the bottom status bar (e.g., **Quantum-safe connection · Verified**) to view the cipher suite, visual emoji fingerprint check, SHA-384 randomart, and rotate session keys live
- **Mobile users:** Use the on-screen extra-keys bar (`Esc`, `Tab`, `Ctrl+C`, arrows, `|`, `~`, `/`), pinch to zoom font size, and swipe horizontally between tabs

---

## 4. Watch & Share Live Terminals Across Devices

`pqssh` mirrors a running terminal (`Linux 1`) to observers (`Linux 2`, mobile Termux, and the web browser) over encrypted post-quantum tunnels.

### From the CLI (`Linux 1` -> `Linux 2` & Browser)
1. On **Linux 1** (host):
   ```bash
   pqssh share --id prod-shell --relay wss://<host>/pqssh-relay --peer-id linux-1
   ```
2. On **Linux 2** or **Mobile** (observer):
   ```bash
   pqssh observe operator@linux-1 --mode relay --relay-url wss://<host>/pqssh-relay --peer-id linux-1 --terminal prod-shell
   ```
   Add `--read-only` to allow watching without sending commands.

### From the Web Console
1. Click **Share** in the terminal tab strip (or press **`Ctrl/Cmd + Shift + S`**).
2. Click **Start sharing**, toggle **Can type / Read-only**, and copy the join link or CLI observe command.
3. Open the right-hand **Collaboration Drawer** to use:
   - **Approvals (Two-Person Lock):** High-risk commands (`sudo`, `rm -rf`, etc.) pause until a second operator clicks **Approve & Run** or **Block**.
   - **Chat:** Send real-time messages or request keyboard control between observers.
   - **Notes:** Keep per-session scratchpad notes.
   - **Record:** Export a redacted, ML-DSA-65 signed `.cast` asciinema recording.

---

## 5. Encrypted File Transfers (`pqscp`)

- Drag files onto the terminal canvas or open the **Files** drawer in the tab strip to stage files and copy the exact quantum-safe `pqscp` command:
  ```bash
  pqssh scp operator@linux-1 put ./local.txt remote.txt --mode relay --peer-id linux-1
  pqssh scp operator@linux-1 get remote.txt ./downloaded.txt --mode relay --peer-id linux-1
  ```
- Files are strictly confined to `<data_dir>/transfers` and integrity-checked with SHA-384.

---

## 6. Keys, Allowed Users, Trusted Servers & Passes

Open **Keys & Access** from the left rail:
- **My keys:** Generate Argon2id-encrypted `ML-DSA-65`, `Ed25519 + ML-DSA-65`, `SLH-DSA`, or `ML-KEM-768` keys, rotate keys, or revoke compromised keys.
- **Allowed users:** Manage `authorized_keys` fingerprints (enable strict enforcement under **Settings → Security policy**).
- **Trusted servers:** Pin remote host `SHA384:` fingerprints (`known_hosts`) and visually compare emoji + randomart signatures.
- **Temporary passes:** Issue short-lived (default 8-hour) ML-DSA-65 certificates (`pqssh cert issue`) instead of permanent keys, or revoke them instantly.

---

## 7. Keyboard Shortcuts

Press **`?`** anywhere outside the terminal input to open the shortcuts dialog:
- `Ctrl/Cmd + K` — Open global Command Palette (jump to any device, tab, or view)
- `Ctrl/Cmd + T` — New terminal connection dialog
- `Ctrl/Cmd + W` — Close current terminal tab
- `Ctrl/Cmd + Shift + D` — Split terminal side-by-side
- `Ctrl/Cmd + Shift + F` — Search inside active terminal
- `Ctrl/Cmd + Shift + S` — Start live sharing for active terminal
- `?` — Show keyboard shortcuts

---

## 8. Troubleshooting

| Symptom | Fix |
| :--- | :--- |
| **NAT / Firewall blocks direct connection** | Open the **Relay ready** status chip in the top bar and click **Check Network / NAT**. Leave preset on **Recommended** or **Maximum privacy** to route safely over `/pqssh-relay`. |
| **Warning: Classical fallback permitted** | Go to **Settings → Security policy** and click **Use Recommended Defaults** to enforce fail-closed PQC. |
| **Want to verify the audit log wasn't edited** | Open **Activity** and click **Verify Log Integrity** to validate the entire SHA-384 hash chain. |
| **Need offline / CLI-only test** | Run `npm run pqssh -- selftest && npm test` to verify all PQC known-answer self-tests locally. |
