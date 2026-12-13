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

## 4. Open a Local / WSL Shell or Connect to a Remote Terminal

1. The **Terminal Workspace** opens as your default view.
2. **Open this machine's own shell (Linux, macOS, or Windows WSL):**
   - Click **Open Local System Terminal** (or **Open WSL Terminal**) on the empty workspace, click the terminal icon next to `+` in the tab strip, click **New Connection -> Local System Shell / WSL Terminal**, or press **`Ctrl/Cmd + K`** and choose **Open Local System Terminal / WSL Terminal**.
   - `pqssh` automatically detects `bash`, `zsh`, `sh`, and WSL distributions (`wsl.exe`) and opens a full interactive PTY session inside the browser.
3. **Connect to a remote device:** Click any device card (such as **This Server (local-daemon)**) or press **`Ctrl/Cmd + T`** to pick a device and security preset:
   - **Recommended:** WebSocket gateway with quantum-safe encryption and 1 KB packet padding.
   - **Maximum privacy:** Blind relay route with dual `Ed25519 + ML-DSA-65` signatures and 2 KB padding.
   - **Fastest on local network:** Direct TCP (`:2222`) with minimal latency.
4. Expand **Advanced** only if you need to override the relay URL, enter an explicit `SHA384:` host fingerprint, change AEAD cipher (`ChaCha20-Poly1305` / `AES-256-GCM`), or force pure PQC (`--no-hybrid`).

### Working Inside the Terminal
- **Search scrollback:** `Ctrl/Cmd + Shift + F`
- **Split panes:** `Ctrl/Cmd + Shift + D` (side-by-side or stacked)
- **Quick snippets bar:** Click saved one-click commands (`pqssh-info`, `whoami`, `uname -a`) or add your own
- **Multi-line paste safety:** Pasting multiple lines prompts for confirmation before sending
- **Auto-reconnect:** Reconnects automatically with a countdown if a network drops
- **Inspect encryption & rotate keys:** Click the status badge in the bottom bar to view the cipher suite, emoji check, SHA-384 Drunken Bishop randomart, and rotate ephemeral ML-KEM-768 keys live (`REKEY_REQ`)
- **Mobile touch controls:** Use the extra-keys bar (`Esc`, `Tab`, `Ctrl+C`, arrows, `|`, `~`, `/`), pinch to zoom font size, and swipe horizontally between tabs

---

## 5. Complete Two-Linux-System Guide: Host & Observer (With Diagrams)

This walkthrough shows exactly how **two separate Linux machines** work together:
- **System 1 (`linux-host`, e.g., `192.168.1.50`)** — the computer being shared/controlled.
- **System 2 (`linux-observer`, e.g., `192.168.1.75`)** — your second computer watching, helping, chatting, and transferring files.

> **Do both computers need `pqssh` installed?**
> Yes. Run `./install.sh` on both Linux machines (or `./install.sh --cli` on System 2 if it only runs CLI commands). Verify both are ready with `pqssh selftest`.

### Option A: Same Wi-Fi / LAN (Simplest — Direct Connection)

```
+-------------------------------------+              PQC-Encrypted Tunnel               +-------------------------------------+
|   SYSTEM 1: HOST (192.168.1.50)     |         ML-KEM-768 + ML-DSA-65 + AEAD           |  SYSTEM 2: OBSERVER (192.168.1.75)  |
|                                     |  <===========================================>  |                                     |
|  $ pqssh share --id main            |             Direct TCP on port 2222             |  $ pqssh observe bob@192.168.1.50   |
|  - Opens shell room "main"          |     (Zero cloud / zero third-party server)      |      --port 2222 --terminal main    |
|  - Prints Host SHA384 fingerprint   |                                                 |  - Verifies host SHA384 fingerprint |
|  - Streams output + accepts input   |                                                 |  - Mirrors terminal & sends chat    |
+-------------------------------------+                                                 +-------------------------------------+
```

#### Step 1 — Start Sharing on System 1 (Host)
On **System 1**:
```bash
pqssh share --id main
```
You will see output like:
```text
=== pqssh Shared Running Terminal ('main') ===
  Local Listener:   0.0.0.0:2222
  Host Fingerprint: SHA384:a1b2c3...
  Observer Input:   ENABLED (observers can share commands)
  Observe Command:  pqssh observe alice@<host-ip> --port 2222 --terminal main
--- Live Shell Active ---
```
> Want System 2 to **watch only** without typing commands? Start with `--read-only`:
> ```bash
> pqssh share --id main --read-only
> ```

#### Step 2 — Join as Observer from System 2
On **System 2**:
```bash
pqssh observe bob@192.168.1.50 --port 2222 --terminal main
```
- On the first connection, `pqssh` automatically pins System 1's `SHA384:` host key in System 2's `known_hosts` (or pass `--host-fingerprint SHA384:...` directly to verify beforehand).
- System 2 immediately shows System 1's scrollback and mirrors everything live!

---

### Option B: Across Different Networks / Behind Firewalls (Blind Relay + Web UI)

When System 1 and System 2 cannot reach each other on TCP `:2222` (behind home routers, NAT, or corporate firewalls), both make **outbound** connections to a `pqssh-server` relay. The relay forwards only encrypted ciphertext and cannot read your terminal.

```
                        +--------------------------------------------------+
                        |   pqssh-server  (Dashboard + Blind Relay :3000)  |
                        |   Web UI: http://<server-ip>:3000                |
                        |   Relay:  ws://<server-ip>:3000/pqssh-relay      |
                        +----------------+----------------+----------------+
                                         ^                ^
       1. Outbound PQC registration      |                |      2. Outbound encrypted tunnel
          (--peer-id linux-host)         |                |         (--mode relay --peer-id linux-host)
                                         |                |
+----------------------------------------+----+      +----+-------------------------------------------+
|         SYSTEM 1: HOST (Behind NAT)         |      |      SYSTEM 2: OBSERVER (Anywhere / Laptop)    |
|                                             |      |                                                |
|  $ pqssh share --id main \                  |      |  CLI: pqssh observe bob@linux-host \           |
|      --relay ws://<server>:3000/pqssh-relay |      |         --mode relay \                         |
|      --peer-id linux-host                   |      |         --relay-url ws://<server>:3000/pqssh-relay
|                                             |      |         --peer-id linux-host --terminal main   |
|  (Or open Local Shell in the Web UI &       |      |                                                |
|   click Share -> Start sharing)             |      |  Browser: Open http://<server>:3000 -> Join    |
+---------------------------------------------+      +------------------------------------------------+
```

#### Step 1 — Start the Dashboard & Relay Server
On whichever machine hosts the web dashboard (often System 1 or a small VPS):
```bash
pqssh-server
```
- If `require_relay_auth = true` in `~/.config/pqssh/pqssh.toml`, check or set your shared relay token (`PQSSH_RELAY_TOKEN=... pqssh-server`). Pass the same `--relay-token <token>` on System 1 and System 2, or open **Settings -> Network / NAT** in the dashboard to inspect relay status.

#### Step 2 — Share System 1's Terminal Outbound to the Relay
On **System 1**:
```bash
pqssh share --id main \
  --relay ws://<server-ip>:3000/pqssh-relay \
  --peer-id linux-host
```
*(If relay token auth is enabled, add `--relay-token <your-token>`.)*

#### Step 3 — Watch & Collaborate from System 2 (CLI or Browser)
- **From System 2 CLI:**
  ```bash
  pqssh observe bob@linux-host \
    --mode relay \
    --relay-url ws://<server-ip>:3000/pqssh-relay \
    --peer-id linux-host \
    --terminal main
  ```
  Add `--read-only` to observe without sending keystrokes.
- **From System 2 Web Browser:**
  1. Open `http://<server-ip>:3000` and sign in.
  2. Click **Join** on the `main` live shared terminal card (or press **`Ctrl/Cmd + Shift + S`** from any active console).

---

### Everyday Operations Between System 1 (Host) & System 2 (Observer)

Once connected (via LAN TCP or Blind Relay), perform any of these operations:

```
  System 2 (Observer)                                         System 1 (Host)
  ===================                                         ===============
  1. Run shared command     ---- ls -la /var/log --------->   Executes & mirrors output to both
  2. Send team chat         ---- /chat Check nginx logs -->   Displays [chat:bob] in room
  3. High-risk guard        ---- sudo systemctl restart -->   Paused until Host approves (4-eyes)
  4. Upload/Download file   ---- pqssh scp put/get ------->   Saved in <data_dir>/transfers (SHA-384)
  5. Single-shot command    ---- pqssh connect --exec ---->   Returns stdout without attaching TTY
  6. Leave cleanly          ---- .exit ------------------->   Observer leaves; Host shell stays alive
```

| Operation | Run on System 2 (Observer) | What Happens |
| :--- | :--- | :--- |
| **Type a live command** | Type `uname -a` and press `Enter` inside `pqssh observe` | Runs inside System 1's shared terminal; both screens update live. |
| **Watch without touching** | Launch with `--read-only` | System 2 sees all output in real time; keyboard input is blocked. |
| **Send an in-session chat message** | Type `/chat checking disk space now` | Broadcasts an encrypted message to System 1 and all browser observers without executing as a shell command. |
| **Run one command & exit** | `pqssh connect bob@192.168.1.50 --port 2222 --exec "uptime"` | Runs a single audited command over PQC-SSH and returns the output immediately. |
| **Upload a file (`put`)** | `pqssh scp bob@192.168.1.50 put ./app.tar.gz app.tar.gz --port 2222` | Encrypts and verifies SHA-384 digest, saving safely under System 1's `<data_dir>/transfers/app.tar.gz`. |
| **Download a file (`get`)** | `pqssh scp bob@192.168.1.50 get app.tar.gz ./local-copy.tar.gz --port 2222` | Fetches from System 1's transfers sandbox and verifies SHA-384 integrity on System 2. |
| **Detach safely** | Type `.exit` (or press `Ctrl + C`) on System 2 | Disconnects System 2 cleanly while System 1's host terminal stays open. |
| **Verify tamper-proof logs** | Run `pqssh audit verify` on System 1 | Validates every session, command, chat, and file transfer in the SHA-384 chained ledger. |

### Using the Web Collaboration Drawer (When Sharing via Browser)
1. Click **Share** in the terminal tab strip (or press **`Ctrl/Cmd + Shift + S`**), click **Start sharing**, and toggle **Can type / Read-only**.
2. Open the right-hand **Collaboration Drawer**:
   - **Approvals (Two-Person Lock):** Risky commands (`sudo`, `rm -rf`, etc.) pause until a second operator clicks **Approve & Run** or **Block**.
   - **Chat:** Real-time messages and keyboard control requests between observers.
   - **Notes:** Per-session scratchpad notes.
   - **Record:** Export a redacted, ML-DSA-65 signed `.cast` asciinema recording.

---

## 6. Encrypted File Transfers (`pqscp`)

- Drag files onto the terminal canvas or open the **Files** drawer in the tab strip to stage uploads and copy the exact `pqssh scp` command:
  ```bash
  # Direct LAN TCP (:2222)
  pqssh scp bob@192.168.1.50 put ./local.txt remote.txt --port 2222
  pqssh scp bob@192.168.1.50 get remote.txt ./downloaded.txt --port 2222

  # Over Blind Relay (across firewalls)
  pqssh scp bob@linux-host put ./local.txt remote.txt --mode relay --relay-url ws://<server-ip>:3000/pqssh-relay --peer-id linux-host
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
