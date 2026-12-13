# `pqssh` Installation Guide

Zero-pressure installation for Linux, macOS, WSL, Docker, and mobile (Android Termux / iPhone iSH).

---

## 1. Fastest Setup: 1-Command Total Auto-Install

From the `pqssh` project directory, run:

```bash
chmod +x requirement.sh install.sh uninstall.sh
./install.sh
```

What `./install.sh` automates for you:
1. Runs `./requirement.sh` to detect your OS/distro (`apt`, `dnf`, `pacman`, `apk`, `zypper`, Homebrew, or Termux) and install any missing system tools (`curl`, `tar`, `openssl`, `python3`, `git`) plus **Node.js 22+** (automatically falling back to user-space `nvm` if you do not have `root`/`sudo`).
2. Installs npm dependencies and builds the production web dashboard (`dist/`).
3. Generates initial `pqssh.toml` policy config and `.env` (`PQSSH_RELAY_TOKEN`) with `0600` permissions.
4. Installs `pqssh` and `pqssh-server` commands onto your `PATH` (in `~/.local/bin` for regular users or `/usr/local/bin` as root).
5. Runs the full **FIPS 203 / 204 / 205** post-quantum cryptography self-test (`pqssh selftest`).

### Useful `./install.sh` Modes

| Command | Purpose |
| :--- | :--- |
| `./install.sh` | Full local setup (dashboard + PQC daemon + CLI) |
| `./install.sh --start` | Install everything and immediately start `pqssh-server` on port `3000` |
| `./install.sh --service` | Install under `/opt/pqssh` and enable the hardened `pqssh.service` systemd unit |
| `./install.sh --cli` | Install lightweight CLI & mobile agent only (no web UI build) |
| `./install.sh --prefix=/path` | Self-contained install under `/path/{bin,share,etc,var}` |

---

## 2. Checking Prerequisites Only (`requirement.sh`)

To inspect whether a machine already satisfies `pqssh` prerequisites without making changes:

```bash
./requirement.sh --check
```

To automatically provision missing system packages and Node.js 22+ non-interactively:

```bash
./requirement.sh --yes
```

---

## 3. Starting & Accessing Local Deployment

After running `./install.sh`, start the all-in-one server:

```bash
pqssh-server
```

This binds:
- **Web Dashboard, WebSocket Gateway (`/pqssh`), and Blind Relay (`/pqssh-relay`):** `http://localhost:3000`
- **Direct PQC-SSH TCP Listener:** port `2222`
- **STUN / UDP P2P NAT Traversal:** port `3478/udp`

`pqssh-server` automatically registers **`local-daemon`** on the relay so you can open a local terminal immediately upon signing in.

---

## 4. Installing on Remote Linux / Mobile Clients

### From Your Running Dashboard (No Git Clone Needed)
Open **Devices → Add device** or **Devices → QR Pair** to copy or scan the tailored one-liner:

- **Linux / Edge Client (SHA-384 verified bundle):**
  ```bash
  curl -fsSL http://<dashboard-host>:3000/downloads/pqssh-install.sh | bash
  ```
  *(If Node.js 22+ is missing on the target Linux box, the script installs it automatically via the distro package manager or user-space `nvm`.)*

- **Android (Termux) / iOS (iSH) Mobile Agent:**
  ```bash
  curl -fsSL http://<dashboard-host>:3000/downloads/pqssh-mobile-agent.py -o pqssh-agent.py
  python3 pqssh-agent.py
  ```

### From GitHub Releases
```bash
PQSSH_GITHUB_REPO=<your-org>/pqssh bash -c 'curl -fsSL https://github.com/'"$PQSSH_GITHUB_REPO"'/releases/latest/download/pqssh-install.sh | bash'
```

---

## 5. Docker Deployment

```bash
docker build -t pqssh:latest .
docker run -d --name pqssh \
  -p 3000:3000 -p 2222:2222 -p 3478:3478/udp \
  -v pqssh-data:/app/data \
  pqssh:latest
```

Verify container health at `http://localhost:3000/api/health`.

---

## 6. Uninstalling (`uninstall.sh`)

Remove `pqssh` commands and installed runtime files while keeping your keys, config, and audit history:

```bash
./uninstall.sh
```

Remove everything including keys, config, and SQLite audit history:

```bash
./uninstall.sh --purge
```

If you installed with `--prefix=/path`, pass `--prefix=/path` to `./uninstall.sh` as well.
