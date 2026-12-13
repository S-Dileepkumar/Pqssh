# Releasing `pqssh` to the Linux Community

This guide explains how to package, verify, publish, and announce `pqssh` across Linux package ecosystems and open-source communities.

---

## 1. Pre-Release Verification Checklist

Run these commands from the repository root before tagging a release:

```bash
npm run lint
npm test
npm run pqssh -- selftest
npm run build:release
```

`npm run build:release` produces signed/checksummed release files under `release/`:
- `pqssh-v<version>-linux-x86_64-node22.tar.gz` — full daemon + built web dashboard + CLI + `requirement.sh` / `install.sh` / `uninstall.sh`
- `pqssh-v<version>-cli.tar.gz` — lightweight CLI / agent bundle + `requirement.sh` / `install.sh` / `uninstall.sh`
- `pqssh-install.sh` — interactive/automated Linux installer (auto-provisions Node 22+ when missing)
- `pqssh-mobile-agent.py` — standalone Python Termux/mobile agent
- `SHA256SUMS`, `SHA384SUMS`, & `manifest.json`

---

## 2. Publish on GitHub Releases (Primary Distribution)

1. Push your repository to GitHub (`.gitignore` excludes `data/`, `*.pqkey.json`, `*.cert.json`, and local `.env` files).
2. GitHub Actions (`.github/workflows/ci.yml`) automatically verifies Ubuntu build, typecheck, KAT self-tests, and all 20 integration tests.
3. Tag a release and attach `release/*`:
   ```bash
   git tag -a v1.0.0 -m "pqssh v1.0.0"
   git push origin v1.0.0
   gh release create v1.0.0 release/* --title "pqssh v1.0.0" --generate-notes
   ```
4. Users can then install directly on any Linux machine with Node.js 22+:
   ```bash
   curl -fsSL https://github.com/<your-org>/pqssh/releases/latest/download/pqssh-install.sh | bash
   ```

---

## 3. Publish Container Images (GHCR / Docker Hub)

The multi-stage `Dockerfile` builds a minimal non-root production image exposing `:3000` (Dashboard + WSS Gateway/Relay), `:2222` (TCP PQC-SSH), and `:3478/udp` (STUN):

```bash
docker build -t ghcr.io/<your-org>/pqssh:1.0.0 -t ghcr.io/<your-org>/pqssh:latest .
docker push ghcr.io/<your-org>/pqssh:1.0.0
```

Run with persistent host keys, SQLite ledger, and config:

```bash
docker run -d --name pqssh \
  -p 3000:3000 -p 2222:2222 -p 3478:3478/udp \
  -v pqssh-data:/app/data \
  ghcr.io/<your-org>/pqssh:latest
```

---

## 4. Publish to npm (`npm install -g pqssh`)

Once tested:

```bash
npm pack --dry-run
npm publish --access public
```

Linux users can then run `npm install -g pqssh` and use `pqssh` directly in their shell.

---

## 5. Package for Linux Distros

### Arch Linux (AUR)
Create a `PKGBUILD` pulling the GitHub release tarball:
- `depends=('nodejs>=22' 'npm')`
- Install runtime to `/usr/lib/pqssh`, symlink `/usr/bin/pqssh`, copy `deploy/pqssh.service` to `/usr/lib/systemd/system/pqssh.service`, and `config/pqssh.example.toml` to `/etc/pqssh/pqssh.toml`.
- Submit via `ssh://aur@aur.archlinux.org/pqssh.git`.

### Debian / Ubuntu (`.deb` / PPA / `apt` repo)
Package `/opt/pqssh`, `/usr/local/bin/pqssh`, and `deploy/pqssh.service` using `dpkg-deb` or `nfpm` (`Depends: nodejs (>= 22)`), sign with your GPG key, and host on GitHub Pages or Packagecloud.

### Fedora / RHEL (`.rpm` / COPR)
Build an RPM spec installing into `/usr/lib/pqssh` + systemd unit and publish via Fedora COPR.

### Homebrew (Linuxbrew)
Create a Formula in a personal tap (`homebrew-pqssh`) pointing to the release tarball with `depends_on "node@22"`.

---

## 6. Announcing to the Linux & Security Community

When sharing with Linux users, lead with verifiable security details and concrete terminal workflows:
1. **Standards & threat model transparency:** Link directly to [SECURITY.md](./SECURITY.md), [THREAT-MODEL.md](./THREAT-MODEL.md), and the formal ProVerif handshake model ([docs/pqssh.pv](./docs/pqssh.pv)).
2. **Demo video / reproducible test:** Include a 30-second terminal screencast showing `pqssh selftest`, `pqssh benchmark`, and `pqssh share` -> `pqssh observe` across two Linux hosts behind NAT.
3. **Best channels to post:**
   - **r/linux**, **r/selfhosted**, **r/netsec**, and **r/cryptography** (include architectural notes and honest limitations from `README.md`)
   - **Hacker News (`Show HN: pqssh – Post-Quantum SSH with ML-KEM-768, blind relay, and shared terminal`)**
   - **Lobste.rs** (`security`, `linux`, `networking` tags)
   - **FOSDEM / Linux Security Summit / Self-Hosted podcasts & newsletters** (e.g., *Linux Weekly News*, *This Week in Self-Hosted*)
