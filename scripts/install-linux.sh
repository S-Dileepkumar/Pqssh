#!/usr/bin/env bash
set -euo pipefail

PQSSH_BASE_URL="${PQSSH_BASE_URL:-__PQSSH_BASE_URL__}"
PQSSH_RELEASE_URL="${PQSSH_RELEASE_URL:-__PQSSH_RELEASE_URL__}"
PQSSH_RELEASE_ARCHIVE="${PQSSH_RELEASE_ARCHIVE:-__PQSSH_RELEASE_ARCHIVE__}"
PQSSH_GITHUB_REPO="${PQSSH_GITHUB_REPO:-}"
MIN_NODE_MAJOR=22

echo "=== pqssh Post-Quantum SSH Linux Installer ==="

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "Error: pqssh Linux installer requires Linux (detected $(uname -s))." >&2
  exit 1
fi

SUDO=""
if [[ "${EUID:-$(id -u)}" -ne 0 ]] && command -v sudo >/dev/null 2>&1; then
  SUDO="sudo"
fi

# Auto-load nvm if present
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
if [[ -s "${NVM_DIR}/nvm.sh" ]]; then
  # shellcheck disable=SC1091
  . "${NVM_DIR}/nvm.sh"
fi

node_major() {
  if ! command -v node >/dev/null 2>&1; then
    echo 0
    return
  fi
  node -p "process.versions.node.split('.')[0]" 2>/dev/null || echo 0
}

# Auto-install curl/tar/ca-certificates when missing
if ! command -v curl >/dev/null 2>&1 || ! command -v tar >/dev/null 2>&1; then
  if [[ -n "$SUDO" || "${EUID:-$(id -u)}" -eq 0 ]]; then
    echo "Installing missing curl / tar prerequisites..."
    if command -v apt-get >/dev/null 2>&1; then
      $SUDO apt-get update -qq && DEBIAN_FRONTEND=noninteractive $SUDO apt-get install -y -qq ca-certificates curl tar gzip
    elif command -v dnf >/dev/null 2>&1; then
      $SUDO dnf install -y -q ca-certificates curl tar gzip
    elif command -v pacman >/dev/null 2>&1; then
      $SUDO pacman -Sy --noconfirm --needed ca-certificates curl tar gzip
    elif command -v apk >/dev/null 2>&1; then
      $SUDO apk add --no-cache ca-certificates curl tar gzip bash
    fi
  fi
fi

# Auto-install Node.js >= 22 if absent or outdated (system repo or non-root nvm fallback)
if [[ "$(node_major)" -lt "$MIN_NODE_MAJOR" ]] || ! command -v npm >/dev/null 2>&1; then
  echo "Provisioning Node.js >= ${MIN_NODE_MAJOR} automatically..."
  if [[ -n "$SUDO" || "${EUID:-$(id -u)}" -eq 0 ]] && command -v apt-get >/dev/null 2>&1; then
    curl -fsSL https://deb.nodesource.com/setup_22.x | $SUDO -E bash -
    DEBIAN_FRONTEND=noninteractive $SUDO apt-get install -y -qq nodejs
  elif [[ -n "$SUDO" || "${EUID:-$(id -u)}" -eq 0 ]] && command -v dnf >/dev/null 2>&1; then
    curl -fsSL https://rpm.nodesource.com/setup_22.x | $SUDO -E bash -
    $SUDO dnf install -y -q nodejs
  elif [[ -n "$SUDO" || "${EUID:-$(id -u)}" -eq 0 ]] && command -v pacman >/dev/null 2>&1; then
    $SUDO pacman -Sy --noconfirm --needed nodejs npm
  elif [[ -n "$SUDO" || "${EUID:-$(id -u)}" -eq 0 ]] && command -v apk >/dev/null 2>&1; then
    $SUDO apk add --no-cache nodejs npm
  else
    mkdir -p "$NVM_DIR"
    if [[ ! -s "${NVM_DIR}/nvm.sh" ]]; then
      curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh | PROFILE=/dev/null bash
    fi
    # shellcheck disable=SC1091
    . "${NVM_DIR}/nvm.sh"
    nvm install 22
    nvm alias default 22
    nvm use 22
  fi
fi

if [[ "$(node_major)" -lt "$MIN_NODE_MAJOR" ]] || ! command -v npm >/dev/null 2>&1; then
  echo "Error: Could not provision Node.js v${MIN_NODE_MAJOR}+ automatically." >&2
  exit 1
fi

if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
  INSTALL_DIR="/opt/pqssh"
  BIN_DIR="/usr/local/bin"
  CONFIG_DIR="/etc/pqssh"
else
  INSTALL_DIR="${HOME}/.local/share/pqssh"
  BIN_DIR="${HOME}/.local/bin"
  CONFIG_DIR="${HOME}/.config/pqssh"
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd || true)"
LOCAL_ROOT="$(cd "${SCRIPT_DIR}/.." 2>/dev/null && pwd || true)"

mkdir -p "$INSTALL_DIR" "$BIN_DIR" "$CONFIG_DIR"

if [[ -n "$LOCAL_ROOT" && -f "${LOCAL_ROOT}/bin/pqssh.ts" && -f "${LOCAL_ROOT}/package.json" ]]; then
  echo "Installing from local source directory: ${LOCAL_ROOT}"
  tar -cf - -C "$LOCAL_ROOT" bin src/core agent config deploy gateway scripts package.json tsconfig.json README.md SECURITY.md THREAT-MODEL.md ARCHITECTURE.md LICENSE 2>/dev/null | tar -xf - -C "$INSTALL_DIR"
elif [[ -n "$PQSSH_BASE_URL" && "$PQSSH_BASE_URL" != "__PQSSH_BASE_URL__" ]]; then
  if ! command -v curl >/dev/null 2>&1; then
    echo "Error: 'curl' is required to download ${PQSSH_BASE_URL}/downloads/pqssh-linux.tar.gz" >&2
    exit 1
  fi
  ARCHIVE_URL="${PQSSH_BASE_URL%/}/downloads/pqssh-linux.tar.gz"
  MANIFEST_URL="${PQSSH_BASE_URL%/}/downloads/manifest.json"
  echo "Downloading Linux bundle & signed manifest from ${PQSSH_BASE_URL%/} ..."
  curl -fsSL "$MANIFEST_URL" -o "${TMP_DIR}/manifest.json"
  curl -fsSL "$ARCHIVE_URL" -o "${TMP_DIR}/pqssh-linux.tar.gz"
  node -e '
    const fs = require("fs"), crypto = require("crypto");
    const manifest = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    const art = manifest.artifacts && manifest.artifacts["pqssh-linux.tar.gz"];
    if (!art || !art.sha384) { console.error("Missing artifact checksum in manifest.json"); process.exit(1); }
    const actual = crypto.createHash("sha384").update(fs.readFileSync(process.argv[2])).digest("hex");
    if (actual !== art.sha384) { console.error("SHA-384 mismatch! Expected " + art.sha384 + ", got " + actual); process.exit(1); }
    console.log("Verified bundle SHA-384: " + actual.slice(0, 24) + "... (ML-DSA-65 signer " + manifest.signerFingerprint + ")");
  ' "${TMP_DIR}/manifest.json" "${TMP_DIR}/pqssh-linux.tar.gz"
  tar -xzf "${TMP_DIR}/pqssh-linux.tar.gz" -C "$INSTALL_DIR"
else
  if [[ -z "$PQSSH_RELEASE_URL" || "$PQSSH_RELEASE_URL" == "__PQSSH_RELEASE_URL__" ]]; then
    if [[ -n "$PQSSH_GITHUB_REPO" ]]; then
      PQSSH_RELEASE_URL="https://github.com/${PQSSH_GITHUB_REPO}/releases/latest/download"
    else
      echo "Error: Set PQSSH_BASE_URL (dashboard) or PQSSH_GITHUB_REPO=owner/repo (GitHub Releases) when no local source tree exists." >&2
      exit 1
    fi
  fi
  if ! command -v curl >/dev/null 2>&1; then
    echo "Error: 'curl' is required to download from ${PQSSH_RELEASE_URL}" >&2
    exit 1
  fi
  echo "Fetching release manifest from ${PQSSH_RELEASE_URL%/} ..."
  curl -fsSL "${PQSSH_RELEASE_URL%/}/manifest.json" -o "${TMP_DIR}/manifest.json"
  ARCHIVE_NAME="$(node -e '
    const fs = require("fs");
    const m = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    const preferred = process.argv[2];
    if (preferred && preferred !== "__PQSSH_RELEASE_ARCHIVE__" && m.artifacts && m.artifacts[preferred]) {
      console.log(preferred);
    } else {
      const match = Object.keys(m.artifacts || {}).find((k) => k.endsWith("-cli.tar.gz")) || Object.keys(m.artifacts || {}).find((k) => k.endsWith(".tar.gz"));
      if (!match) process.exit(1);
      console.log(match);
    }
  ' "${TMP_DIR}/manifest.json" "$PQSSH_RELEASE_ARCHIVE")"
  echo "Downloading ${ARCHIVE_NAME} ..."
  curl -fsSL "${PQSSH_RELEASE_URL%/}/${ARCHIVE_NAME}" -o "${TMP_DIR}/${ARCHIVE_NAME}"
  node -e '
    const fs = require("fs"), crypto = require("crypto");
    const m = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    const name = process.argv[2];
    const art = m.artifacts && m.artifacts[name];
    if (!art || !art.sha384) { console.error("Missing checksum for " + name); process.exit(1); }
    const actual = crypto.createHash("sha384").update(fs.readFileSync(process.argv[3])).digest("hex");
    if (actual !== art.sha384) { console.error("SHA-384 mismatch! Expected " + art.sha384 + ", got " + actual); process.exit(1); }
    console.log("Verified " + name + " SHA-384: " + actual.slice(0, 24) + "...");
  ' "${TMP_DIR}/manifest.json" "$ARCHIVE_NAME" "${TMP_DIR}/${ARCHIVE_NAME}"
  tar -xzf "${TMP_DIR}/${ARCHIVE_NAME}" --strip-components=1 -C "$INSTALL_DIR"
fi

echo "Installing pqssh production dependencies in ${INSTALL_DIR} ..."
cd "$INSTALL_DIR"
npm install --omit=dev --no-audit --no-fund >/dev/null

cat > "${BIN_DIR}/pqssh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
exec node --no-warnings "${INSTALL_DIR}/node_modules/.bin/tsx" "${INSTALL_DIR}/bin/pqssh.ts" "\$@"
EOF
chmod 0755 "${BIN_DIR}/pqssh"

if [[ ! -f "${CONFIG_DIR}/pqssh.toml" && -f "${INSTALL_DIR}/config/pqssh.example.toml" ]]; then
  cp "${INSTALL_DIR}/config/pqssh.example.toml" "${CONFIG_DIR}/pqssh.toml"
  chmod 0600 "${CONFIG_DIR}/pqssh.toml"
fi

echo ""
echo "pqssh installed successfully!"
echo "  Version:       $("${BIN_DIR}/pqssh" --version 2>/dev/null || echo 'pqssh')"
echo "  CLI binary:    ${BIN_DIR}/pqssh"
echo "  Install root:  ${INSTALL_DIR}"
echo "  Policy config: ${CONFIG_DIR}/pqssh.toml"
if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
  echo ""
  echo "Note: Add ${BIN_DIR} to your PATH:"
  echo "  export PATH=\"${BIN_DIR}:\$PATH\""
fi
echo ""
echo "Quick start:"
echo "  pqssh selftest"
echo "  pqssh keygen --type ml-dsa-65"
echo "  pqssh share --relay wss://<your-dashboard>/pqssh-relay --peer-id $(hostname)"
echo "  pqssh connect alice@host --mode relay --relay-url wss://<your-dashboard>/pqssh-relay --peer-id local-daemon"
echo "  pqssh serve"
