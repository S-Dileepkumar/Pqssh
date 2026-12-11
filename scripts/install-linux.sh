#!/usr/bin/env bash
set -euo pipefail

PQSSH_BASE_URL="${PQSSH_BASE_URL:-__PQSSH_BASE_URL__}"
MIN_NODE_MAJOR=22

echo "=== pqssh Post-Quantum SSH Linux Installer ==="

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "Error: pqssh Linux installer requires Linux (detected $(uname -s))." >&2
  exit 1
fi

for cmd in tar node npm; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Error: '$cmd' is required but not installed." >&2
    if [[ "$cmd" == "node" || "$cmd" == "npm" ]]; then
      echo "Install Node.js >= ${MIN_NODE_MAJOR}.x (e.g. via https://nodejs.org or your distro package manager) and re-run." >&2
    fi
    exit 1
  fi
done

NODE_MAJOR="$(node -p "process.versions.node.split('.')[0]")"
if [[ "$NODE_MAJOR" -lt "$MIN_NODE_MAJOR" ]]; then
  echo "Error: Node.js v${MIN_NODE_MAJOR}+ is required (detected v$(node -v))." >&2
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
else
  if [[ -z "$PQSSH_BASE_URL" || "$PQSSH_BASE_URL" == "__PQSSH_BASE_URL__" ]]; then
    echo "Error: PQSSH_BASE_URL is not set and no local source tree was found." >&2
    echo "Run: PQSSH_BASE_URL=https://<your-pqssh-host> bash pqssh-install.sh" >&2
    exit 1
  fi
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
fi

echo "Installing pqssh Node.js dependencies in ${INSTALL_DIR} ..."
cd "$INSTALL_DIR"
npm install --no-audit --no-fund >/dev/null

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
echo "  pqssh keygen --alg ml-dsa-65"
echo "  pqssh connect alice@host --mode relay --peer local-daemon"
echo "  pqssh serve"
