#!/usr/bin/env bash
set -euo pipefail

# pqssh — Zero-Pressure Self-Installer (install.sh)
# Automates prerequisites, dependencies, production build, CLI commands (`pqssh`,
# `pqssh-server`), initial policy/secrets, PQC crypto KAT verification, and
# optional systemd daemon registration in one command.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
MODE="auto"        # auto | full | cli
INSTALL_SERVICE=0
START_SERVER=0
AUTO_YES=0
UPDATE_PATH=1
SKIP_BUILD=0
CUSTOM_INSTALL_DIR=""
PREFIX_DIR=""

for arg in "$@"; do
  case "$arg" in
    --full) MODE="full" ;;
    --cli) MODE="cli" ;;
    --service|--systemd) INSTALL_SERVICE=1; MODE="full" ;;
    --start) START_SERVER=1; MODE="full" ;;
    --yes|-y|--non-interactive) AUTO_YES=1 ;;
    --no-path) UPDATE_PATH=0 ;;
    --skip-build) SKIP_BUILD=1 ;;
    --dir=*) CUSTOM_INSTALL_DIR="${arg#--dir=}" ;;
    --prefix=*) PREFIX_DIR="${arg#--prefix=}" ;;
    --help|-h)
      cat <<'EOF'
pqssh Self-Installer — Total Zero-Pressure Setup

Usage: ./install.sh [OPTIONS]

Options:
  --full                Install full dashboard + daemon + CLI (default in source tree)
  --cli                 Install lightweight CLI + mobile agent only
  --service, --systemd  Install & enable systemd service (Linux root/sudo)
  --start               Start the pqssh server in foreground after installation
  --dir=PATH            Override installation target directory
  --prefix=PATH         Install self-contained layout under PATH/{bin,share,etc,var}
  --yes, -y             Non-interactive mode
  --no-path             Do not append ~/.local/bin to shell profile
  --skip-build          Skip frontend Vite production build
  --help, -h            Show this help message

Examples:
  ./install.sh                  # Zero-config local setup & CLI commands
  sudo ./install.sh --service   # Production Linux install + systemd daemon
  ./install.sh --start          # Install, verify PQC, and launch immediately
EOF
      exit 0
      ;;
    *)
      echo "[install] Unknown option: $arg (use --help for usage)" >&2
      exit 1
      ;;
  esac
done

log() { echo "[pqssh-install] $*"; }
warn() { echo "[pqssh-install] WARNING: $*" >&2; }

# 1. Ensure prerequisites (Node >= 22, npm, curl, tar, openssl, python3)
if [[ -f "${SCRIPT_DIR}/requirement.sh" ]]; then
  REQ_ARGS=(--yes)
  log "Step 1/5: Checking & installing prerequisites via requirement.sh..."
  bash "${SCRIPT_DIR}/requirement.sh" "${REQ_ARGS[@]}"
else
  log "Step 1/5: Checking remote prerequisites..."
  if ! command -v node >/dev/null 2>&1 || [[ "$(node -p "process.versions.node.split('.')[0]" 2>/dev/null || echo 0)" -lt 22 ]]; then
    if [[ -n "${PQSSH_BASE_URL:-}" ]]; then
      curl -fsSL "${PQSSH_BASE_URL%/}/downloads/pqssh-install.sh" | bash
      exit 0
    fi
    echo "[pqssh-install] ERROR: requirement.sh not found alongside install.sh and Node.js 22+ is missing." >&2
    exit 1
  fi
fi

# Make sure nvm-installed node is active in this subshell if present
if [[ -s "${HOME}/.nvm/nvm.sh" ]]; then
  # shellcheck disable=SC1091
  . "${HOME}/.nvm/nvm.sh"
  nvm use 22 >/dev/null 2>&1 || true
fi

# Determine install directories
IS_ROOT=0
if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
  IS_ROOT=1
fi

if [[ "$INSTALL_SERVICE" -eq 1 && "$IS_ROOT" -eq 0 ]]; then
  if command -v sudo >/dev/null 2>&1; then
    log "--service requires system paths (/opt/pqssh, /etc/systemd/system); elevating with sudo..."
    exec sudo -E bash "$0" "$@"
  else
    echo "[pqssh-install] ERROR: --service requires root privileges (sudo not found)." >&2
    exit 1
  fi
fi

if [[ -n "$PREFIX_DIR" ]]; then
  INSTALL_DIR="${PREFIX_DIR%/}/share/pqssh"
  BIN_DIR="${PREFIX_DIR%/}/bin"
  CONFIG_DIR="${PREFIX_DIR%/}/etc/pqssh"
  DATA_DIR="${PREFIX_DIR%/}/var/pqssh"
else
  if [[ -n "$CUSTOM_INSTALL_DIR" ]]; then
    INSTALL_DIR="$CUSTOM_INSTALL_DIR"
  elif [[ "$IS_ROOT" -eq 1 ]]; then
    INSTALL_DIR="/opt/pqssh"
  else
    INSTALL_DIR="${HOME}/.local/share/pqssh"
  fi

  if [[ "$IS_ROOT" -eq 1 ]]; then
    BIN_DIR="/usr/local/bin"
    CONFIG_DIR="/etc/pqssh"
    DATA_DIR="/var/lib/pqssh"
  else
    BIN_DIR="${HOME}/.local/bin"
    CONFIG_DIR="${HOME}/.config/pqssh"
    DATA_DIR="${INSTALL_DIR}/data"
  fi
fi

# Auto-select full vs cli mode when running from source checkout
HAS_LOCAL_SOURCE=0
if [[ -f "${SCRIPT_DIR}/package.json" && -f "${SCRIPT_DIR}/bin/pqssh.ts" ]]; then
  HAS_LOCAL_SOURCE=1
fi

if [[ "$MODE" == "auto" ]]; then
  if [[ "$HAS_LOCAL_SOURCE" -eq 1 && -f "${SCRIPT_DIR}/server.ts" ]]; then
    MODE="full"
  else
    MODE="cli"
  fi
fi

if [[ "$HAS_LOCAL_SOURCE" -eq 0 ]]; then
  # Remote curl bootstrap fallback delegates to scripts/install-linux.sh logic
  if [[ -n "${PQSSH_BASE_URL:-}" || -n "${PQSSH_GITHUB_REPO:-}" || -n "${PQSSH_RELEASE_URL:-}" ]]; then
    exec bash "${SCRIPT_DIR}/scripts/install-linux.sh"
  fi
  echo "[pqssh-install] ERROR: Run ./install.sh from the pqssh directory or set PQSSH_GITHUB_REPO=owner/repo." >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR" "$BIN_DIR" "$CONFIG_DIR" "$DATA_DIR/keys"

# 2. Sync application files cleanly into INSTALL_DIR
log "Step 2/5: Installing pqssh (${MODE} mode) into ${INSTALL_DIR}..."
if [[ "$(cd "$SCRIPT_DIR" && pwd)" != "$(cd "$INSTALL_DIR" && pwd)" ]]; then
  if [[ "$MODE" == "full" ]]; then
    tar -cf - -C "$SCRIPT_DIR" \
      bin src agent config deploy docs gateway scripts \
      index.html vite.config.ts server.ts package.json tsconfig.json \
      README.md HOW_TO_USE.md SECURITY.md THREAT-MODEL.md ARCHITECTURE.md LICENSE \
      2>/dev/null | tar -xf - -C "$INSTALL_DIR"
  else
    tar -cf - -C "$SCRIPT_DIR" \
      bin src/core agent config deploy docs gateway scripts \
      package.json tsconfig.json \
      README.md HOW_TO_USE.md SECURITY.md THREAT-MODEL.md ARCHITECTURE.md LICENSE \
      2>/dev/null | tar -xf - -C "$INSTALL_DIR"
  fi
fi

cd "$INSTALL_DIR"

# 3. Install npm packages and build production web workspace when in full mode
log "Step 3/5: Installing Node dependencies & building bundle..."
if [[ "$MODE" == "full" ]]; then
  npm install --no-audit --no-fund --loglevel=error
  if [[ "$SKIP_BUILD" -eq 0 ]]; then
    npm run build
  fi
else
  npm install --omit=dev --no-audit --no-fund --loglevel=error
fi

# 4. Provision config, .env secrets, and CLI wrappers (`pqssh` + `pqssh-server`)
log "Step 4/5: Configuring CLI commands, policy config, and local secrets..."
if [[ ! -f "${CONFIG_DIR}/pqssh.toml" && -f "${INSTALL_DIR}/config/pqssh.example.toml" ]]; then
  cp "${INSTALL_DIR}/config/pqssh.example.toml" "${CONFIG_DIR}/pqssh.toml"
  node -e '
    const fs = require("fs");
    const [cfgPath, dataDir] = process.argv.slice(1);
    let text = fs.readFileSync(cfgPath, "utf8");
    text = text.replace("data_dir = \"./data\"", "data_dir = " + JSON.stringify(dataDir));
    text = text.replace("key_dir = \"./data/keys\"", "key_dir = " + JSON.stringify(dataDir + "/keys"));
    text = text.replace("sqlite_path = \"./data/pqssh.db\"", "sqlite_path = " + JSON.stringify(dataDir + "/pqssh.db"));
    fs.writeFileSync(cfgPath, text, "utf8");
  ' "${CONFIG_DIR}/pqssh.toml" "$DATA_DIR"
  chmod 0600 "${CONFIG_DIR}/pqssh.toml"
fi

if [[ ! -f "${INSTALL_DIR}/.env" ]]; then
  RELAY_SECRET="$(node -e "console.log(require('crypto').randomBytes(24).toString('base64url'))")"
  cat > "${INSTALL_DIR}/.env" <<EOF
NODE_ENV=production
PQSSH_CONFIG=${CONFIG_DIR}/pqssh.toml
PQSSH_RELAY_TOKEN=${RELAY_SECRET}
EOF
  chmod 0600 "${INSTALL_DIR}/.env"
fi

NODE_BIN_PATH="$(command -v node)"
cat > "${BIN_DIR}/pqssh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
export PQSSH_CONFIG="\${PQSSH_CONFIG:-${CONFIG_DIR}/pqssh.toml}"
exec "${NODE_BIN_PATH}" --no-warnings "${INSTALL_DIR}/node_modules/.bin/tsx" "${INSTALL_DIR}/bin/pqssh.ts" "\$@"
EOF
chmod 0755 "${BIN_DIR}/pqssh"

if [[ "$MODE" == "full" ]]; then
  cat > "${BIN_DIR}/pqssh-server" <<EOF
#!/usr/bin/env bash
set -euo pipefail
cd "${INSTALL_DIR}"
export NODE_ENV="\${NODE_ENV:-production}"
export PQSSH_CONFIG="\${PQSSH_CONFIG:-${CONFIG_DIR}/pqssh.toml}"
exec "${NODE_BIN_PATH}" --no-warnings "${INSTALL_DIR}/node_modules/.bin/tsx" "${INSTALL_DIR}/server.ts" "\$@"
EOF
  chmod 0755 "${BIN_DIR}/pqssh-server"
fi

# Append BIN_DIR to shell PATH automatically if not already present
if [[ "$UPDATE_PATH" -eq 1 && ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
  EXPORT_LINE="export PATH=\"${BIN_DIR}:\$PATH\""
  for rc in "${HOME}/.bashrc" "${HOME}/.zshrc" "${HOME}/.profile"; do
    if [[ -f "$rc" ]] && ! grep -Fq "$BIN_DIR" "$rc" 2>/dev/null; then
      printf '\n# Added by pqssh installer\n%s\n' "$EXPORT_LINE" >> "$rc"
    fi
  done
  export PATH="${BIN_DIR}:${PATH}"
fi

# Optional systemd unit setup on Linux
if [[ "$INSTALL_SERVICE" -eq 1 ]]; then
  if [[ "$(uname -s)" == "Linux" ]] && command -v systemctl >/dev/null 2>&1; then
    SUDO_CMD=""
    if [[ "$IS_ROOT" -eq 0 ]]; then
      if command -v sudo >/dev/null 2>&1; then
        SUDO_CMD="sudo"
      else
        warn "systemctl requires root/sudo privileges; skipping systemd unit install."
      fi
    fi
    if [[ "$IS_ROOT" -eq 1 || -n "$SUDO_CMD" ]]; then
      if ! id -u pqssh >/dev/null 2>&1; then
        $SUDO_CMD useradd --system --home-dir /var/lib/pqssh --shell /usr/sbin/nologin pqssh || true
      fi
      $SUDO_CMD mkdir -p /etc/pqssh /var/lib/pqssh/keys /run/pqssh
      $SUDO_CMD cp "${INSTALL_DIR}/.env" /etc/pqssh/pqssh.env 2>/dev/null || true
      $SUDO_CMD chown -R pqssh:pqssh /var/lib/pqssh /etc/pqssh /run/pqssh "$INSTALL_DIR" || true
      $SUDO_CMD cp "${INSTALL_DIR}/deploy/pqssh.service" /etc/systemd/system/pqssh.service
      $SUDO_CMD systemctl daemon-reload
      $SUDO_CMD systemctl enable --now pqssh.service
      log "Systemd service 'pqssh.service' enabled and started."
    fi
  else
    warn "--service requested, but systemd is not available on this host."
  fi
fi

# 5. Run Post-Quantum Cryptography KAT self-test
log "Step 5/5: Running FIPS 203/204/205 self-test verification..."
"${BIN_DIR}/pqssh" selftest

echo ""
echo "================================================================"
echo "  pqssh installed and verified!"
echo "================================================================"
echo "  CLI command:     ${BIN_DIR}/pqssh"
if [[ "$MODE" == "full" ]]; then
  echo "  Server command:  ${BIN_DIR}/pqssh-server"
fi
echo "  Install root:    ${INSTALL_DIR}"
echo "  Config file:     ${CONFIG_DIR}/pqssh.toml"
echo "  Data directory:  ${DATA_DIR}"
echo ""
echo "Next:"
if [[ "$MODE" == "full" ]]; then
  echo "  1. Start dashboard + relay + PQC SSH daemon:"
  echo "       pqssh-server"
  echo "     Then open http://localhost:3000"
  echo "  2. Or share a live terminal from another machine:"
  echo "       pqssh share --relay ws://localhost:3000/pqssh-relay --peer-id \$(hostname)"
else
  echo "  1. Share this machine's shell behind any firewall:"
  echo "       pqssh share --relay wss://<dashboard-host>/pqssh-relay --peer-id \$(hostname)"
  echo "  2. Or observe a remote host:"
  echo "       pqssh observe user@peer --mode relay --relay-url wss://<dashboard-host>/pqssh-relay --peer-id <peer>"
fi
if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
  echo ""
  echo "Reload your shell or run: export PATH=\"${BIN_DIR}:\$PATH\""
fi

if [[ "$START_SERVER" -eq 1 && "$MODE" == "full" ]]; then
  echo ""
  log "Launching pqssh-server on http://localhost:3000 ..."
  exec "${BIN_DIR}/pqssh-server"
fi
