#!/usr/bin/env bash
set -euo pipefail

# pqssh — Automated Prerequisite & Toolchain Installer (requirement.sh)
# Zero-pressure setup: detects Linux/macOS/WSL/Termux, installs missing system tools
# and Node.js >= 22 (with automatic user-space nvm fallback when non-root).

MIN_NODE_MAJOR=22
CHECK_ONLY=0
AUTO_YES=0
QUIET=0

for arg in "$@"; do
  case "$arg" in
    --check|-c) CHECK_ONLY=1 ;;
    --yes|-y|--non-interactive) AUTO_YES=1 ;;
    --quiet|-q) QUIET=1 ;;
    --help|-h)
      cat <<'EOF'
Usage: ./requirement.sh [OPTIONS]

Automatically checks and installs everything pqssh needs (Node.js >= 22, npm,
curl, tar, git, openssl, python3, and C/C++ build helpers if required).

Options:
  --check, -c           Only check requirements; do not install anything
  --yes, -y             Non-interactive mode (accept defaults without prompting)
  --quiet, -q           Minimal output
  --help, -h            Show this help message
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $arg (use --help for usage)" >&2
      exit 1
      ;;
  esac
done

log() {
  if [[ "$QUIET" -eq 0 ]]; then
    echo "[requirement] $*"
  fi
}

warn() {
  echo "[requirement] WARNING: $*" >&2
}

err() {
  echo "[requirement] ERROR: $*" >&2
}

SUDO=""
if [[ "${EUID:-$(id -u)}" -ne 0 ]] && command -v sudo >/dev/null 2>&1; then
  if [[ "$AUTO_YES" -eq 1 ]]; then
    if sudo -n true 2>/dev/null; then
      SUDO="sudo"
    fi
  else
    SUDO="sudo"
  fi
fi

detect_platform() {
  local uname_s
  uname_s="$(uname -s)"
  if [[ -n "${PREFIX:-}" && "$PREFIX" == *"com.termux"* ]]; then
    echo "termux"
    return
  fi
  case "$uname_s" in
    Linux)
      if [[ -f /etc/os-release ]]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        case "${ID:-}" in
          ubuntu|debian|raspbian|pop|linuxmint|kali) echo "debian" ;;
          fedora|rhel|centos|rocky|almalinux) echo "rhel" ;;
          arch|manjaro|endeavouros) echo "arch" ;;
          alpine) echo "alpine" ;;
          opensuse*|sles) echo "suse" ;;
          *)
            if [[ "${ID_LIKE:-}" == *"debian"* ]]; then echo "debian"
            elif [[ "${ID_LIKE:-}" == *"rhel"* || "${ID_LIKE:-}" == *"fedora"* ]]; then echo "rhel"
            elif [[ "${ID_LIKE:-}" == *"arch"* ]]; then echo "arch"
            else echo "linux-unknown"
            fi
            ;;
        esac
      else
        echo "linux-unknown"
      fi
      ;;
    Darwin) echo "macos" ;;
    *) echo "unknown" ;;
  esac
}

PLATFORM="$(detect_platform)"

node_major_version() {
  if ! command -v node >/dev/null 2>&1; then
    echo 0
    return
  fi
  node -p "process.versions.node.split('.')[0]" 2>/dev/null || echo 0
}

try_load_nvm() {
  export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
  if [[ -s "${NVM_DIR}/nvm.sh" ]]; then
    # shellcheck disable=SC1091
    . "${NVM_DIR}/nvm.sh"
    if [[ "$(node_major_version)" -lt "$MIN_NODE_MAJOR" ]]; then
      nvm use 22 >/dev/null 2>&1 || nvm use --lts >/dev/null 2>&1 || true
    fi
  fi
}

try_load_nvm

check_tools() {
  local missing=()
  for cmd in curl tar gzip openssl python3; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      missing+=("$cmd")
    fi
  done
  local nmaj
  nmaj="$(node_major_version)"
  if [[ "$nmaj" -lt "$MIN_NODE_MAJOR" ]]; then
    missing+=("node>=${MIN_NODE_MAJOR}")
  fi
  if ! command -v npm >/dev/null 2>&1; then
    missing+=("npm")
  fi
  if [[ "${#missing[@]}" -eq 0 ]]; then
    return 0
  fi
  printf '%s\n' "${missing[@]}"
  return 1
}

if [[ "$CHECK_ONLY" -eq 1 ]]; then
  if MISSING_OUT="$(check_tools)"; then
    log "All requirements satisfied: Node $(node -v), npm $(npm -v), python3, curl, tar, openssl."
    exit 0
  else
    log "Missing or outdated requirements:"
    echo "$MISSING_OUT" | sed 's/^/  - /'
    exit 1
  fi
fi

install_system_packages() {
  local need_pkgs=()
  command -v curl >/dev/null 2>&1 || need_pkgs+=("curl")
  command -v tar >/dev/null 2>&1 || need_pkgs+=("tar")
  command -v gzip >/dev/null 2>&1 || need_pkgs+=("gzip")
  command -v openssl >/dev/null 2>&1 || need_pkgs+=("openssl")
  command -v python3 >/dev/null 2>&1 || need_pkgs+=("python3")
  command -v git >/dev/null 2>&1 || need_pkgs+=("git")

  if [[ "${#need_pkgs[@]}" -eq 0 ]]; then
    return 0
  fi

  log "Installing base utilities (${need_pkgs[*]}) for ${PLATFORM}..."
  case "$PLATFORM" in
    debian)
      if [[ -n "$SUDO" || "${EUID:-$(id -u)}" -eq 0 ]]; then
        $SUDO apt-get update -qq
        DEBIAN_FRONTEND=noninteractive $SUDO apt-get install -y -qq ca-certificates "${need_pkgs[@]}"
      else
        warn "No root/sudo privileges to apt-get install: ${need_pkgs[*]}"
      fi
      ;;
    rhel)
      if [[ -n "$SUDO" || "${EUID:-$(id -u)}" -eq 0 ]]; then
        local mgr="dnf"
        command -v dnf >/dev/null 2>&1 || mgr="yum"
        $SUDO "$mgr" install -y -q ca-certificates "${need_pkgs[@]}"
      else
        warn "No root/sudo privileges to install: ${need_pkgs[*]}"
      fi
      ;;
    arch)
      if [[ -n "$SUDO" || "${EUID:-$(id -u)}" -eq 0 ]]; then
        $SUDO pacman -Sy --noconfirm --needed ca-certificates "${need_pkgs[@]/python3/python}"
      fi
      ;;
    alpine)
      if [[ -n "$SUDO" || "${EUID:-$(id -u)}" -eq 0 ]]; then
        $SUDO apk add --no-cache ca-certificates bash "${need_pkgs[@]}"
      fi
      ;;
    suse)
      if [[ -n "$SUDO" || "${EUID:-$(id -u)}" -eq 0 ]]; then
        $SUDO zypper --non-interactive install -y ca-certificates "${need_pkgs[@]}"
      fi
      ;;
    macos)
      if command -v brew >/dev/null 2>&1; then
        brew install "${need_pkgs[@]}" || true
      else
        warn "Homebrew not found; ensure curl, tar, openssl, python3 are available via Xcode CLT."
      fi
      ;;
    termux)
      pkg update -y >/dev/null
      pkg install -y "${need_pkgs[@]/python3/python}"
      ;;
    *)
      warn "Unsupported auto-package platform '${PLATFORM}'. Continuing with available tools."
      ;;
  esac
}

install_node_via_nvm() {
  if ! command -v curl >/dev/null 2>&1; then
    err "curl is needed to install Node.js 22 via nvm."
    return 1
  fi
  log "Installing Node.js 22 locally into ${HOME}/.nvm (no root required)..."
  export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
  mkdir -p "$NVM_DIR"
  if [[ ! -s "${NVM_DIR}/nvm.sh" ]]; then
    curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh | PROFILE=/dev/null bash
  fi
  # shellcheck disable=SC1091
  . "${NVM_DIR}/nvm.sh"
  nvm install 22
  nvm alias default 22
  nvm use 22
}

install_nodejs_22() {
  local nmaj
  nmaj="$(node_major_version)"
  if [[ "$nmaj" -ge "$MIN_NODE_MAJOR" ]] && command -v npm >/dev/null 2>&1; then
    log "Node.js $(node -v) and npm $(npm -v) already meet >= v${MIN_NODE_MAJOR}."
    return 0
  fi

  log "Provisioning Node.js >= v${MIN_NODE_MAJOR}..."
  case "$PLATFORM" in
    debian)
      if [[ -n "$SUDO" || "${EUID:-$(id -u)}" -eq 0 ]]; then
        curl -fsSL https://deb.nodesource.com/setup_22.x | $SUDO -E bash -
        DEBIAN_FRONTEND=noninteractive $SUDO apt-get install -y -qq nodejs
      else
        install_node_via_nvm
      fi
      ;;
    rhel)
      if [[ -n "$SUDO" || "${EUID:-$(id -u)}" -eq 0 ]]; then
        curl -fsSL https://rpm.nodesource.com/setup_22.x | $SUDO -E bash -
        local mgr="dnf"
        command -v dnf >/dev/null 2>&1 || mgr="yum"
        $SUDO "$mgr" install -y -q nodejs
      else
        install_node_via_nvm
      fi
      ;;
    arch)
      if [[ -n "$SUDO" || "${EUID:-$(id -u)}" -eq 0 ]]; then
        $SUDO pacman -Sy --noconfirm --needed nodejs npm
      else
        install_node_via_nvm
      fi
      ;;
    alpine)
      if [[ -n "$SUDO" || "${EUID:-$(id -u)}" -eq 0 ]]; then
        $SUDO apk add --no-cache nodejs npm
      else
        install_node_via_nvm
      fi
      ;;
    suse)
      if [[ -n "$SUDO" || "${EUID:-$(id -u)}" -eq 0 ]]; then
        $SUDO zypper --non-interactive install -y nodejs22 npm22 || install_node_via_nvm
      else
        install_node_via_nvm
      fi
      ;;
    macos)
      if command -v brew >/dev/null 2>&1; then
        brew install node@22
        brew link --overwrite --force node@22 >/dev/null 2>&1 || true
      else
        install_node_via_nvm
      fi
      ;;
    termux)
      pkg install -y nodejs-lts
      ;;
    *)
      install_node_via_nvm
      ;;
  esac

  try_load_nvm
  nmaj="$(node_major_version)"
  if [[ "$nmaj" -lt "$MIN_NODE_MAJOR" ]]; then
    warn "System Node.js is still < ${MIN_NODE_MAJOR} (detected $(node -v 2>/dev/null || echo none)); switching to user-space nvm Node 22."
    install_node_via_nvm
  fi
}

install_system_packages
install_nodejs_22

if ! check_tools >/dev/null 2>&1; then
  err "Some required tools are still missing after installation:"
  check_tools || true
  exit 1
fi

log "Ready! Environment check passed:"
log "  OS/Platform: ${PLATFORM}"
log "  Node.js:     $(node -v)"
log "  npm:         $(npm -v)"
log "  Python:      $(python3 --version 2>&1)"
log "  OpenSSL:     $(openssl version 2>&1)"
