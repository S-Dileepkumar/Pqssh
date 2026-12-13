#!/usr/bin/env bash
set -euo pipefail

# pqssh — Clean Self-Uninstaller (uninstall.sh)

PURGE_DATA=0
PREFIX_DIR=""
for arg in "$@"; do
  case "$arg" in
    --purge) PURGE_DATA=1 ;;
    --prefix=*) PREFIX_DIR="${arg#--prefix=}" ;;
    --help|-h)
      cat <<'EOF'
Usage: ./uninstall.sh [--purge] [--prefix=PATH]

Removes installed pqssh commands, runtime files, and systemd unit (if present).
By default, configuration and keys/audit database are preserved.

Options:
  --purge         Also delete config, keys, and SQLite audit history
  --prefix=PATH   Uninstall from a custom --prefix directory
EOF
      exit 0
      ;;
  esac
done

if [[ -n "$PREFIX_DIR" ]]; then
  rm -f "${PREFIX_DIR%/}/bin/pqssh" "${PREFIX_DIR%/}/bin/pqssh-server"
  rm -rf "${PREFIX_DIR%/}/share/pqssh"
  if [[ "$PURGE_DATA" -eq 1 ]]; then
    rm -rf "${PREFIX_DIR%/}/etc/pqssh" "${PREFIX_DIR%/}/var/pqssh"
  fi
  echo "[pqssh-uninstall] Removed prefix installation at ${PREFIX_DIR%/}"
  exit 0
fi

IS_ROOT=0
if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
  IS_ROOT=1
fi

SUDO_CMD=""
if [[ "$IS_ROOT" -eq 0 ]] && command -v sudo >/dev/null 2>&1; then
  SUDO_CMD="sudo"
fi

if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files pqssh.service >/dev/null 2>&1; then
  echo "[pqssh-uninstall] Stopping and disabling pqssh.service..."
  $SUDO_CMD systemctl disable --now pqssh.service || true
  $SUDO_CMD rm -f /etc/systemd/system/pqssh.service
  $SUDO_CMD systemctl daemon-reload || true
fi

for bin_path in /usr/local/bin/pqssh /usr/local/bin/pqssh-server "${HOME}/.local/bin/pqssh" "${HOME}/.local/bin/pqssh-server"; do
  if [[ -f "$bin_path" || -L "$bin_path" ]]; then
    if [[ "$bin_path" == /usr/local/* && "$IS_ROOT" -eq 0 ]]; then
      $SUDO_CMD rm -f "$bin_path"
    else
      rm -f "$bin_path"
    fi
    echo "[pqssh-uninstall] Removed $bin_path"
  fi
done

for dir in /opt/pqssh "${HOME}/.local/share/pqssh"; do
  if [[ -d "$dir" ]]; then
    if [[ "$dir" == /opt/* && "$IS_ROOT" -eq 0 ]]; then
      $SUDO_CMD rm -rf "$dir"
    else
      rm -rf "$dir"
    fi
    echo "[pqssh-uninstall] Removed $dir"
  fi
done

if [[ "$PURGE_DATA" -eq 1 ]]; then
  for d in /etc/pqssh /var/lib/pqssh "${HOME}/.config/pqssh"; do
    if [[ -d "$d" ]]; then
      if [[ "$d" == /etc/* || "$d" == /var/* ]] && [[ "$IS_ROOT" -eq 0 ]]; then
        $SUDO_CMD rm -rf "$d"
      else
        rm -rf "$d"
      fi
      echo "[pqssh-uninstall] Purged $d"
    fi
  done
else
  echo "[pqssh-uninstall] Preserved config & keys (pass --purge to remove them)."
fi

echo "[pqssh-uninstall] Complete."
