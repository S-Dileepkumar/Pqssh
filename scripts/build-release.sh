#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="$(node -p "JSON.parse(require('fs').readFileSync('package.json','utf8')).version")"
OUT_DIR="${ROOT_DIR}/release"
RELEASE_BASE_URL="${PQSSH_RELEASE_BASE_URL:-}"

echo "=== Building pqssh v${VERSION} release artifacts ==="

npm run lint
npm run build
npm run pqssh -- selftest

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

FULL_ARCHIVE="pqssh-v${VERSION}-linux-x86_64-node22.tar.gz"
CLI_ARCHIVE="pqssh-v${VERSION}-cli.tar.gz"

tar -czf "${OUT_DIR}/${FULL_ARCHIVE}" \
  --transform "s,^,pqssh-${VERSION}/," \
  bin src/core agent config deploy docs gateway scripts dist \
  server.ts package.json tsconfig.json requirement.sh install.sh uninstall.sh \
  README.md HOW_TO_USE.md SECURITY.md THREAT-MODEL.md ARCHITECTURE.md LICENSE

tar -czf "${OUT_DIR}/${CLI_ARCHIVE}" \
  --transform "s,^,pqssh-cli-${VERSION}/," \
  bin src/core agent config deploy docs gateway scripts \
  package.json tsconfig.json requirement.sh install.sh uninstall.sh \
  README.md HOW_TO_USE.md SECURITY.md THREAT-MODEL.md ARCHITECTURE.md LICENSE

if [[ -n "$RELEASE_BASE_URL" ]]; then
  sed \
    -e "s|__PQSSH_RELEASE_URL__|${RELEASE_BASE_URL%/}|g" \
    -e "s|__PQSSH_RELEASE_ARCHIVE__|${CLI_ARCHIVE}|g" \
    scripts/install-linux.sh > "${OUT_DIR}/pqssh-install.sh"
else
  sed \
    -e "s|__PQSSH_RELEASE_ARCHIVE__|${CLI_ARCHIVE}|g" \
    scripts/install-linux.sh > "${OUT_DIR}/pqssh-install.sh"
fi
chmod 0755 "${OUT_DIR}/pqssh-install.sh"
cp agent/pqssh_mobile_agent.py "${OUT_DIR}/pqssh-mobile-agent.py"

(
  cd "$OUT_DIR"
  sha256sum "$FULL_ARCHIVE" "$CLI_ARCHIVE" pqssh-install.sh pqssh-mobile-agent.py > SHA256SUMS
  sha384sum "$FULL_ARCHIVE" "$CLI_ARCHIVE" pqssh-install.sh pqssh-mobile-agent.py > SHA384SUMS

  node -e '
    const fs = require("fs");
    const crypto = require("crypto");
    const version = process.argv[1];
    const files = process.argv.slice(2);
    const artifacts = {};
    for (const file of files) {
      const buf = fs.readFileSync(file);
      artifacts[file] = {
        sizeBytes: buf.length,
        sha256: crypto.createHash("sha256").update(buf).digest("hex"),
        sha384: crypto.createHash("sha384").update(buf).digest("hex"),
      };
    }
    fs.writeFileSync(
      "manifest.json",
      JSON.stringify({ version, generatedAt: new Date().toISOString(), artifacts }, null, 2) + "\n"
    );
  ' "$VERSION" "$FULL_ARCHIVE" "$CLI_ARCHIVE" pqssh-install.sh pqssh-mobile-agent.py

  sha256sum -c SHA256SUMS
  sha384sum -c SHA384SUMS
)

echo ""
echo "Release artifacts ready in ${OUT_DIR}:"
ls -lh "$OUT_DIR"
