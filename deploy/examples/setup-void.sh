#!/bin/sh
# Headless Cipherdeck-Server setup for Void Linux (runit)
# Run as root from the repository root.
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

BIN_PATH="${BIN_PATH:-$REPO_ROOT/target/release/cipherdeck-server}"
if [ ! -x "$BIN_PATH" ]; then
  echo "Building release binary..."
  if [ -n "${SUDO_USER:-}" ]; then
    sudo -u "$SUDO_USER" env PATH="$PATH" cargo build --release
  else
    cargo build --release
  fi
fi

if ! id cipherdeck >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/cipherdeck --shell /usr/sbin/nologin cipherdeck
fi

install -Dm 0755 "$BIN_PATH" /usr/local/bin/cipherdeck-server
install -Dm 0644 deploy/man/cipherdeck-server.1 /usr/local/share/man/man1/cipherdeck-server.1
install -d -m 0750 -o cipherdeck -g cipherdeck /var/lib/cipherdeck
install -d -m 0750 -o root -g cipherdeck /etc/cipherdeck

if [ ! -f /etc/cipherdeck/cipherdeck-server.toml ]; then
  install -m 0640 -o root -g cipherdeck cipherdeck-server.toml.example /etc/cipherdeck/cipherdeck-server.toml
  echo "Created /etc/cipherdeck/cipherdeck-server.toml — add a user with: cipherdeck-server add-user <username>"
fi

if ! command -v caddy >/dev/null 2>&1; then
  echo "Installing Caddy..."
  xbps-install -Sy caddy
fi

mkdir -p /etc/sv /var/service
cp -r deploy/runit/cipherdeck-server /etc/sv/cipherdeck-server
chmod +x /etc/sv/cipherdeck-server/run /etc/sv/cipherdeck-server/log/run
ln -sfn /etc/sv/cipherdeck-server /var/service/cipherdeck-server

echo "Void Linux runit service enabled at /var/service/cipherdeck-server (user: cipherdeck)."
