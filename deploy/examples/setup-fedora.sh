#!/usr/bin/env bash
# Headless Cipherdeck-Server setup for Fedora / RHEL (systemd + SELinux + firewalld notes)
# Run as root (or via sudo) from the repository root.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

BIN_PATH="${BIN_PATH:-$REPO_ROOT/target/release/cipherdeck-server}"
if [[ ! -x "$BIN_PATH" ]]; then
  echo "Building release binary..."
  if [[ -n "${SUDO_USER:-}" ]]; then
    sudo -u "$SUDO_USER" env PATH="$PATH" cargo build --release
  else
    cargo build --release
  fi
fi

install -Dm 0755 "$BIN_PATH" /usr/local/bin/cipherdeck-server
ln -sf /usr/local/bin/cipherdeck-server /usr/bin/cipherdeck-server
install -Dm 0644 deploy/man/cipherdeck-server.1 /usr/local/share/man/man1/cipherdeck-server.1
install -Dm 0644 deploy/systemd/sysusers-cipherdeck.conf /etc/sysusers.d/cipherdeck.conf
install -Dm 0644 deploy/systemd/tmpfiles-cipherdeck.conf /etc/tmpfiles.d/cipherdeck.conf
systemd-sysusers
systemd-tmpfiles --create

# Restore SELinux file contexts if SELinux is enforcing
if command -v restorecon >/dev/null 2>&1; then
  restorecon -v /usr/local/bin/cipherdeck-server || true
  restorecon -Rv /var/lib/cipherdeck /etc/cipherdeck || true
fi

if [[ ! -f /etc/cipherdeck/cipherdeck-server.toml ]]; then
  install -d -m 0750 -o root -g cipherdeck /etc/cipherdeck
  install -m 0640 -o root -g cipherdeck cipherdeck-server.toml.example /etc/cipherdeck/cipherdeck-server.toml
  echo "Created /etc/cipherdeck/cipherdeck-server.toml — add a user with: sudo cipherdeck-server add-user <username>"
fi

install -Dm 0644 deploy/caddy/Caddyfile /etc/cipherdeck/Caddyfile
if [[ ! -f /etc/cipherdeck/caddy.env ]]; then
  install -m 0640 -o root -g cipherdeck deploy/caddy/caddy.env.example /etc/cipherdeck/caddy.env
  echo "Created /etc/cipherdeck/caddy.env — edit CIPHERDECK_DOMAIN for your domain/port."
fi

if ! command -v caddy >/dev/null 2>&1; then
  echo "Installing Caddy..."
  if ! dnf install -y caddy; then
    dnf install -y 'dnf-command(copr)'
    dnf copr enable -y @caddy/caddy
    dnf install -y caddy
  fi
fi
CADDY_BIN="$(command -v caddy)"
if [[ "$CADDY_BIN" != "/usr/bin/caddy" ]]; then
  ln -sf "$CADDY_BIN" /usr/bin/caddy
fi

install -Dm 0644 deploy/systemd/cipherdeck-server.service /etc/systemd/system/cipherdeck-server.service
install -Dm 0644 deploy/systemd/cipherdeck-caddy.service /etc/systemd/system/cipherdeck-caddy.service
systemctl daemon-reload
systemctl enable --now cipherdeck-server

# Optional: if exposing Caddy on 80/443 (keep 8443 bound to 127.0.0.1 behind Caddy):
# firewall-cmd --permanent --add-service=http --add-service=https
# firewall-cmd --reload

echo "Cipherdeck-Server installed and enabled under user 'cipherdeck'."
echo "To enable persistent Caddy HTTPS reverse proxy: edit /etc/cipherdeck/caddy.env and run:"
echo "  sudo systemctl enable --now cipherdeck-caddy"
