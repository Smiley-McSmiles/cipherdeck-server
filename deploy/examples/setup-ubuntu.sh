#!/usr/bin/env bash
# Headless Cipherdeck-Server setup for Ubuntu / Debian (systemd + optional Caddy)
# Run as root (or via sudo) from the repository root after building `cargo build --release`.
set -euo pipefail

BIN_PATH="${BIN_PATH:-target/release/cipherdeck-server}"
if [[ ! -x "$BIN_PATH" ]]; then
  echo "Building release binary..."
  cargo build --release
fi

install -m 0755 "$BIN_PATH" /usr/local/bin/cipherdeck-server
install -m 0644 deploy/systemd/sysusers-cipherdeck.conf /etc/sysusers.d/cipherdeck.conf
install -m 0644 deploy/systemd/tmpfiles-cipherdeck.conf /etc/tmpfiles.d/cipherdeck.conf
systemd-sysusers
systemd-tmpfiles --create

if [[ ! -f /etc/cipherdeck/cipherdeck-server.toml ]]; then
  install -m 0640 -o root -g cipherdeck cipherdeck-server.toml.example /etc/cipherdeck/cipherdeck-server.toml
  echo "Created /etc/cipherdeck/cipherdeck-server.toml — add [[auth.users]] (via 'cipherdeck-server hash-password') before starting."
fi

install -m 0644 deploy/systemd/cipherdeck-server.service /etc/systemd/system/cipherdeck-server.service
systemctl daemon-reload
systemctl enable --now cipherdeck-server

echo "Cipherdeck-Server is running under user 'cipherdeck'. Status:"
systemctl status cipherdeck-server --no-pager || true
