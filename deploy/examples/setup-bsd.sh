#!/bin/sh
# Headless Cipherdeck-Server setup example for FreeBSD / OpenBSD (dedicated cipherdeck user + rc.d)
# Run as root from the repository root after `cargo build --release`.
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

OS="$(uname -s)"
BIN_PATH="${BIN_PATH:-$REPO_ROOT/target/release/cipherdeck-server}"
if [ ! -x "$BIN_PATH" ]; then
  echo "Building release binary..."
  if [ -n "${SUDO_USER:-}" ] && command -v sudo >/dev/null 2>&1; then
    sudo -u "$SUDO_USER" env PATH="$PATH" cargo build --release
  else
    cargo build --release
  fi
fi

mkdir -p /usr/local/bin /usr/local/share/man/man1
install -m 0755 "$BIN_PATH" /usr/local/bin/cipherdeck-server
install -m 0644 deploy/man/cipherdeck-server.1 /usr/local/share/man/man1/cipherdeck-server.1

if [ "$OS" = "FreeBSD" ]; then
  if ! command -v caddy >/dev/null 2>&1; then
    echo "Installing Caddy..."
    pkg install -y caddy
  fi
  if ! pw groupshow cipherdeck >/dev/null 2>&1; then
    pw groupadd cipherdeck
  fi
  if ! pw usershow cipherdeck >/dev/null 2>&1; then
    pw useradd cipherdeck -g cipherdeck -d /var/db/cipherdeck -s /usr/sbin/nologin -c "Cipherdeck Vault Sync Server"
  fi
  install -d -m 0750 -o cipherdeck -g cipherdeck /var/db/cipherdeck
  install -d -m 0750 -o root -g cipherdeck /usr/local/etc/cipherdeck
  if [ ! -f /usr/local/etc/cipherdeck/cipherdeck-server.toml ]; then
    install -m 0640 -o root -g cipherdeck cipherdeck-server.toml.example /usr/local/etc/cipherdeck/cipherdeck-server.toml
    sed -i '' 's|/var/lib/cipherdeck|/var/db/cipherdeck|g' /usr/local/etc/cipherdeck/cipherdeck-server.toml
  fi

  mkdir -p /usr/local/etc/rc.d
  cat << 'EOF' > /usr/local/etc/rc.d/cipherdeck_server
#!/bin/sh
# PROVIDE: cipherdeck_server
# REQUIRE: NETWORKING
# KEYWORD: shutdown

. /etc/rc.subr

name="cipherdeck_server"
rcvar="cipherdeck_server_enable"
cipherdeck_server_user="cipherdeck"
pidfile="/var/run/${name}.pid"
command="/usr/sbin/daemon"
command_args="-P ${pidfile} -r -f -u ${cipherdeck_server_user} /usr/local/bin/cipherdeck-server serve --config /usr/local/etc/cipherdeck/cipherdeck-server.toml"

load_rc_config $name
: ${cipherdeck_server_enable:="NO"}
run_rc_command "$1"
EOF
  chmod 0755 /usr/local/etc/rc.d/cipherdeck_server
  sysrc cipherdeck_server_enable="YES"
  service cipherdeck_server start
  echo "FreeBSD rc.d service installed and started."
elif [ "$OS" = "OpenBSD" ]; then
  if ! command -v caddy >/dev/null 2>&1; then
    echo "Installing Caddy..."
    pkg_add caddy
  fi
  if ! id _cipherdeck >/dev/null 2>&1; then
    useradd -g =uid -d /var/cipherdeck -s /sbin/nologin -L daemon _cipherdeck
  fi
  install -d -m 0750 -o _cipherdeck -g _cipherdeck /var/cipherdeck
  install -d -m 0750 -o root -g _cipherdeck /etc/cipherdeck
  if [ ! -f /etc/cipherdeck/cipherdeck-server.toml ]; then
    install -m 0640 -o root -g _cipherdeck cipherdeck-server.toml.example /etc/cipherdeck/cipherdeck-server.toml
    sed -i 's|/var/lib/cipherdeck|/var/cipherdeck|g' /etc/cipherdeck/cipherdeck-server.toml
  fi

  mkdir -p /etc/rc.d
  cat << 'EOF' > /etc/rc.d/cipherdeck_server
#!/bin/ksh
daemon="/usr/local/bin/cipherdeck-server"
daemon_flags="serve --config /etc/cipherdeck/cipherdeck-server.toml"
daemon_user="_cipherdeck"

. /etc/rc.d/rc.subr
rc_bg=YES
rc_reload=NO
rc_cmd $1
EOF
  chmod 0755 /etc/rc.d/cipherdeck_server
  rcctl enable cipherdeck_server
  rcctl start cipherdeck_server
  echo "OpenBSD rc.d service installed and started."
else
  echo "Unsupported BSD OS: $OS (supports FreeBSD and OpenBSD)"
  exit 1
fi
