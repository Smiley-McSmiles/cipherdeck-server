#!/usr/bin/env sh
# Detect existing web server (nginx, Apache, or none -> Caddy) and configure
# an isolated reverse proxy for Cipherdeck-Server without modifying existing sites.
# Run as root (or via sudo).
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)"

DOMAIN="${CIPHERDECK_DOMAIN:-}"
UPSTREAM="${CIPHERDECK_UPSTREAM:-127.0.0.1:8443}"
NO_CERTBOT=0

while [ $# -gt 0 ]; do
  case "$1" in
    --domain)
      DOMAIN="${2:?missing value for --domain}"
      shift 2
      ;;
    --upstream)
      UPSTREAM="${2:?missing value for --upstream}"
      shift 2
      ;;
    --no-certbot)
      NO_CERTBOT=1
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--domain DOMAIN] [--upstream HOST:PORT] [--no-certbot] [DOMAIN]"
      exit 0
      ;;
    *)
      if [ -z "$DOMAIN" ]; then
        DOMAIN="$1"
      fi
      shift
      ;;
  esac
done

strip_port() {
  case "$1" in
    *:*) printf '%s\n' "${1%%:*}" ;;
    *)   printf '%s\n' "$1" ;;
  esac
}

svc_active() {
  for s in "$@"; do
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$s" 2>/dev/null; then
      return 0
    fi
    if command -v rc-service >/dev/null 2>&1 && rc-service "$s" status >/dev/null 2>&1; then
      return 0
    fi
    if command -v sv >/dev/null 2>&1 && sv status "$s" >/dev/null 2>&1; then
      return 0
    fi
    if command -v service >/dev/null 2>&1 && service "$s" onestatus >/dev/null 2>&1; then
      return 0
    fi
  done
  return 1
}

svc_reload() {
  for s in "$@"; do
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$s" 2>/dev/null; then
      systemctl reload "$s" && return 0
    fi
    if command -v rc-service >/dev/null 2>&1 && rc-service "$s" status >/dev/null 2>&1; then
      rc-service "$s" reload && return 0
    fi
    if command -v sv >/dev/null 2>&1 && sv status "$s" >/dev/null 2>&1; then
      sv reload "$s" && return 0
    fi
    if command -v service >/dev/null 2>&1 && service "$s" onestatus >/dev/null 2>&1; then
      service "$s" reload && return 0
    fi
  done
  return 1
}

detect_proxy() {
  if command -v ss >/dev/null 2>&1; then
    LISTENERS="$(ss -tlnp 2>/dev/null || true)"
    case "$LISTENERS" in
      *":80 "*nginx*|*":443 "*nginx*) echo "nginx"; return 0 ;;
      *":80 "*httpd*|*":443 "*httpd*|*":80 "*apache*|*":443 "*apache*) echo "apache"; return 0 ;;
      *":80 "*caddy*|*":443 "*caddy*) echo "caddy"; return 0 ;;
    esac
  fi
  if svc_active nginx; then echo "nginx"; return 0; fi
  if svc_active httpd apache2 apache24; then echo "apache"; return 0; fi
  if svc_active cipherdeck-caddy caddy; then echo "caddy"; return 0; fi
  echo "none"
}

PROXY="$(detect_proxy)"
echo "Detected web proxy on ports 80/443: $PROXY"

if [ "$PROXY" = "nginx" ]; then
  if command -v setsebool >/dev/null 2>&1 && command -v getenforce >/dev/null 2>&1; then
    if [ "$(getenforce 2>/dev/null || true)" != "Disabled" ]; then
      setsebool -P httpd_can_network_connect 1 || true
    fi
  fi

  if [ -z "$DOMAIN" ]; then
    echo "nginx is already running on 80/443 (skipping cipherdeck-caddy to avoid port conflict)."
    echo "To configure nginx for your domain, run:"
    echo "  sudo cipherdeck-server --domain vault.example.com"
    echo "  sudo certbot --nginx -d vault.example.com"
    exit 0
  fi

  HOST="$(strip_port "$DOMAIN")"
  if command -v cipherdeck-server >/dev/null 2>&1; then
    cipherdeck-server --domain "$DOMAIN"
  else
    if [ -d /etc/nginx/sites-available ] && [ -d /etc/nginx/sites-enabled ]; then
      CONF="/etc/nginx/sites-available/cipherdeck.conf"
    elif [ -d /usr/local/etc/nginx/conf.d ]; then
      CONF="/usr/local/etc/nginx/conf.d/cipherdeck.conf"
    else
      mkdir -p /etc/nginx/conf.d
      CONF="/etc/nginx/conf.d/cipherdeck.conf"
    fi
    cat >"$CONF" <<EOF
# Managed by cipherdeck-server
server {
    listen 80;
    listen [::]:80;
    server_name $HOST;

    client_max_body_size 65M;

    location / {
        proxy_pass http://$UPSTREAM;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
EOF
    if [ "$CONF" = "/etc/nginx/sites-available/cipherdeck.conf" ]; then
      ln -sf "$CONF" /etc/nginx/sites-enabled/cipherdeck.conf
    fi
    if ! nginx -t; then
      rm -f "$CONF" /etc/nginx/sites-enabled/cipherdeck.conf
      exit 1
    fi
    svc_reload nginx || nginx -s reload
  fi

  if [ "$NO_CERTBOT" -eq 0 ] && [ "$HOST" != "localhost" ] && [ "$HOST" != "vault.example.com" ]; then
    if command -v certbot >/dev/null 2>&1; then
      certbot --nginx -d "$HOST" || echo "Note: run 'sudo certbot --nginx -d $HOST' once DNS points here."
    else
      echo "To enable HTTPS with Let's Encrypt, install certbot and run:"
      echo "  sudo certbot --nginx -d $HOST"
    fi
  fi
  exit 0
fi

if [ "$PROXY" = "apache" ]; then
  if command -v a2enmod >/dev/null 2>&1; then
    a2enmod proxy proxy_http ssl headers >/dev/null 2>&1 || true
  fi
  if command -v setsebool >/dev/null 2>&1 && command -v getenforce >/dev/null 2>&1; then
    if [ "$(getenforce 2>/dev/null || true)" != "Disabled" ]; then
      setsebool -P httpd_can_network_connect 1 || true
    fi
  fi

  if [ -z "$DOMAIN" ]; then
    echo "Apache is already running on 80/443 (skipping cipherdeck-caddy to avoid port conflict)."
    echo "To configure Apache for your domain, run:"
    echo "  sudo cipherdeck-server --domain vault.example.com"
    echo "  sudo certbot --apache -d vault.example.com"
    exit 0
  fi

  HOST="$(strip_port "$DOMAIN")"
  if command -v cipherdeck-server >/dev/null 2>&1; then
    cipherdeck-server --domain "$DOMAIN"
  else
    if [ -d /etc/apache2/sites-available ]; then
      CONF="/etc/apache2/sites-available/cipherdeck.conf"
    elif [ -d /etc/httpd/conf.d ]; then
      CONF="/etc/httpd/conf.d/cipherdeck.conf"
    elif [ -d /usr/local/etc/apache24/Includes ]; then
      CONF="/usr/local/etc/apache24/Includes/cipherdeck.conf"
    else
      mkdir -p /etc/httpd/conf/extra
      CONF="/etc/httpd/conf/extra/cipherdeck.conf"
    fi
    cat >"$CONF" <<EOF
# Managed by cipherdeck-server
<VirtualHost *:80>
    ServerName $HOST

    ProxyPreserveHost On
    RequestHeader set X-Forwarded-Proto expr=%{REQUEST_SCHEME}
    LimitRequestBody 68157440

    ProxyPass / http://$UPSTREAM/
    ProxyPassReverse / http://$UPSTREAM/
</VirtualHost>
EOF
    if [ "$CONF" = "/etc/apache2/sites-available/cipherdeck.conf" ]; then
      a2ensite cipherdeck.conf >/dev/null 2>&1 || true
    fi
    if command -v apache2ctl >/dev/null 2>&1; then
      apache2ctl configtest || { rm -f "$CONF"; exit 1; }
    else
      httpd -t || { rm -f "$CONF"; exit 1; }
    fi
    svc_reload httpd apache2 apache24 || true
  fi

  if [ "$NO_CERTBOT" -eq 0 ] && [ "$HOST" != "localhost" ] && [ "$HOST" != "vault.example.com" ]; then
    if command -v certbot >/dev/null 2>&1; then
      certbot --apache -d "$HOST" || echo "Note: run 'sudo certbot --apache -d $HOST' once DNS points here."
    else
      echo "To enable HTTPS with Let's Encrypt, install certbot and run:"
      echo "  sudo certbot --apache -d $HOST"
    fi
  fi
  exit 0
fi

# Neither nginx nor Apache is active -> install & configure Caddy
if ! command -v caddy >/dev/null 2>&1; then
  echo "Installing Caddy..."
  if command -v dnf >/dev/null 2>&1; then
    if ! dnf install -y caddy; then
      dnf install -y 'dnf-command(copr)'
      dnf copr enable -y @caddy/caddy
      dnf install -y caddy
    fi
  elif command -v apt-get >/dev/null 2>&1; then
    apt-get update && apt-get install -y caddy
  elif command -v pacman >/dev/null 2>&1; then
    pacman -Sy --noconfirm caddy
  elif command -v xbps-install >/dev/null 2>&1; then
    xbps-install -Sy caddy
  elif command -v pkg >/dev/null 2>&1; then
    pkg install -y caddy
  elif command -v pkg_add >/dev/null 2>&1; then
    pkg_add caddy
  else
    echo "Could not detect package manager to install Caddy; please install Caddy manually."
    exit 1
  fi
fi

CADDY_BIN="$(command -v caddy)"
if [ -d /usr/bin ] && [ ! -x /usr/bin/caddy ]; then
  ln -sf "$CADDY_BIN" /usr/bin/caddy
fi

if [ -n "$DOMAIN" ] && command -v cipherdeck-server >/dev/null 2>&1; then
  cipherdeck-server --domain "$DOMAIN"
fi

if command -v systemctl >/dev/null 2>&1 && [ -f "$REPO_ROOT/deploy/systemd/cipherdeck-caddy.service" ]; then
  install -Dm 0644 "$REPO_ROOT/deploy/systemd/cipherdeck-caddy.service" /etc/systemd/system/cipherdeck-caddy.service
  systemctl daemon-reload
  if [ -n "$DOMAIN" ]; then
    systemctl enable --now cipherdeck-caddy
  else
    echo "To enable persistent Caddy HTTPS reverse proxy:"
    echo "  sudo cipherdeck-server --domain vault.example.com"
    echo "  sudo systemctl enable --now cipherdeck-caddy"
  fi
fi
