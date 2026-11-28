<div align="center">
  <img src="assets/cipherdeck-icon.svg" alt="CipherDeck Icon" width="120" height="120" />
  <h1>CipherDeck Server</h1>
  <p>
    <strong>Fast, lightweight, zero-knowledge Linux backend for syncing encrypted <code>.cdeck</code> vaults</strong><br />
    Built with Rust, Axum, and Tokio — featuring per-user namespaces, atomic writes, rotating backups, and Argon2id auth.
  </p>

  <p>
    <img src="https://img.shields.io/badge/Rust-2021-orange?style=for-the-badge&logo=rust&logoColor=white" alt="Rust" />
    <img src="https://img.shields.io/badge/Axum-0.7-3584e4?style=for-the-badge&logo=rust&logoColor=white" alt="Axum" />
    <img src="https://img.shields.io/badge/License-MIT-2ec27e?style=for-the-badge" alt="MIT License" />
    <img src="https://img.shields.io/badge/Auth-Argon2id%20%2B%20BLAKE3-62a0ea?style=for-the-badge" alt="Argon2id + BLAKE3" />
    <img src="https://img.shields.io/badge/Containers-Docker%20%26%20Podman-892ca0?style=for-the-badge&logo=podman&logoColor=white" alt="Docker & Podman" />
  </p>
</div>

---

## Features

- **Zero-Knowledge Whole-Vault Sync** — Stores opaque `.cdeck` / `.wsafe` encrypted blobs without ever decrypting them.
- **Per-User Namespaces & Login** — `POST /api/v1/login` (username + sync password) issues signed `cds_` session tokens scoped strictly to `vaults/<username>/`, alongside optional static bearer tokens (`[[auth.tokens]]` and legacy `token_hashes`).
- **Atomic Writes & Rotating Backups** — Tempfile + `fsync` + `rename` with configurable rotating backups (`backups/<username>/<vault_id>/<timestamp>_rev<N>.cdeck`).
- **Bandwidth & Conflict Control** — SHA-256 `ETag` (`If-None-Match` → `304 Not Modified`), idempotent uploads, and optimistic concurrency (`If-Match` / `If-None-Match: *` → `409 Conflict` with `server_meta`).
- **Security Hardening** — Argon2id PHC hashes, keyed BLAKE3 constant-time token cache, per-IP request & auth-failure rate limiting (`trust_proxy` aware), strict `vault_id` path-traversal validation, `.cdeck` 96-byte magic header checks, and configurable max vault size.
- **Self-Contained Deployment** — Includes [`Caddyfile`](deploy/caddy/Caddyfile), systemd, runit, OpenRC, BSD `rc.d` examples, [`Containerfile`](Containerfile), and [`compose.yaml`](compose.yaml).

---

## Quick Start (From Source)

```bash
cargo build --release

# Check version
./target/release/cipherdeck-server --version

# Add a user directly into cipherdeck-server.toml (hashes password with Argon2id)
sudo cipherdeck-server add-user alice
# (or: sudo cipherdeck-server hash-password --username alice)

# Or print a raw Argon2id password hash without modifying any file
./target/release/cipherdeck-server hash-password

# Or generate a static bearer token + Argon2id hash
./target/release/cipherdeck-server gen-token
```

Copy [`cipherdeck-server.toml.example`](cipherdeck-server.toml.example) to `/etc/cipherdeck/cipherdeck-server.toml`, add your `[[auth.users]]` or `auth.token_hashes`, and run:

```bash
./target/release/cipherdeck-server check-config --config /etc/cipherdeck/cipherdeck-server.toml
./target/release/cipherdeck-server serve --config /etc/cipherdeck/cipherdeck-server.toml
```

---

## CLI & User Management

Run `cipherdeck-server --help` (or `man cipherdeck-server` after installing with the setup scripts) for full CLI documentation, or visit the [GitHub repository](https://github.com/Smiley-McSmiles/cipherdeck-server).

### Subcommands

| Command | Purpose |
| :--- | :--- |
| `cipherdeck-server serve [--config <PATH>]` | Start the HTTP sync server (default) |
| `cipherdeck-server add-user <USERNAME> [--password <PW>] [--config <PATH>]` | Add or update a `[[auth.users]]` entry directly in `cipherdeck-server.toml` |
| `cipherdeck-server hash-password [PW] [--username <USER>] [--config <PATH>]` | Hash a sync password with Argon2id (writes to TOML if `--username` is given) |
| `cipherdeck-server set-domain <DOMAIN>` (or `--domain <DOMAIN>`) | Set `CIPHERDECK_DOMAIN` in `caddy.env` and update active `nginx` / `Apache` `cipherdeck.conf` (tested & reloaded safely) |
| `cipherdeck-server gen-token` | Generate a random static bearer token + its Argon2id PHC hash |
| `cipherdeck-server hash-token [TOKEN]` | Hash an existing bearer token with Argon2id |
| `cipherdeck-server check-config [--config <PATH>]` | Validate the TOML config + environment overrides and exit |

### Creating & Updating Users

Because `/etc/cipherdeck/cipherdeck-server.toml` is owned by `root:cipherdeck` (`0640`), run user-management commands with `sudo`:

```bash
# Interactive password prompt (hidden input), writes [[auth.users]] to /etc/cipherdeck/cipherdeck-server.toml
sudo cipherdeck-server add-user alice

# Equivalent using hash-password --username
sudo cipherdeck-server hash-password --username alice

# Specify a custom config file path
cipherdeck-server add-user alice --config ./cipherdeck-server.toml
```

> [!TIP]
> Restart `cipherdeck-server` (e.g., `sudo systemctl restart cipherdeck-server`) after adding or updating users so the running process reloads the configuration.

---

## Configuration (`cipherdeck-server.toml`)

See [`cipherdeck-server.toml.example`](cipherdeck-server.toml.example) for all options.

### Environment Variable Overrides

| Variable | Config Equivalent | Default |
| :--- | :--- | :--- |
| `CIPHERDECK_CONFIG` | `--config` path | *(none)* |
| `CIPHERDECK_LISTEN` | `server.listen` | `127.0.0.1:8443` |
| `CIPHERDECK_TRUST_PROXY` | `server.trust_proxy` | `false` |
| `CIPHERDECK_DATA_DIR` | `storage.data_dir` | `/var/lib/cipherdeck` |
| `CIPHERDECK_MAX_VAULT_SIZE_MB` | `storage.max_vault_size_bytes` (MiB) | `64` |
| `CIPHERDECK_MAX_VAULT_SIZE_BYTES` | `storage.max_vault_size_bytes` (bytes) | `67108864` |
| `CIPHERDECK_BACKUPS_KEEP` | `storage.backups_keep` | `5` |
| `CIPHERDECK_VALIDATE_MAGIC` | `storage.validate_cdeck_magic` | `true` |
| `CIPHERDECK_USERS` | `auth.users` (`user:hash,user2:hash2`) | *(optional)* |
| `CIPHERDECK_TOKEN_HASHES` | `auth.token_hashes` (comma-separated) | *(optional)* |
| `CIPHERDECK_SESSION_TTL_SECS` | `auth.session_ttl_secs` | `2592000` (30 days) |
| `CIPHERDECK_SESSION_SECRET` | `auth.session_secret` | persisted in `<data_dir>/.session_secret` |
| `CIPHERDECK_RATE_LIMIT_PER_MIN` | `rate_limit.requests_per_minute` | `120` |
| `CIPHERDECK_LOG_LEVEL` | `logging.level` | `info` |

---

## HTTP API Overview

All `/api/v1/vaults*` routes require `Authorization: Bearer <token>` and are scoped to the authenticated user's namespace.

| Method & Path | Purpose | Key Headers / Status |
| :--- | :--- | :--- |
| `GET /health` | Health check (unauthenticated) | `200 OK` `{"status":"ok","version":"0.1.0"}` |
| `POST /api/v1/login` | Login with username + sync password | `200 OK` `{"token","username","expires_at"}` |
| `GET /api/v1/vaults` | List vaults in user's namespace | `200 OK` `{"vaults": [...]}` |
| `GET /api/v1/vaults/{id}/meta` | Get vault metadata | `200 OK` JSON + `ETag`, `X-Vault-Revision` |
| `HEAD /api/v1/vaults/{id}` | Check vault headers | `200 OK` + `ETag`, `Content-Length` |
| `GET /api/v1/vaults/{id}` | Download `.cdeck` blob | `If-None-Match` → `304`, else `200 OK` |
| `PUT /api/v1/vaults/{id}` | Upload/backup `.cdeck` blob | Optional `If-Match` / `If-None-Match: *` → `201`/`200`/`409` |
| `DELETE /api/v1/vaults/{id}` | Delete vault (keeps backup if enabled) | `204 No Content` |

---

## Headless Setup & Deployment

All init/service setups run headlessly under a dedicated unprivileged `cipherdeck` user.

### Ready-to-Use Example Scripts (`deploy/examples/`)

| Platform / Runtime | Init / Engine | Script |
| :--- | :--- | :--- |
| **Ubuntu / Debian** | `systemd` | [`deploy/examples/setup-ubuntu.sh`](deploy/examples/setup-ubuntu.sh) |
| **Fedora / RHEL** | `systemd` (+ SELinux / firewalld) | [`deploy/examples/setup-fedora.sh`](deploy/examples/setup-fedora.sh) |
| **Arch Linux** | `systemd` | [`deploy/examples/setup-arch.sh`](deploy/examples/setup-arch.sh) |
| **Void Linux** | `runit` | [`deploy/examples/setup-void.sh`](deploy/examples/setup-void.sh) |
| **FreeBSD / OpenBSD** | `rc.d` | [`deploy/examples/setup-bsd.sh`](deploy/examples/setup-bsd.sh) |
| **Docker** | Rootless / headless container | [`deploy/examples/run-docker.sh`](deploy/examples/run-docker.sh) |
| **Podman** | Rootless / headless container | [`deploy/examples/run-podman.sh`](deploy/examples/run-podman.sh) |

### 1. Caddy Reverse Proxy (HTTPS)

[`deploy/caddy/Caddyfile`](deploy/caddy/Caddyfile) provides automatic HTTPS (Let's Encrypt / ZeroSSL) for a public domain or internal TLS for `localhost`:

```bash
# Public domain
CIPHERDECK_DOMAIN=vault.example.com caddy run --config deploy/caddy/Caddyfile

# Local / LAN testing
CIPHERDECK_DOMAIN=localhost caddy run --config deploy/caddy/Caddyfile
```

### Domain, Reverse Proxy (nginx / Apache / Caddy) & Custom Port Setup

Keep `cipherdeck-server` bound to `127.0.0.1:8443` (plain HTTP, with `trust_proxy = true` in `cipherdeck-server.toml`) and let a reverse proxy terminate TLS in front of it.

All `setup-*.sh` scripts automatically run [`deploy/examples/setup-reverse-proxy.sh`](deploy/examples/setup-reverse-proxy.sh), which detects whether **nginx**, **Apache** (`httpd` / `apache2`), or **nothing** (installs/uses **Caddy**) owns ports `80`/`443`:
- **If `nginx` or `Apache` is active:** it skips `cipherdeck-caddy` (preventing port `80`/`443` conflicts) and writes an isolated `cipherdeck.conf` (never touching existing sites), validates (`nginx -t` / `httpd -t` / `apache2ctl configtest`) with automatic rollback on error, configures SELinux (`httpd_can_network_connect=1`) on Fedora/RHEL for Apache, and optionally runs `certbot`.
- **Running `sudo cipherdeck-server --domain <DOMAIN>`** (or `set-domain <DOMAIN>`) updates `/etc/cipherdeck/caddy.env` **and** updates any active `nginx` / `Apache` `cipherdeck.conf` in-place (preserving Certbot SSL directives without duplicating blocks), validates, and reloads.

#### Option A: Subdomain on Standard HTTPS (`443`)

1. **Create a DNS record** pointing your subdomain (e.g. `vault.example.com`) to your server's public IP (`A` / `AAAA`, or `CNAME` to your apex domain).
2. **Open ports `80` and `443`** in your firewall:
   ```bash
   # firewalld (Fedora / RHEL / AlmaLinux)
   sudo firewall-cmd --permanent --add-service=http --add-service=https && sudo firewall-cmd --reload
   # or ufw (Ubuntu / Debian)
   sudo ufw allow 80/tcp && sudo ufw allow 443/tcp
   ```
3. **Configure your reverse proxy** (`nginx`, `Apache`, or `Caddy` — detected automatically):
   ```bash
   sudo cipherdeck-server --domain vault.example.com
   # or run the full proxy + certbot helper:
   sudo ./deploy/examples/setup-reverse-proxy.sh vault.example.com
   ```
   - If using **Caddy** (no `nginx`/`Apache` on `80`/`443`): `sudo systemctl enable --now cipherdeck-caddy`.
   - If using **nginx** or **Apache**: `sudo certbot --nginx -d vault.example.com` (or `--apache`) if `setup-reverse-proxy.sh` didn't already run it.
4. **Connect from CipherDeck**: enter `https://vault.example.com` as the Server URL in the GTK or Android app.

#### Option B: Existing Domain on a Custom HTTPS Port (e.g. `example.com:9443`)

Use this when port `443` is already occupied by another web server on `example.com`:

1. **Keep `cipherdeck-server` on `127.0.0.1:8443`** (plain HTTP behind Caddy, `trust_proxy = true`).
2. **Configure Caddy on the custom port** using the CLI (or by editing `/etc/cipherdeck/caddy.env`):
   ```bash
   sudo cipherdeck-server set-domain example.com:9443
   # (or: sudo cipherdeck-server --domain example.com:9443)
   ```
   *(If port `80` is also in use by another web server, Caddy will automatically use TLS-ALPN-01 on `443` if free, or you can point `tls` in `/etc/cipherdeck/Caddyfile` to your existing cert/key or use DNS-01.)*
3. **Open the custom port** in your firewall (do **not** expose `8443` publicly):
   ```bash
   # firewalld
   sudo firewall-cmd --permanent --add-port=9443/tcp && sudo firewall-cmd --reload
   # or ufw
   sudo ufw allow 9443/tcp
   ```
4. **Enable & start the persistent Caddy service**:
   ```bash
   sudo systemctl enable --now cipherdeck-caddy
   ```
   *(After any later edit to `/etc/cipherdeck/caddy.env` or `/etc/cipherdeck/Caddyfile`, run `sudo systemctl restart cipherdeck-caddy`.)*
5. **Connect from CipherDeck**: enter `https://example.com:9443` as the Server URL in the GTK or Android app.

### 2. systemd / runit / OpenRC

- **systemd**: [`deploy/systemd/cipherdeck-server.service`](deploy/systemd/cipherdeck-server.service), [`sysusers-cipherdeck.conf`](deploy/systemd/sysusers-cipherdeck.conf), [`tmpfiles-cipherdeck.conf`](deploy/systemd/tmpfiles-cipherdeck.conf)
- **runit**: [`deploy/runit/cipherdeck-server/run`](deploy/runit/cipherdeck-server/run), [`deploy/runit/cipherdeck-server/log/run`](deploy/runit/cipherdeck-server/log/run)
- **OpenRC**: [`deploy/openrc/cipherdeck-server`](deploy/openrc/cipherdeck-server)

### 3. Docker / Podman Compose

[`Containerfile`](Containerfile) and [`compose.yaml`](compose.yaml) work with both Docker Compose and Podman Compose:

```bash
# Generate a password hash first
./target/release/cipherdeck-server hash-password

# Export credentials (single-quoted so $ is not expanded)
export CIPHERDECK_USERS='alice:$argon2id$v=19$m=65536,t=3,p=4$...'

# Server only (bound to 127.0.0.1:8443)
docker compose up -d
# or: podman compose up -d

# Server + Caddy reverse proxy with HTTPS
CIPHERDECK_DOMAIN=vault.example.com docker compose --profile caddy up -d
# or: CIPHERDECK_DOMAIN=vault.example.com podman compose --profile caddy up -d
```

---

## CipherDeck Ecosystem

- **[CipherDeck (Linux GTK & CLI)](https://github.com/Smiley-McSmiles/CipherDeck)** — Offline-first GTK 4 / Libadwaita desktop app & CLI with CRDT merge-on-sync.
- **[CipherDeck for Android](https://github.com/Smiley-McSmiles/CipherDeck-Android)** — Native Android app with WorkManager automatic backups and CRDT merge-on-sync.
- **[CipherDeck Extension (Firefox)](https://github.com/Smiley-McSmiles/cipherdeck-extension)** — Firefox MV3 browser extension powered by `vault-core` WebAssembly with autofill, new-account capture, and CRDT merge-on-sync.

---

## License

Licensed under the [MIT License](LICENSE).
