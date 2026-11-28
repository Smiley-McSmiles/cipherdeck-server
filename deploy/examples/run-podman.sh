#!/usr/bin/env bash
# Rootless / headless Podman example for Cipherdeck-Server (with optional Caddy via compose.yaml)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

IMAGE="${IMAGE:-ghcr.io/smiley-mcsmiles/cipherdeck-server:0.1.0}"
DATA_VOL="${DATA_VOL:-cipherdeck_data}"

if [[ -z "${CIPHERDECK_USERS:-}" && -z "${CIPHERDECK_TOKEN_HASHES:-}" ]]; then
  echo "Error: set CIPHERDECK_USERS='alice:\$argon2id\$...' or CIPHERDECK_TOKEN_HASHES='\$argon2id\$...'"
  echo "Generate a hash with: podman run --rm $IMAGE hash-password"
  exit 1
fi

podman volume create "$DATA_VOL" >/dev/null

podman run -d \
  --name cipherdeck-server \
  --restart unless-stopped \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --tmpfs /tmp:noexec,nosuid,nodev \
  -p "${CIPHERDECK_BIND_PORT:-127.0.0.1:8443}:8443" \
  -v "${DATA_VOL}:/data:Z" \
  -e CIPHERDECK_LISTEN="0.0.0.0:8443" \
  -e CIPHERDECK_DATA_DIR="/data" \
  -e CIPHERDECK_TRUST_PROXY="${CIPHERDECK_TRUST_PROXY:-true}" \
  -e CIPHERDECK_USERS="${CIPHERDECK_USERS:-}" \
  -e CIPHERDECK_TOKEN_HASHES="${CIPHERDECK_TOKEN_HASHES:-}" \
  "$IMAGE"

echo "Cipherdeck-Server rootless Podman container started on ${CIPHERDECK_BIND_PORT:-127.0.0.1:8443}."
echo "For integrated Caddy HTTPS, use: podman compose --profile caddy up -d"
