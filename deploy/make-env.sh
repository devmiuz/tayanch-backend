#!/usr/bin/env bash
# Creates .env with fresh random secrets for docker compose. Never overwrites.
#   ./deploy/make-env.sh [domain]
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -e .env ]; then
  echo ".env already exists, nothing changed" >&2
  exit 1
fi
umask 077
DB_PASSWORD=$(openssl rand -hex 24)
cat > .env <<EOF
DOMAIN=${1:-localhost}
# Database of docker-compose.local.yml. On the EC2 host replace the line with
# DATABASE_URL=postgresql://tayanch:PASSWORD@VDS_NAME:5432/tayanch?sslmode=verify-full&sslrootcert=/run/db-ca/db.crt
DATABASE_URL=postgresql://tayanch:$DB_PASSWORD@db:5432/tayanch
POSTGRES_PASSWORD=$DB_PASSWORD
TAYANCH_MASTER_KEY=$(openssl rand -base64 32)
TAYANCH_DB_KEY=$(openssl rand -base64 32)
TAYANCH_JWT_SECRET=$(openssl rand -hex 64)
TAYANCH_APP_HMAC_SECRET=$(openssl rand -hex 32)
TAYANCH_REQUIRE_APP_SIGNATURE=false
TAYANCH_CODE_PROVIDER=console
TAYANCH_TELEGRAM_GATEWAY_TOKEN=
TAYANCH_ADMIN_ORIGIN=http://localhost:5173
EOF
echo ".env created. Back it up: losing the keys makes encrypted data unreadable."
