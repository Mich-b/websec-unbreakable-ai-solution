#!/usr/bin/env sh
# Starts the complete Unbreakable stack locally with one command (Linux/macOS/WSL).
#   ./start.sh         start / update
#   ./start.sh down    stop (data is kept)
set -eu
cd "$(dirname "$0")"
[ "${1:-}" = "down" ] && exec docker compose down

secret() { od -An -tx1 -N"${1:-32}" /dev/urandom | tr -d ' \n'; }   # CSPRNG, hex

if [ ! -f .env ]; then
  echo "Generating secrets in .env (never commit this file) ..."
  ( umask 077; cat > .env ) <<EOF
# Generated $(date -u +%FT%TZ) by start.sh - local test secrets only
POSTGRES_PASSWORD=$(secret)
APP_DB_PASSWORD=$(secret)
KC_DB_PASSWORD=$(secret)
FGA_DB_PASSWORD=$(secret)
FGA_KEY_API=$(secret)
FGA_KEY_INIT=$(secret)
KC_ADMIN_USER=kcadmin
KC_ADMIN_PASSWORD=$(secret 18)
DEMO_PASSWORD_ALICE=$(secret 12)
DEMO_PASSWORD_BOB=$(secret 12)
DEMO_PASSWORD_CAROL=$(secret 12)
EOF
fi
mkdir -p certs && chmod 755 certs   # BunkerWeb (uid 101) must be able to read the certificate
docker compose up -d --build --wait
echo
echo "Unbreakable is running:"
echo "  App:      https://app.localhost"
echo "  Identity: https://auth.localhost/realms/unbreakable/account"
echo "  Demo users alice / bob / carol - passwords in .env (DEMO_PASSWORD_*)"
echo "  Trust certs/ca.crt once to avoid the browser certificate warning."
