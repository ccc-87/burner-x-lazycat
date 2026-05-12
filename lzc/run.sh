#!/bin/sh
set -e

APP_DIR="/lzcapp/pkg/content"
VAR_DIR="/lzcapp/var/burner-x"
CACHE_DIR="/lzcapp/cache/burner-x"

mkdir -p "$VAR_DIR/uploads"
mkdir -p "$CACHE_DIR/prisma-engines"

export NODE_ENV=production
export PORT=3000
export HOSTNAME=0.0.0.0
export DEPLOYMENT_MODE=backend
export CSP_ALLOW_INLINE=true
export RUN_MIGRATIONS="${RUN_MIGRATIONS:-true}"
export UPLOAD_STORAGE=disk
export UPLOAD_TMP_DIR="$VAR_DIR/uploads"
export DATABASE_URL="${DATABASE_URL:-postgresql://paperburner:paperburner@db:5432/paperburner}"
export JWT_SECRET="${JWT_SECRET:-change-me-jwt-secret-32-chars-minimum}"
export ENCRYPTION_SECRET="${ENCRYPTION_SECRET:-change-me-encryption-secret-32-chars}"
export CORS_ORIGIN="${CORS_ORIGIN:-*}"
export ADMIN_EMAIL="${ADMIN_EMAIL:-admin@paperburner.local}"
export ADMIN_PASSWORD="${ADMIN_PASSWORD:-changeme_admin_password}"
export ADMIN_NAME="${ADMIN_NAME:-Administrator}"
export OIDC_CLIENT_ID="${OIDC_CLIENT_ID:-${LAZYCAT_AUTH_OIDC_CLIENT_ID:-}}"
export OIDC_CLIENT_SECRET="${OIDC_CLIENT_SECRET:-${LAZYCAT_AUTH_OIDC_CLIENT_SECRET:-}}"
export OIDC_ISSUER_URI="${OIDC_ISSUER_URI:-${LAZYCAT_AUTH_OIDC_ISSUER_URI:-${LAZYCAT_AUTH_OIDC_ISSUER:-}}}"
export OIDC_AUTH_URI="${OIDC_AUTH_URI:-${LAZYCAT_AUTH_OIDC_AUTH_URI:-}}"
export OIDC_TOKEN_URI="${OIDC_TOKEN_URI:-${LAZYCAT_AUTH_OIDC_TOKEN_URI:-}}"
export OIDC_USERINFO_URI="${OIDC_USERINFO_URI:-${LAZYCAT_AUTH_OIDC_USERINFO_URI:-}}"
export OIDC_REDIRECT_PATH="${OIDC_REDIRECT_PATH:-/api/auth/oidc/callback}"

cd "$APP_DIR/server"
if [ "$RUN_MIGRATIONS" = "true" ]; then
  echo "Waiting for PostgreSQL at db:5432..."
  DB_WAIT_SECONDS="${DB_WAIT_SECONDS:-120}"
  DB_READY=0
  i=0
  while [ "$i" -lt "$DB_WAIT_SECONDS" ]; do
    if node -e "const net=require('net'); const s=net.createConnection(5432, 'db'); s.on('connect', () => { s.end(); process.exit(0); }); s.on('error', () => process.exit(1)); setTimeout(() => process.exit(1), 1000);"; then
      DB_READY=1
      break
    fi
    i=$((i + 1))
    sleep 1
  done
  if [ "$DB_READY" != "1" ]; then
    echo "PostgreSQL did not become reachable within ${DB_WAIT_SECONDS}s" >&2
    exit 1
  fi

  SCHEMA_ENGINE_SRC="$APP_DIR/server/node_modules/@prisma/engines/schema-engine-linux-musl-openssl-3.0.x"
  SCHEMA_ENGINE_DST="$CACHE_DIR/prisma-engines/schema-engine-linux-musl-openssl-3.0.x"
  QUERY_ENGINE_SRC="$APP_DIR/server/node_modules/.prisma/client/libquery_engine-linux-musl-openssl-3.0.x.so.node"
  QUERY_ENGINE_DST="$CACHE_DIR/prisma-engines/libquery_engine-linux-musl-openssl-3.0.x.so.node"
  cp "$SCHEMA_ENGINE_SRC" "$SCHEMA_ENGINE_DST"
  cp "$QUERY_ENGINE_SRC" "$QUERY_ENGINE_DST"
  chmod 755 "$SCHEMA_ENGINE_DST"
  chmod 644 "$QUERY_ENGINE_DST"
  export PRISMA_SCHEMA_ENGINE_BINARY="$SCHEMA_ENGINE_DST"
  export PRISMA_QUERY_ENGINE_LIBRARY="$QUERY_ENGINE_DST"
  node ./node_modules/prisma/build/index.js db push
fi

exec node src/index.js
