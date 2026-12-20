# shellcheck shell=bash
# Shared by init.sh and migrate-badger.sh.

export STEPPATH="${STEPPATH:-/home/step}"
CONFIG="${CONFIGPATH:-$STEPPATH/config/ca.json}"

# Step CA's PostgreSQL database
STEPCA_DB_HOST="${STEPCA_DB_HOST:-db}"
STEPCA_DB_PORT="${STEPCA_DB_PORT:-5432}"
STEPCA_DB_USER="${STEPCA_DB_USER:-stepca}"
STEPCA_DB_NAME="${STEPCA_DB_NAME:-stepca}"

log() { echo "[tinypki-ca] $*" >&2; }
die() { log "ERROR: $*"; exit 1; }

db_url() {
  [ -n "${STEPCA_DB_PASSWORD_FILE:-}" ] && [ -r "$STEPCA_DB_PASSWORD_FILE" ] \
    || die "STEPCA_DB_PASSWORD_FILE must point to a readable file with the password of the '$STEPCA_DB_USER' role"
  jq -rn --arg u "$STEPCA_DB_USER" --arg p "$(cat "$STEPCA_DB_PASSWORD_FILE")" \
    --arg h "$STEPCA_DB_HOST" --arg port "$STEPCA_DB_PORT" --arg d "$STEPCA_DB_NAME" \
    '"postgresql://\($u|@uri):\($p|@uri)@\($h):\($port)/\($d)"'
}

# edit ca.json in place with a jq filter
edit_config() {
  local tmp
  tmp="$(mktemp "$CONFIG.XXXXXX")"
  jq "$@" "$CONFIG" > "$tmp"
  mv "$tmp" "$CONFIG"
}
