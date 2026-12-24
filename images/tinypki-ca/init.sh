#!/bin/bash
# Entrypoint of the tinypki-ca image.
#
# First start (no ca.json): `step ca init`, then a one-time edit of ca.json: PostgreSQL database, remote
# provisioner management, CRL. On its first start Step CA itself moves the provisioners from ca.json into the
# database and creates the super admin "step" for the first JWK provisioner.
#
# Every start: validate ca.json, keep crl.idpURL equal to STEPCA_CRL_IDP_URL (the only setting managed after
# init), then run step-ca.
set -euo pipefail
. /usr/local/lib/tinypki-ca/common.sh

PASSWORD_FILE="${STEPCA_PASSWORD_FILE:-$STEPPATH/secrets/password}"

# other commands (e.g. migrate-badger) run as they are, without initialization or checks
if [ "$#" -gt 0 ]; then
  exec "$@"
fi

if [ ! -f "$CONFIG" ]; then
  [ -r "$PASSWORD_FILE" ] || die "STEPCA_PASSWORD_FILE ($PASSWORD_FILE) must exist to initialize a new CA"
  log "Initializing a new CA"

  step ca init \
    --name "${STEPCA_INIT_NAME:-TinyPKI}" \
    --dns "${STEPCA_INIT_DNS_NAMES:-localhost,ca}" \
    --address ":9000" \
    --provisioner "${STEPCA_INIT_PROVISIONER:-admin}" \
    --password-file "$PASSWORD_FILE" \
    --provisioner-password-file "$PASSWORD_FILE" \
    --deployment-type standalone \
    --acme >/dev/null

  edit_config --arg url "$(db_url)" --arg name "$STEPCA_DB_NAME" '
    .db = {type: "postgresql", dataSource: $url, database: $name}
    | .authority.enableAdmin = true
    | .crl = {enabled: true, generateOnRevoke: true}'
  log "CA initialized (database: $STEPCA_DB_HOST/$STEPCA_DB_NAME, remote provisioner management enabled)"
fi

# the name is a part of the CA's certificates, so it can't be changed afterwards
if [ -n "${STEPCA_INIT_NAME:-}" ] && [ -f "$STEPPATH/certs/root_ca.crt" ]; then
  name="$(step certificate inspect --format json "$STEPPATH/certs/root_ca.crt" | jq -r '.subject.organization[0] // empty')" || name=""
  [ -z "$name" ] || [ "$name" = "$STEPCA_INIT_NAME" ] \
    || log "WARNING: this CA was created with the name '$name'; setting it to '$STEPCA_INIT_NAME' now has no effect"
fi

if [ -f "$STEPPATH/db/MANIFEST" ]; then
  die "This CA still uses a Badger database in $STEPPATH/db. Migrate it to PostgreSQL first:
    docker compose run --rm ca migrate-badger"
fi

[ "$(jq -r '.db.type // empty' "$CONFIG")" = "postgresql" ] \
  || die "ca.json must use a PostgreSQL database (db.type = postgresql), TinyPKI indexes it"
[ "$(jq -r '.authority.enableAdmin // false' "$CONFIG")" = "true" ] \
  || log "WARNING: remote provisioner management (authority.enableAdmin) is disabled; TinyPKI's bootstrap needs it"

if [ -n "${STEPCA_CRL_IDP_URL:-}" ] && [ "$(jq -r '.crl.idpURL // empty' "$CONFIG")" != "$STEPCA_CRL_IDP_URL" ]; then
  log "Setting crl.idpURL to $STEPCA_CRL_IDP_URL"
  edit_config --arg idp "$STEPCA_CRL_IDP_URL" '.crl.enabled = true | .crl.idpURL = $idp'
fi

exec /usr/local/bin/step-ca --password-file "$PASSWORD_FILE" "$CONFIG"
