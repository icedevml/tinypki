#!/bin/bash
# One-time migration of an existing CA from its Badger database to PostgreSQL.
# Nothing is deleted: the Badger directory is renamed and ca.json is backed up first.
#
#   docker compose run --rm ca migrate-badger
set -euo pipefail
. /usr/local/lib/tinypki-ca/common.sh

[ -f "$CONFIG" ] || die "No ca.json found at $CONFIG"
[ -f "$STEPPATH/db/MANIFEST" ] || die "No Badger database found in $STEPPATH/db"

case "$(jq -r '.db.type // empty' "$CONFIG")" in
  badgerv2|badgerV2) version="-v2" ;;
  badger|badgerv1|badgerV1) version="-v1" ;;
  *) die "Unexpected db.type in ca.json: $(jq -r '.db.type // "(none)"' "$CONFIG")" ;;
esac

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
log "Migrating $STEPPATH/db ($version) to $STEPCA_DB_HOST/$STEPCA_DB_NAME"
badger-migration "$version" -dir "$STEPPATH/db" -type=postgresql -database "$(db_url)"

cp "$CONFIG" "$CONFIG.bak-$stamp"
edit_config --arg url "$(db_url)" --arg name "$STEPCA_DB_NAME" '
  .db = {type: "postgresql", dataSource: $url, database: $name}
  | .authority.enableAdmin = true
  | .crl.enabled = true'
mv "$STEPPATH/db" "$STEPPATH/db.badger-$stamp"

log "Done. ca.json backed up as $CONFIG.bak-$stamp, the Badger database kept as $STEPPATH/db.badger-$stamp"
