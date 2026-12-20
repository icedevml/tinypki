#!/bin/sh
set -e

echo "[!] Run alembic upgrade head"
alembic upgrade head

if [ -n "${TINYPKI_BOOTSTRAP_PASSWORD_FILE}" ] && [ -f "${TINYPKI_BOOTSTRAP_PASSWORD_FILE}" ]; then
  echo "[!] Run bootstrap (if needed)"
  python3 -m app.cli bootstrap --if-needed
fi

echo "[!] Run app"
python3 -m main
