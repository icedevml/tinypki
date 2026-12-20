#!/bin/bash
# Runs once, when the PostgreSQL data directory is initialized.
#
#   stepca   owns the "stepca" database (Step CA). CREATEDB is needed because Step CA always issues
#            CREATE DATABASE on start and only ignores the "already exists" error, not "permission denied".
#   tinypki  owns the "tinypki" database and may only read the three Step CA tables TinyPKI indexes.
set -euo pipefail

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
  -v stepca_pw="$(cat "$STEPCA_DB_PASSWORD_FILE")" \
  -v tinypki_pw="$(cat "$TINYPKI_DB_PASSWORD_FILE")" <<'EOSQL'
CREATE ROLE stepca LOGIN CREATEDB PASSWORD :'stepca_pw';
CREATE ROLE tinypki LOGIN PASSWORD :'tinypki_pw';

CREATE DATABASE stepca OWNER stepca;
CREATE DATABASE tinypki OWNER tinypki;
REVOKE ALL ON DATABASE stepca FROM PUBLIC;
REVOKE ALL ON DATABASE tinypki FROM PUBLIC;
GRANT CONNECT ON DATABASE stepca TO tinypki;

\connect stepca

-- the same definitions Step CA uses (CREATE TABLE IF NOT EXISTS), created upfront so that the grant
-- below can be limited to exactly these tables
SET ROLE stepca;
CREATE TABLE IF NOT EXISTS x509_certs (nkey BYTEA CHECK (octet_length(nkey) <= 255), nvalue BYTEA, PRIMARY KEY (nkey));
CREATE TABLE IF NOT EXISTS x509_certs_data (nkey BYTEA CHECK (octet_length(nkey) <= 255), nvalue BYTEA, PRIMARY KEY (nkey));
CREATE TABLE IF NOT EXISTS revoked_x509_certs (nkey BYTEA CHECK (octet_length(nkey) <= 255), nvalue BYTEA, PRIMARY KEY (nkey));
GRANT USAGE ON SCHEMA public TO tinypki;
GRANT SELECT ON x509_certs, x509_certs_data, revoked_x509_certs TO tinypki;
RESET ROLE;
EOSQL
