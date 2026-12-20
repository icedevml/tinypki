# Migrate existing Step CA into TinyPKI setup

This moves an existing Step CA into the bundle (`compose.yml`): its files go into the `step` volume and its database
into the bundled PostgreSQL. To keep Step CA where it is and only connect TinyPKI to it, see the "attach" mode
(TinyPKI 2.0, stage 6).

## Prerequisites

* Remote provisioner management: TinyPKI's bootstrap uses a JWK provisioner whose admin is a super admin once, to
  create its own provisioner and admin. Without it, register any JWK provisioner manually instead (see the setup
  guide, "Using an existing JWK provisioner instead").
* The CA's `ca.json` must use `:9000` as its address and include `ca` in `dnsNames` (the name TinyPKI uses to reach
  it). Paths in `ca.json` must be relative to `/home/step`.

## Steps

1. Set `TINYPKI_HOSTNAME` in `.env`.
2. Generate the secrets: `docker compose run --rm secrets`.
3. Replace the generated Step CA password with yours in the `secrets` volume: file `ca/password`, owned by uid 1000,
   mode 0400. The copy used by bootstrap is refreshed from it on every start.
4. Copy your Step CA's files (`config/`, `certs/`, `secrets/`, `db/`, ...) into the `step` volume, owned by uid 1000.
5. If the CA uses Badger (the default), migrate its database to PostgreSQL:
   ```
   docker compose run --rm ca migrate-badger
   ```
   This copies the database, backs up `ca.json` as `ca.json.bak-<time>`, points it to PostgreSQL, enables remote
   provisioner management and keeps the Badger directory as `db.badger-<time>`. Step CA refuses to start in the
   bundle until this is done.
6. Start everything: `docker compose up -d`. On its first start Step CA moves the provisioners from `ca.json` into the
   database and creates the super admin `step` for the first JWK provisioner. TinyPKI indexes all existing
   certificates and revocations.

If the first JWK provisioner isn't called `admin` or its super admin isn't `step`, set
`TINYPKI_BOOTSTRAP_ADMIN_PROVISIONER` and `TINYPKI_BOOTSTRAP_ADMIN_SUBJECT` in the `bootstrap` service's
environment; the password is read from `ca/password` (step 3).
