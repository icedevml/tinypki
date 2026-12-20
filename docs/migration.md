# Migrate existing Step CA into TinyPKI setup

## Prerequisites

Before migrating your existing Step CA instance, make sure that you have a JWK provisioner whose admin is a
super admin (with remote provisioner management) and that you know its password. TinyPKI's bootstrap uses it once
to create its own provisioner and admin. Without remote provisioner management, prepare any JWK provisioner
and register it with `python -m app.cli bootstrap --provisioner NAME --provisioner-password-file FILE` instead.

## Preparing migration

1. Set `TINYPKI_HOSTNAME` in `.env`.
2. Generate the secrets: `docker compose run --rm secrets`.
3. Replace the generated Step CA password with yours in the `secrets` volume (file `ca/password`, owned by uid 1000,
   mode 0400); the copy used by bootstrap is refreshed from it on the next start.
4. Pre-create the `step_data` volume (defined in `ca-services.yml`) and copy over all data from your existing Step CA
   installation.
5. Edit all absolute paths in `config/ca.json`, the root directory for the CA will be `/home/step`. For example, this config
   file will be mounted in `/home/step/config/ca.json`.
6. Set listen address to `:9000`.
7. Make sure `dnsNames` include `ca` (the name TinyPKI uses to reach Step CA).
8. Ensure that CA password is in `/home/step/secrets/password`.
9. You may drop the `db: { ... }` config key, appropriate entries will be added automatically.

## Migrating

Run `docker compose up --build`. The Badger database will automatically be migrated upon first launch.

If the first JWK provisioner isn't called `admin` or its super admin isn't `step`, set
`TINYPKI_BOOTSTRAP_ADMIN_PROVISIONER` and `TINYPKI_BOOTSTRAP_ADMIN_SUBJECT` in the `bootstrap` service's
environment; the password is read from `ca/password` (see step 3).
