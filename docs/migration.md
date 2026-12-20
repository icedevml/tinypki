# Migrate existing Step CA into TinyPKI setup

## Prerequisites

Before migrating your existing Step CA instance, make sure that you have a JWK provisioner whose admin is a
super admin (with remote provisioner management) and that you know its password. TinyPKI's bootstrap uses it once
to create its own provisioner and admin. Without remote provisioner management, prepare any JWK provisioner
and register it with `python -m app.cli bootstrap --provisioner NAME --provisioner-password-file FILE` instead.

## Preparing migration

1. Run `python3 makeenv.py`, edit the created environment files accordingly.
2. Pre-create the `step_data` volume (defined in `ca-services.yml`) and copy over all data from your existing Step CA installation.
3. Edit all absolute paths in `config/ca.json`, the root directory for the CA will be `/home/step`. For example, this config
   file will be mounted in `/home/step/config/ca.json`.
4. Set listen address to `:8443`.
5. Set allowed DNS hostnames to appropriate values.
6. Edit `TINYPKI_HOSTNAME` in `.env`.
7. Ensure that CA password is in `/home/step/secrets/password`.
8. You may drop the `db: { ... }` config key, appropriate entries will be added automatically.

## Migrating

Run `docker compose up --build`. The Badger database will automatically be migrated upon first launch.

If the first JWK provisioner isn't called `admin` or its super admin isn't `step`, set
`TINYPKI_BOOTSTRAP_ADMIN_PROVISIONER` and `TINYPKI_BOOTSTRAP_ADMIN_SUBJECT` in `env/tinypki.env`, and point
`TINYPKI_BOOTSTRAP_PASSWORD_FILE` to a file with that provisioner's password.
