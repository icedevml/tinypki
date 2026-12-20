# Local development

The simplest way is to run only the `secrets`, `db` and `ca` services of `compose.yml` via Docker
(`docker compose -f compose.yml -f compose.build.yml up -d ca`), and then run the webapp locally with the variables
documented in `webapp/app/config.py` in `webapp/.env`, for example:

```
TINYPKI_SECRET=<at least 32 random characters>
TINYPKI_DATABASE_URL=postgresql://tinypki:<password>@localhost:5432/tinypki
STEPCA_URL=https://localhost:9000
STEPCA_DATABASE_URL=postgresql://tinypki:<password>@localhost:5432/stepca
UNSAFE_OVERRIDE_CLIENT_CN={"Common Name": "tinyadmin"}
```

The database password is in the `secrets` volume (`db/tinypki_password`). Publish the `db` service's port to reach it.

If Step CA keeps on throwing "401 Unauthorized" you may need to adjust `STEPCA_INIT_DNS_NAMES` (before the CA is
initialized) to cover the exact hostname/IP that TinyPKI is using to connect to Step CA.
