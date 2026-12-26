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

`UNSAFE_OVERRIDE_CLIENT_CN` turns authentication off. With `"Role": "OPERATOR"` or `"Role": null` in it, you see the panel as
an operator or as somebody without access.

The database password is in the `secrets` volume (`db/tinypki_password`). To reach the `db` service, publish its port, which
takes another network than its own internal one, in a `compose.override.yml` (with `-f`, if you use that option):

```
services:
  db:
    networks: [default]
    ports: ["127.0.0.1:5432:5432"]
```

If Step CA keeps on throwing "401 Unauthorized" you may need to adjust `STEPCA_INIT_DNS_NAMES` (before the CA is
initialized) to cover the exact hostname/IP that TinyPKI is using to connect to Step CA.

Start it with `python3 -m main` in `webapp/`; it serves the API on port 8080.

The API documentation at `/public/docs` needs Swagger UI's files, which only the image contains (nothing is loaded
from other hosts). To have them in a local checkout too (the version is pinned in `webapp/swagger-ui`):

```
cd webapp/swagger-ui
npm ci --ignore-scripts
cp node_modules/swagger-ui-dist/swagger-ui-bundle.js node_modules/swagger-ui-dist/swagger-ui.css ../app/docs_assets/
```

Requests other than `/public/...` must carry a reverse proxy's header (`X-TinyPKI-Proxy: <token> <certificate>`,
see `webapp/app/internal/proxy.py`), unless `UNSAFE_OVERRIDE_CLIENT_CN` is set.

## Frontend

`frontend/` has two React applications (TypeScript, Vite, [Ant Design](https://ant.design)): the panel in `src/`, and the
portal in `portal/`, which use the same components but are built apart. They need Node.js 24:

```
cd frontend
npm ci
npm run dev      # http://localhost:5173, forwards API requests to the webapp on port 8080
npm run dev:portal    # the portal instead
npm test
npm run build    # type check and production build into dist/panel and dist/portal
```

With `UNSAFE_OVERRIDE_CLIENT_CN` set in the webapp, no client certificate is needed. The API is described in
`/public/docs`; `src/api/types.ts` mirrors its models.

Browsers send the client certificate with every request, so the API refuses state-changing requests coming from other
websites (`webapp/app/internal/cross_site.py`). The panel and the API must therefore share an origin; the development
server's proxy takes care of that.

## DMZ

`dmz/` is the Go program between the Internet-facing reverse proxies and the webapp. It has no dependencies. `endpoints.go` lists
what it lets through: **a new public endpoint, parameter or field of the API has to be added there too**; the end-to-end tests
compare the list with the API's description. Its image is built by `frontend/Dockerfile`, because it contains the portal. `acme.go` is
another service with the same program (`dmz acme`), between the panel's reverse proxy and Step CA's ACME server; it knows the
resources of the Step CA version that TinyPKI uses. Without Go on your machine:

```
docker run --rm -v "$PWD/dmz:/src" -w /src golang:1.27.5-alpine3.25 sh -c "gofmt -l . && go vet ./... && go test ./..."
```

## Dependencies

Everything that gets into the images or runs in CI is pinned by its hash, so that a build uses exactly what the commit says.
Nothing is updated by itself, security fixes included:

* **Python:** the direct dependencies are in `webapp/pyproject.toml`, and everything with hashes in `webapp/requirements.txt`. After
  changing the first one, write the second one with the command at its top. The image can't be built if they don't match.
* **npm:** `package-lock.json` in `frontend/` and `webapp/swagger-ui/`.
* **Go:** `dmz/` has no dependencies; `images/tinypki-ca/Dockerfile` names a commit of Step CA's repository, whose `go.sum` pins the rest.
* **Images:** the digests in the Dockerfiles and compose files, next to the tags. Change both; the digest of a tag is shown by
  `docker buildx imagetools inspect <image>:<tag>`. It must be the one of the whole list of platforms, which is the first in the output.
* **Actions:** the commits in `.github/workflows/ci.yml`, with the versions in comments.

Alpine's packages that a Dockerfile adds (`libpq`, and compilers that don't get into the image) aren't pinned, because Alpine
removes old versions. `apk` checks their signatures, and the image's SBOM lists the versions.

For every image that it publishes, CI stores an SBOM and the provenance, signs an attestation
([how to verify it](setup-guide.md#verifying-the-images)), and lists known vulnerabilities in the summary of the run.

## End-to-end tests

`tests/e2e/e2e.py` starts the bundle (three times) and the attach mode in their own compose projects (ports 19000-19457) and
goes through installation, the separation of the panel, the extranet and the DMZ, onboarding of the first administrator, sign-in, direct requests to the webapp without
the reverse proxy, Step CA's configuration, administrators, revocation, the CRL, doctor, backup and restore, the
rate limit, attaching to a separate Step CA, and operators, identity providers and one-time codes, for which
`tests/e2e/mock_services.py` plays an OpenID Connect and an OAuth 2.0 provider, an SMTP server and Twilio, and services behind the reverse proxy
(`tests/e2e/echo_service.py`). It needs Docker with Compose and `openssl`, and cleans up after itself:

```
python3 tests/e2e/e2e.py              # builds the images from this repository
python3 tests/e2e/e2e.py --only attach # or bundle, access, wildcard; two can run at the same time with --no-build, if Docker has room for 18 networks
python3 tests/e2e/e2e.py --keep       # keep the containers on failure
```

CI (`.github/workflows/ci.yml`) runs them on pull requests, pushes to `master` and version tags. Pushes to `master`
then publish the images as `edge` and `sha-<commit>`; tags `vX.Y.Z` publish `X.Y.Z`, `X.Y`, `X` and `latest` (linux/amd64 and linux/arm64).
