# Swagger UI for /public/docs, pinned by swagger-ui/package-lock.json; served from the image, never from a CDN
FROM --platform=$BUILDPLATFORM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS swagger-ui
WORKDIR /build
COPY swagger-ui/package.json swagger-ui/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund

# The Python packages, exactly the ones in requirements.txt: pip refuses a file with another hash. The compiler that psycopg2
# needs stays in this stage; everything else comes as wheels
FROM python:3.15.3-alpine3.25@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b AS packages
RUN apk add --no-cache build-base libpq-dev
WORKDIR /build
COPY pyproject.toml requirements.txt requirements-build.txt ./
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r requirements-build.txt && \
    pip wheel --no-cache-dir --require-hashes --only-binary :all: --no-binary psycopg2 --no-build-isolation \
              -r requirements.txt -w wheels
# installs what pyproject.toml asks for, from these files only: fails if requirements.txt wasn't updated with it
RUN python3 -c 'import tomllib; print(*tomllib.load(open("pyproject.toml", "rb"))["project"]["dependencies"], sep="\n")' \
      > direct.txt && \
    python3 -m venv --without-pip /opt/venv && \
    pip --python /opt/venv/bin/python3 install --no-cache-dir --no-index --find-links wheels -r direct.txt

FROM python:3.15.3-alpine3.25@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b
RUN apk add --no-cache libpq
COPY --from=packages /opt/venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH PYTHONUNBUFFERED=1

WORKDIR /webapp
COPY ./ /webapp
COPY --from=swagger-ui /build/node_modules/swagger-ui-dist/swagger-ui-bundle.js \
                       /build/node_modules/swagger-ui-dist/swagger-ui.css \
                       /build/node_modules/swagger-ui-dist/LICENSE \
                       /webapp/app/docs_assets/

# The application doesn't run as root (uid 10001, see app/secrets_util.py). The directory is where the bundled
# compose files mount the volume shared with the reverse proxy: a new volume takes over its owner.
RUN adduser -D -H -u 10001 tinypki && mkdir -p /run/tinypki/ca && chown tinypki:tinypki /run/tinypki/ca
USER tinypki

CMD [ "/webapp/entrypoint.sh" ]
