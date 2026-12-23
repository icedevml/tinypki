# Swagger UI for /public/docs, pinned by swagger-ui/package-lock.json; served from the image, never from a CDN
FROM --platform=$BUILDPLATFORM node:24-alpine AS swagger-ui
WORKDIR /build
COPY swagger-ui/package.json swagger-ui/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund

FROM python:3.15.3-alpine3.25
RUN apk add build-base libpq libpq-dev
ENV PYTHONUNBUFFERED=1

WORKDIR /webapp
COPY ./pyproject.toml /webapp/pyproject.toml

RUN pip install /webapp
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
