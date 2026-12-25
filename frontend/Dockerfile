# Two images: the panel's files (the default), and with `--target dmz` the program that serves the portal (dmz/).
# The results of these stages are static, so they are built once on the build host's platform
FROM --platform=$BUILDPLATFORM node:24-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm test && npm run build

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.25 AS dmz-build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
# the directory dmz/ of the repository, as an additional build context
COPY --from=dmz-source . .
RUN test -z "$(gofmt -l .)" && go vet ./... && go test ./...
RUN rm -rf portal
COPY --from=build /app/dist/portal ./portal
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /dmz .

FROM scratch AS dmz
COPY --from=dmz-build /dmz /dmz
# see webapp/app/secrets_util.py
USER 10002:10002
EXPOSE 8080
ENTRYPOINT ["/dmz"]

FROM caddy:2.11.9-alpine AS frontend
COPY Caddyfile /etc/caddy/Caddyfile
COPY --from=build /app/dist/panel /srv
USER nobody
EXPOSE 8080
