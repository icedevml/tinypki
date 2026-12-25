# Two images: the panel's files (the default), and with `--target dmz` the program that serves the portal (dmz/).
# The results of these stages are static, so they are built once on the build host's platform
FROM --platform=$BUILDPLATFORM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm test && npm run build

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS dmz-build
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

FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0 AS frontend
COPY Caddyfile /etc/caddy/Caddyfile
COPY --from=build /app/dist/panel /srv
USER nobody
EXPOSE 8080
