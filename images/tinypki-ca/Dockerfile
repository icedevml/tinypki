# cross-compiled on the build platform: no emulation needed for multi-arch images
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS tool-build
ARG TARGETOS
ARG TARGETARCH

RUN apk add --no-cache git && \
    mkdir /app && \
    cd /app && \
    git clone --depth 1 --revision ea547ee168211a4ec2bd44c647313ba9414c7295 https://github.com/smallstep/certificates.git

RUN cd /app/certificates && \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -o badger-migration ./scripts/badger-migration/

FROM smallstep/step-ca:0.31.0@sha256:6ff9152b060fda4002b866be24f483d2ec306e73ddcf5be7a6b0dea0c4da296a

COPY --from=tool-build /app/certificates/badger-migration /usr/local/bin/badger-migration
COPY common.sh /usr/local/lib/tinypki-ca/common.sh
COPY --chmod=755 init.sh /usr/local/bin/tinypki-ca-init
COPY --chmod=755 migrate-badger.sh /usr/local/bin/migrate-badger

ENTRYPOINT ["/usr/local/bin/tinypki-ca-init"]
CMD []
