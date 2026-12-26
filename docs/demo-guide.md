# Demo Guide

This is the simplified guide for a quick try-on and demonstrations. It's not suitable for production deployments
nor getting a broader understanding of the TinyPKI ecosystem.

## Prerequisites

1. Install [Docker Engine](https://docs.docker.com/engine/install/) 26 or later, with Docker Compose 2.26 or later

## Installation

1. Clone this repository:
   ```
   git clone https://github.com/tinypki/tinypki.git
   cd tinypki
   ```

2. Launch TinyPKI:
   ```
   docker compose -f compose.yml -f compose.build.yml up -d --build
   ```
   This builds the images from the repository. Where published images are available (see the README),
   `docker compose up -d` pulls them instead.

All secrets are generated on the first start (the `secrets` service) and kept in the `secrets` volume. Then
TinyPKI bootstraps itself (the `bootstrap` service): it creates its own JWK provisioner and Step CA admin, the
blueprint `admin`, and an invitation for the first administrator. Look for the box in the `bootstrap` logs
(`docker compose logs bootstrap`):

```
First administrator setup link:
  1. Open https://tinypki.localhost:8443/access
  2. Enter the code: XXXX-XXXX-XXXX-XXXX-XXXX
```

## Configuration

`tinypki.localhost` and `admin.tinypki.localhost` work only on the machine that runs TinyPKI. Browsers resolve `*.localhost` names to it by
themselves, so there is no need to edit `/etc/hosts`.

1. Open https://tinypki.localhost:8443/access (accept the certificate warning for now), enter the code from the logs and
   follow the steps to obtain your administrator certificate (`CN=tinyadmin`).
2. Download the root certificate from https://tinypki.localhost:8443/public/api/roots.pem and compare its SHA-256
   fingerprint with the one printed in the bootstrap box.
3. Install the root certificate as a trusted CA and the administrator certificate as a client certificate
   in your browser/system.
4. Visit https://admin.tinypki.localhost:14443/ for the panel. It has an address of its own, apart from the one where collaborators
   get certificates: see [Panel and extranet](setup-guide.md#panel-and-extranet).
5. To issue certificates for regular users or devices, create another blueprint first: everyone invited with `admin`
   becomes an administrator of the panel. See [Inviting collaborators](setup-guide.md#inviting-collaborators).
