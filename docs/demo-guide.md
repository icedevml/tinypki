# Demo Guide

This is the simplified guide for a quick try-on and demonstrations. It's not suitable for production deployments
nor getting a broader understanding of the TinyPKI ecosystem.

## Prerequisites

1. Install [Docker Engine](https://docs.docker.com/engine/install/)

## Installation

1. Clone this repository:
   ```
   git clone git@github.com:icedevml/tinypki.git
   ```

2. Prepare the `env/` directory and pre-seed all secrets:
   ```
   python3 makeenv.py
   ```

3. Launch TinyPKI:
   ```
   docker compose up --build
   ```

On the first start TinyPKI bootstraps itself: it creates its own JWK provisioner and Step CA admin, a default
blueprint, and an invitation for the first administrator. Look for the box in the `webapp` logs:

```
First administrator setup link:
  1. Open https://tinypki.home:9443/code
  2. Enter the code: XXXX-XXXX-XXXX-XXXX-XXXX
```

## Configuration

1. Execute the following to bind `tinypki.home` to localhost:
   ```
   sudo sh -c 'echo "127.0.0.1 tinypki.home" >> /etc/hosts'
   ```
2. Open https://tinypki.home:9443/code (accept the certificate warning for now), enter the code from the logs and
   follow the steps to obtain your administrator certificate (`CN=tinyadmin`).
3. Download the root certificate from https://tinypki.home:9443/public/api/roots.pem and compare its SHA-256
   fingerprint with the one printed in the bootstrap box.
4. Install the root certificate as a trusted CA and the administrator certificate as a client certificate
   in your browser/system.
5. Visit https://tinypki.home:9443/ for the TinyPKI web dashboard.
