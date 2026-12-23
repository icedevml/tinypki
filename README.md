# TinyPKI

Convenience wrapper for [Step CA](https://smallstep.com/docs/step-ca/) to facilitate the usage of mTLS for small businesses and home labs, with significantly
minimized hassle.

<img width="1919" height="1199" alt="image" src="https://github.com/user-attachments/assets/58bc780a-b0f8-49e0-b365-1d9a74f2c821" />

## Description
### Features:
* Live index of all X.509 Certificates issued by Step CA;
* Detailed view for each X.509 Certificate with the ability to revoke it;
* Invitations - generate a one-time code that other person/device could redeem for a certificate using a simple
  in-browser key generation and certificate collection process;
* Administrators - sign in with client certificates issued through TinyPKI, onboarded with administrator invitations;
  revocation takes effect immediately;
* Step CA configuration - manage JWK and ACME provisioners, webhooks, the name policy and Step CA's administrators;
* Bootstrap - TinyPKI sets up its own provisioner and Step CA admin and prints a setup link for the first administrator;

All features are available both in the web panel and via the JSON API. The panel (`frontend/`, React and Ant Design) is
a separate application that uses only the public JSON API served by the backend (`webapp/`, FastAPI).

## Quick start

```
curl -O https://raw.githubusercontent.com/icedevml/tinypki/master/compose.yml
echo "TINYPKI_HOSTNAME=pki.example.lan" > .env
docker compose up -d
docker compose logs bootstrap
```

The last command prints the setup link and code for the first administrator. See the [Demo Guide](docs/demo-guide.md)
for the details. Images are published to `ghcr.io/icedevml/tinypki`, `ghcr.io/icedevml/tinypki-frontend` and
`ghcr.io/icedevml/tinypki-ca`: `latest` is the newest release, `edge` follows `master` (`TINYPKI_VERSION=edge` in `.env`).

### Compatibility
Tested with:
* Step CA v0.31.0 (26-12-15); Step CLI v0.31.1 (26-12-16)

More recent versions will most likely also work fine.

## Documentation

* [Demo Guide](docs/demo-guide.md) - a minimal guide if you want to quickly setup the project to try it on;
* [Setup Guide](docs/setup-guide.md) - the full setup guide;
* [Migrating existing Step CA](docs/migration.md) - moving an existing Step CA instance into the bundle;
* [Attaching to existing Step CA](docs/attach.md) - running TinyPKI next to an existing Step CA that stays where it is;
* [Security Guide](docs/security-guidelines.md) - security-critical information;
* [Local Development](docs/local-development.md) - tips for setting up local development;
