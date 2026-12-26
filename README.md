# TinyPKI

**Self-hosted mTLS gateway with its own certificate authority.** Publish internal websites on the Internet, and let in only
collaborators and devices whose certificate you issued. For small businesses and home labs.

Say you want your coworkers to reach your internal services from anywhere, but don't want to make everybody install yet another VPN. Put
the services behind mTLS instead: whoever has no certificate from you doesn't get past the gateway, and those who have one just open
the website in their browser.

Collaborators get their client certificates entirely in a web application, with an invitation that you create for them, or by signing
in at GitHub, Google or your own identity provider (OpenID Connect or OAuth 2.0). You decide who can use which service, and revoking a
certificate ends the access with the next request. The certificates come from [Step CA](https://smallstep.com/docs/step-ca/), either
the bundled one or one that you already have.

<img width="1600" height="1000" alt="The certificates page of the TinyPKI panel" src="docs/img/certificates.png" />

<img width="1600" height="1000" alt="The services page of the TinyPKI panel: internal websites, and who can use them" src="docs/img/services.png" />

## Description
### Features:
* Live index of all X.509 Certificates issued by Step CA;
* Detailed view for each X.509 Certificate with the ability to revoke it;
* Invitations - generate a one-time code that other person/device could redeem for a certificate using a simple
  in-browser key generation and certificate collection process;
* Additional verification - an invitation can also require a one-time code sent by e-mail or SMS, or signing in with an
  account at GitHub, Google, Keycloak or any other OpenID Connect or OAuth 2.0 provider (off by default);
* Self-service - collaborators who sign in with such a provider, and meet the conditions you set, get certificates without an
  invitation;
* Administrators and operators - sign in with client certificates issued through TinyPKI; operators only invite collaborators and
  revoke certificates; revocation takes effect immediately;
* Step CA configuration - manage JWK and ACME provisioners, webhooks, the name policy and Step CA's administrators;
* ACME - servers obtain and renew certificates automatically, once you create an ACME provisioner;
* Panel and extranet - the panel has an address of its own that stays in your network or VPN; the Internet only sees where
  collaborators redeem invitations, behind a small program that checks every request, and the services you publish;
* Services - publish internal websites on the extranet, for chosen collaborators and groups only: access is decided by their
  certificate, checked with every request;
* Bootstrap - TinyPKI sets up its own provisioner and Step CA admin and prints a setup link for the first administrator;

All features are available both in the web panel and via the JSON API. The panel (`frontend/`, React and Ant Design) is
a separate application that uses only the public JSON API served by the backend (`webapp/`, FastAPI).

## Quick start

To install it for real use on the Internet, follow the [Tutorial](docs/tutorial.md): it's the recommended setup, with a public wildcard
certificate. This is the shortest way to a running instance:

```
curl -O https://raw.githubusercontent.com/tinypki/tinypki/v4.1.0/compose.yml
echo "TINYPKI_VERSION=4.1.0" > .env
echo "TINYPKI_HOSTNAME=pki.example.lan" >> .env
echo "TINYPKI_CA_NAME=Example Ltd" >> .env
docker compose up -d
docker compose logs bootstrap
```

`TINYPKI_CA_NAME` is the name shown in certificates ("Example Ltd Root CA"). Choose it now: it can't be changed
once the CA exists. It needs Docker Engine 26 and Docker Compose 2.26, or later.

Collaborators get their certificates at `https://pki.example.lan:8443`; published services are on port 443, and port 80 has the
[CRL](docs/setup-guide.md#crl) and otherwise only redirects. The panel is at `https://admin.tinypki.localhost:14443`, reachable from the same machine only; see
[Panel and extranet](docs/setup-guide.md#panel-and-extranet) to open it from elsewhere.

The last command prints the setup link and code for the first administrator. See the [Demo Guide](docs/demo-guide.md)
for the details. Images are published to `ghcr.io/tinypki/tinypki`, `ghcr.io/tinypki/tinypki-frontend`,
`ghcr.io/tinypki/tinypki-dmz` and `ghcr.io/tinypki/tinypki-ca`. `TINYPKI_VERSION` in `.env` chooses the
release, which has to be the one that `compose.yml` is from; `edge` follows `master`. See [Updating](docs/setup-guide.md#updating);
there is no way to update from versions 1 to 3.

### Compatibility
Tested with:
* Step CA v0.31.0 (26-12-15); Step CLI v0.31.1 (26-12-16)

More recent versions will most likely also work fine.

## Documentation

* [Tutorial](docs/tutorial.md) - the recommended installation from scratch, step by step, with a public wildcard certificate;
* [Demo Guide](docs/demo-guide.md) - a minimal guide if you want to quickly setup the project to try it on;
* [Setup Guide](docs/setup-guide.md) - the full setup guide;
* [Migrating existing Step CA](docs/migration.md) - moving an existing Step CA instance into the bundle;
* [Attaching to existing Step CA](docs/attach.md) - running TinyPKI next to an existing Step CA that stays where it is;
* [Services](docs/services.md) - publishing internal websites for collaborators with a certificate;
* [Feature Switches](docs/feature-switches.md) - turning features off for the whole installation, or always requiring a one-time code;
* [Security Guide](docs/security-guidelines.md) - security-critical information;
* [Local Development](docs/local-development.md) - tips for setting up local development;
