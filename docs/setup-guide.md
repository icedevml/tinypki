# Setup Guide

## Prerequisites

1. Install [Docker Engine](https://docs.docker.com/engine/install/) 26 or later, with Docker Compose 2.26 or later
   ([27 or later](#ipv6) for IPv6)
2. Optionally, install [Step CLI](https://github.com/smallstep/cli/releases) for advanced Step CA configuration

## Configuration

The whole bundle is a single `compose.yml`. Its settings are in `.env` next to it; two of them matter from the start:
```
TINYPKI_HOSTNAME=pki.example.lan
TINYPKI_CA_NAME=Example Ltd
```
The address where collaborators get certificates, the CRL distribution point and Step CA's CRL Issuing Distribution Point follow
from the hostname. The panel has [an address of its own](#panel-and-extranet). The rest is optional:

| Variable | Default | |
|---|---|---|
| `TINYPKI_HOSTNAME` | `tinypki.localhost` | see [Hostname](#hostname) |
| `TINYPKI_ADMIN_HOSTNAME`, `TINYPKI_ADMIN_BIND`, `TINYPKI_ADMIN_PORT` | `admin.tinypki.localhost`, `127.0.0.1`, `14443` | see [Panel and extranet](#panel-and-extranet) |
| `TINYPKI_VERSION` | `4` | the version of the images, see [Updating](#updating) |
| `TINYPKI_CA_NAME` | `TinyPKI` | see [Name of the CA](#name-of-the-ca) |
| `TINYPKI_SERVICES_PORT`, `TINYPKI_PORTAL_PORT`, `TINYPKI_HTTP_PORT`, `TINYPKI_SERVICES_BIND`, `TINYPKI_PORTAL_BIND` | `443`, `8443`, `80` | see [Ports](#ports) |
| `TINYPKI_CRL_URL` | `http://TINYPKI_HOSTNAME/public/api/crl` | see [CRL](#crl) |
| `TINYPKI_IPV6` | `false` | see [IPv6](#ipv6) |
| `TINYPKI_PUBLIC_ACME...`, `TINYPKI_WILDCARD_DOMAIN`, `TINYPKI_DNS_...` | | see [Certificates of TinyPKI's addresses](#certificates-of-tinypkis-addresses) |
| `STEPCA_PORT` | `9000` | the port of Step CA on `127.0.0.1`, for [Step CLI](#step-cli) |
| `TINYPKI_BACKUP_DIR` | `./backups` | see [Backup and restore](#backup-and-restore) |
| `TINYPKI_LANDING_URL` | | see [Certificates without access to the panel](#certificates-without-access-to-the-panel) |
| `TINYPKI_SMTP_...`, `TINYPKI_TWILIO_...` | | see [Verifying invited collaborators](#verifying-invited-collaborators) |
| `TINYPKI_ENABLE_OIDC`, `TINYPKI_ENABLE_OAUTH` | `false` | allow signing in with [identity providers](#identity-providers) |
| `TINYPKI_DISABLE_...`, `TINYPKI_REQUIRE_CODE` | | turn off features you don't use, or always require a one-time code: see [Feature switches](feature-switches.md) |
| `TINYPKI_SERVICES_HSTS`, `TINYPKI_PORTAL_HSTS` | `false` | browsers use only HTTPS and don't ignore certificate errors: see [HSTS](#hsts) |

To change anything that has no variable, use a `compose.override.yml` next to `compose.yml`, which Compose reads by itself. Then
`compose.yml` can be replaced when you [update](#updating).

### Panel and extranet

TinyPKI has three addresses, each with a reverse proxy of its own (all are Caddy). A fourth one answers plain HTTP, see
[Ports](#ports).

| | Portal | Services | Panel |
|---|---|---|---|
| Address | `https://TINYPKI_HOSTNAME:TINYPKI_PORTAL_PORT` | hostnames of [published services](services.md), port `TINYPKI_SERVICES_PORT` | `https://TINYPKI_ADMIN_HOSTNAME:TINYPKI_ADMIN_PORT` |
| For | everybody who gets a certificate; it can face the Internet | collaborators who use a service; it can face the Internet | administrators and operators, and servers that use ACME |
| Offers | the page `/access`, where invitations are redeemed, the list of a person's services, the CRL and the root certificates | the services | the panel, the API and its documentation, [ACME](#acme-for-servers) |
| Without a client certificate | everything except the list of services | nothing: the TLS handshake fails, whatever hostname is asked for | only a page that says so, and ACME |
| Service in `compose.yml` | `caddy-portal` | `gateway` | `caddy-admin` |

The first two are the *extranet*. Neither can connect to TinyPKI itself, only to `dmz`, see [below](#the-dmz).

The panel listens on `127.0.0.1` by default, so only the machine that runs TinyPKI can reach it. To open it from elsewhere,
either

* use an SSH tunnel, with the same port at both ends: `ssh -L 14443:127.0.0.1:14443 <server>`. The default hostname,
  `admin.tinypki.localhost`, then works in your browser without DNS;
* or, for several administrators, let it listen on the server's address in a VPN, such as WireGuard, and add a name for it to
  DNS (or `/etc/hosts`):
  ```
  TINYPKI_ADMIN_BIND=10.8.0.1
  TINYPKI_ADMIN_HOSTNAME=pki-admin.example.lan
  ```

To have the panel on the Internet too, set `TINYPKI_ADMIN_BIND=0.0.0.0`. `TINYPKI_ADMIN_HOSTNAME` may be the same as
`TINYPKI_HOSTNAME`, because the port is another one. Everybody can then connect to it, but gets no further than Caddy without
a certificate of your CA.

> [!NOTE]
> Docker publishes ports past the firewall rules of `ufw` and `firewalld`. `TINYPKI_ADMIN_BIND` decides who can reach the
> panel, not these rules.

### The DMZ

`dmz` is a small program between the Internet-facing reverse proxies and `webapp`:
```
Internet ─┬─ caddy-portal ─┐
          ├─ gateway ──────┤
          └─ caddy-http ───┴─ dmz ─ webapp ─ Step CA, database
```
* It serves the portal's pages, and knows the few endpoints of the API that the extranet needs. Everything else is refused
  there.
* It doesn't forward requests. It checks every parameter, including the certificate signing request and its signature, and
  makes a new request of them. Other headers, cookies and fields are left out. Answers of `webapp` are checked too, for
  example where they send the browser.
* It is a second lock for the services. `gateway` removes headers that only it may set and picks the service by the hostname; `dmz`
  checks both again, and refuses the request if anything slipped through, however the header's name is written.
* It has no connection to Step CA and the database, and in the bundle no way out to the Internet. It keeps nothing, and runs
  without root privileges and with a read-only file system.

Each reverse proxy has its own token for `dmz` (`caddy-http` has none, and gets nothing but the [CRL](#crl)), and `dmz` has one for
`webapp`, with which `webapp` refuses everything that isn't a part of the extranet, even with an administrator's certificate. The
portal's reverse proxy can't read the keys of the services, and the other way around.

What this doesn't protect from: correct requests still reach the `webapp` that holds the key of TinyPKI's provisioner. An
error in how it handles them would still be serious, so keep TinyPKI up to date.

### Networks and privileges

Each service of the bundle is only in the Docker networks that it needs:

| Network | Services | Way out |
|---|---|---|
| `database` | `db`, and what uses it: `ca`, `webapp`, `bootstrap`, `backup` | no |
| `panel` | `caddy-admin`, and what it publishes: `frontend`, `webapp`, `acme` | no |
| `acme` | `acme`, `ca` | no |
| `intranet` | `caddy-admin` with its published port | yes |
| `dmz` | `dmz`, `webapp` | no |
| `extranet` | `caddy-portal`, `gateway`, `caddy-http`, `dmz` | no |
| `edge` | `caddy-portal`, `gateway`, `caddy-http` with their published ports | yes |
| `wildcard` | `wildcard`, which obtains [wildcard certificates](#public-ca-with-dns-01) | yes |
| `default` | `webapp`, `ca`; for identity providers, SMTP and Twilio, and for checks of ACME and webhooks | yes |

So `caddy-admin` can't connect to the database, and to Step CA only through [`acme`](#acme-for-servers), which lets nothing but
ACME through. The attach mode has neither the `database` network nor `acme`, and `webapp` connects to your Step CA and database
through `default`.

All of them run without Linux capabilities, except for the few that the compose file names for a service, and can't gain any.
`webapp`, `ca`, `frontend`, `dmz`, `acme`, `bootstrap` and `secrets` also have a read-only file system, apart from their volumes and
`/tmp`; Compose can't do that for services that get their configuration from the compose file. If you add a service or a
`compose.override.yml`, connect it to the networks it needs: the database isn't in `default`.

These are up to nine networks, and Docker has room for about 30 on a machine by default. If it says `all predefined address pools have
been fully subnetted`, remove networks that nothing uses (`docker network prune`), or give Docker more addresses with
[`default-address-pools`](https://docs.docker.com/engine/network/#subnet-allocation).

### IPv6

If the server can be reached over IPv6, for example because its hostnames have `AAAA` records, set:
```
TINYPKI_IPV6=true
```
Otherwise it works, too, but Docker then hides who connects: everybody who uses IPv6 has the same private address, such as `172.18.0.1`. They
share one limit of requests to the portal, the logs don't tell them apart, and [services](services.md) may take them for users in your
own network.

It needs Docker 27 or later, and a system with IPv6. If `docker compose up` says `could not find an available, non-overlapping
IPv6 address pool` or `Cannot read IPv6 setup for bridge`, one of them is missing. Compose creates the network `edge` anew when you
change the setting, so services are interrupted for a moment.

It's for the extranet. The panel's `caddy-admin` still sees IPv6 addresses this way.

### Limits

A flood of requests from the Internet shouldn't take the whole machine. The compose files limit:

* **memory**: 512 MB each for `caddy-portal`, `gateway`, `caddy-http` and `dmz`, and 1 GB for `webapp`. What needs more is
  restarted;
* **processor time**: `caddy-portal`, `gateway`, `caddy-http` and `dmz` get a quarter of the usual share when there isn't enough for
  all, and as much as they like otherwise;
* **logs**: 100 MB per service, in Docker's `json-file` format.

Change them in a `compose.override.yml`, for example if thousands of users use `gateway` at the same time, or if you collect logs
with another driver:
```yaml
services:
  gateway:
    mem_limit: 2g
    logging: !override
      driver: journald
```

### Name of the CA

`TINYPKI_CA_NAME` becomes a part of the CA's certificates: `Example Ltd Root CA` and `Example Ltd Intermediate CA`. It is
used only when the CA is created, on the first start. Afterwards it can't be changed without replacing the CA and every
certificate; `ca` then logs a warning if the variable has another value.

### Ports

| Port | Reverse proxy | For | Variables |
|---|---|---|---|
| `443` | `gateway` | [published services](services.md); nobody gets in without a client certificate | `TINYPKI_SERVICES_PORT`, `TINYPKI_SERVICES_BIND` |
| `8443` | `caddy-portal` | the portal, for everybody: invitations, signing in, the CRL | `TINYPKI_PORTAL_PORT`, `TINYPKI_PORTAL_BIND` |
| `80` | `caddy-http` | the [CRL](#crl) and checks by [a public CA](#certificates-of-tinypkis-addresses); everything else is redirected to port 443 | `TINYPKI_HTTP_PORT` |
| `14443` on `127.0.0.1` | `caddy-admin` | the panel | `TINYPKI_ADMIN_PORT`, `TINYPKI_ADMIN_BIND` |

Open 443, 8443 and 80 to the Internet, the last one for programs that check certificates with the CRL, for certificates with
`http-01` and for the redirect. Without `..._BIND` the first three are open on all addresses of the machine.

They are four programs, not one, so that an error in one of them can't open another one's doors. If Caddy ever mixed up
hostnames, for example, port 443 would still refuse everybody without a certificate, because it knows no hostname where that is
different, and port 8443 would have nothing to mix up, because it knows only TinyPKI's own.

Apart from the CRL, the redirect is the same for every hostname and path, so it doesn't tell which services exist. It also leads from
`http://TINYPKI_HOSTNAME` to port 443, where nothing is without a certificate: give collaborators the portal's complete address,
`https://TINYPKI_HOSTNAME:8443/access`, which is also in invitations.

### Hostname

* `tinypki.localhost`, or any other name ending with `.localhost`, is for trying TinyPKI out on a single machine.
  Browsers resolve these names to the machine they run on, without DNS or `/etc/hosts`, so other machines can't reach
  TinyPKI under them.
* For any other name, set up DNS (or `/etc/hosts`) so that it points to TinyPKI.

Choose the hostname before issuing certificates: the [CRL's](#crl) URL is a part of every certificate. After changing it, run
[bootstrap by hand](#bootstrap), so that new certificates get the new URL.

### Certificates of TinyPKI's addresses

There are three ways to get the certificates that the portal and the services identify themselves with:

| | Your own CA (default) | Public CA, `http-01` | Public CA, `dns-01` |
|---|---|---|---|
| Certificates | one for each hostname | one for each hostname | a wildcard one, `*.example.com` |
| Users without your root certificate | get a warning | get none | get none |
| Names of services become public | no | **yes**, in Certificate Transparency logs | no, only `*.example.com` |
| Needs | nothing; no public CA is ever contacted | public DNS records, port 80 open to the Internet | an account with a DNS provider that has an API |

For a gateway on the Internet, `dns-01` is the best choice. The [Tutorial](tutorial.md) shows it step by step, with OVH and other DNS providers.

The panel's certificate is always from your CA, whose root administrators need to have anyway. Whoever signs in, signs in with a
certificate of your CA, whatever you choose here. There is no fallback: if a public CA refuses, the portal or the service can't be
opened. Names ending with `.localhost` can't have a public certificate.

#### Public CA with http-01
```
TINYPKI_PUBLIC_ACME=letsencrypt
TINYPKI_PUBLIC_ACME_EMAIL=pki@example.com
```
`TINYPKI_PUBLIC_ACME` can also be the `https://` address of another CA's ACME directory. The e-mail address is optional.

The hostnames of the portal and of every service have to be in public DNS, and port 80 of that address has to lead to `caddy-http`, so
leave `TINYPKI_HTTP_PORT` at `80`. If there is no certificate, `docker compose logs caddy-portal` says why, for services
`docker compose logs gateway`.

#### Public CA with dns-01
```
COMPOSE_PROFILES=dns-01
TINYPKI_HOSTNAME=pki.example.com
TINYPKI_PUBLIC_ACME=letsencrypt
TINYPKI_PUBLIC_ACME_CHALLENGE=dns-01
TINYPKI_WILDCARD_DOMAIN=example.com
TINYPKI_DNS_PROVIDER=cloudflare
```
`TINYPKI_DNS_PROVIDER` is the code of one of the [providers that lego supports](https://go-acme.github.io/lego/dns/), whose page
names the variables it needs. Put them in a file called `dns-credentials.env` next to `compose.yml`, readable only by you, for example:
```
CLOUDFLARE_DNS_API_TOKEN=...
```
`docker compose logs wildcard` shows what happens. After an error it tries again in 15 minutes, or at once after
`docker compose restart wildcard`. To try it out without using up the limits of Let's Encrypt, start with
`TINYPKI_PUBLIC_ACME=https://acme-staging-v02.api.letsencrypt.org/directory`.

* The portal and all services have to be directly under the domain: `grafana.example.com`, but not `grafana.lab.example.com` or
  `example.com`. TinyPKI refuses other names.
* Whoever has the DNS provider's credentials can get certificates for your domain. They are only in the container `wildcard`, to which
  nobody can connect, and never in a reverse proxy. Give them as few permissions as the provider allows: only this zone, only
  DNS records. Better still, point `_acme-challenge.example.com` with a CNAME record to a zone used for nothing else, and give
  access only to that one; lego follows it.
* The portal and the services get a certificate and a key each, so neither reverse proxy has the other's key. Both keys are for
  every name in the domain, though. A domain used only for TinyPKI, such as `*.gw.example.com`, limits what a stolen key is good for.
* The hostnames still have to be in DNS for users to reach them, but a DNS server doesn't list its names. With a wildcard
  DNS record, not even guessing names tells which ones exist.

### Services

TinyPKI can also publish other internal websites, for collaborators whose certificate gives them access: see
[Services behind the reverse proxy](services.md).

### CRL

Certificates say that the CRL is at `http://TINYPKI_HOSTNAME/public/api/crl`. This is plain HTTP on purpose: Windows, among others,
doesn't download CRLs over HTTPS, and then refuses the certificate or counts it as not checked. Nobody on the way can change the
CRL, because the CA signs it. `caddy-http` passes on only this one address, and only to [the DMZ](#the-dmz). The same CRL is at
`https://TINYPKI_HOSTNAME:TINYPKI_PORTAL_PORT/public/api/crl`.

Whoever checks certificates with the CRL has to be able to reach port 80. TinyPKI and its services don't need it: they ask TinyPKI
about every request.

> [!IMPORTANT]
> Choose the address before issuing certificates, because it's a part of every one of them. If clients reach `caddy-http` on another
> port than 80, or port 80 can't be open, set the complete address in `.env`, for example
> `TINYPKI_CRL_URL=https://pki.example.com:8443/public/api/crl`. After changing it later, run `docker compose up -d` and then
> [bootstrap by hand](#bootstrap), so that new certificates get it.

### HSTS

With HSTS (`Strict-Transport-Security`), browsers use only HTTPS for a hostname after the first visit, on every port, and for a year
don't offer to ignore certificate errors. It's off by default, with two separate switches for `.env`:

| Variable | With `true` |
|---|---|
| `TINYPKI_SERVICES_HSTS` | every published [service](services.md) sends it. Otherwise only a service that does so itself |
| `TINYPKI_PORTAL_HSTS` | the portal sends it, where collaborators redeem invitations |

The panel never sends it.

Turn a switch on once all the browsers trust the certificates of these hostnames, and nothing else is served over plain HTTP under
them. Too early, it locks users out: with certificates from TinyPKI's own CA they couldn't even download its root from the portal. That
also happens when you set up TinyPKI anew under the same hostname, since the new CA has another root.

Turning it off doesn't reach browsers that have remembered it already. To make one forget a hostname:

* Chrome, Edge and others based on Chromium: `chrome://net-internals/#hsts`, "Delete domain security policies",
* Firefox: History, "Manage history", find the site, "Forget About This Site" (which also deletes its cookies and other data).

### Limit for redeeming

Redeeming invitations (`/public/api/redeem/*`) is limited to 30 requests per minute and client address; change it
with `TINYPKI_REDEEM_RATE_LIMIT` in the environment of `webapp`, in a `compose.override.yml` (`0` turns it off). For what the page only reads to show
the progress (`/session` and `/providers`) it's four times as many.

Whoever sends more than six times as many altogether, including requests for the services that a certificate gives access to
(`/api/me` in the portal), is refused before anything else is done, so a flood from one address doesn't keep others from the portal.

Independently of that, at most 10 of these requests are handled at the same time, and at most 5 from one address. The others get the
status 503 at once, and can be repeated after a few seconds. The portal also has its own connections to the database. That way
a flood of requests to it can slow down the panel and the services behind the gateway, but not stop them.

TinyPKI opens up to 56 connections to PostgreSQL altogether, which matters if it shares the server with something else.

### Secrets

On every start the one-off `secrets` service generates the secrets that don't exist yet into the `secrets` volume,
one directory per service, each readable only by the user that service runs as; existing secrets are never
replaced. TinyPKI itself needs a single master secret, from which it derives its at-rest encryption,
redeem code and proxy keys. The PostgreSQL roles are separate: `stepca` owns Step CA's database, `tinypki` owns
TinyPKI's database and may only read the three Step CA tables it indexes.

> [!CAUTION]
> Back up the `secrets` volume together with the `pgdata` and `step` volumes. Losing the master secret makes
> the provisioner keys stored in TinyPKI unreadable.

The `webapp` runs as an unprivileged user (uid 10001), which owns its secrets.

To run TinyPKI outside of the bundle, see the variables documented in `webapp/app/config.py`
(`TINYPKI_SECRET`, `TINYPKI_DATABASE_URL`, `STEPCA_URL`, `STEPCA_DATABASE_URL`, ...); every variable may also be
read from a file with the `_FILE` suffix.

### Verifying the images

The images are built by [the project's GitHub workflow](../.github/workflows/ci.yml), which signs a statement about where each
of them comes from: the repository, the commit and the workflow. To check it with the [GitHub CLI](https://cli.github.com):

```
gh attestation verify oci://ghcr.io/tinypki/tinypki:4.1.0 --repo tinypki/tinypki
```

The same goes for `tinypki-frontend`, `tinypki-dmz` and `tinypki-ca`. What an image consists of (SBOM), and how it was built, is stored with it:

```
docker buildx imagetools inspect ghcr.io/tinypki/tinypki:4.1.0 --format '{{json .SBOM}}'
docker buildx imagetools inspect ghcr.io/tinypki/tinypki:4.1.0 --format '{{json .Provenance}}'
```

Without `TINYPKI_VERSION` in `.env`, the images are the newest ones of version 4 (`4`). Set it to a version (e.g. `4.1.0`), and
change it when you have checked the new one, see [Updating](#updating). The images of PostgreSQL, Caddy and lego are pinned by
their digests in the compose file.

To build the images from this repository instead of pulling them:
```
docker compose -f compose.yml -f compose.build.yml up -d --build
```

## Bootstrap

TinyPKI prepares Step CA and itself on the first start, in the one-off `bootstrap` service. Apart from Step CA
itself, it is the only service that can read Step CA's admin password; the `webapp` never sees it.
The password of Step CA's first JWK provisioner (`admin`, whose super admin is `step`) is used once to:

1. replace the key of `admin`, which Step CA always creates on the curve P-256, with a P-384 one encrypted with the same
   password. This happens only in the first bootstrap of the bundle, whose Step CA is new; an existing Step CA
   (`compose.attach.yml`) keeps its keys. Set `TINYPKI_BOOTSTRAP_ROTATE_ADMIN_KEY: "false"` in the environment of `bootstrap` to skip it;
2. create the JWK provisioner `tinypki`, with a P-384 key, a certificate template and a maximum certificate duration of
   17520 hours (2 years). Its private key is generated by TinyPKI and stored only in TinyPKI's database
   (encrypted at rest); Step CA doesn't publish an encrypted copy of it;
3. create a Step CA admin `tinypki-admin` of type `ADMIN` (not `SUPER_ADMIN`) bound to that provisioner, so that
   TinyPKI can configure Step CA later (see "Configuring Step CA") using short-lived certificates it issues to itself;
4. create the blueprint `admin`, for administrators, and an invitation for the first administrator (`tinyadmin` by
   default, see `TINYPKI_BOOTSTRAP_FIRST_ADMIN`).

The `bootstrap` logs (`docker compose logs bootstrap`) then show the setup link and code for the first administrator, as well as the SHA-256 fingerprint
of Step CA's root certificate. Unless `STEPCA_FINGERPRINT` is set, TinyPKI pins this root on first
contact and verifies every later connection to Step CA against it.

Bootstrap is idempotent. To run it again by hand (e.g. after changing `TINYPKI_HOSTNAME`):
```
docker compose run --rm bootstrap python3 -m app.cli bootstrap
```

### Certificate template

Certificates issued through the `tinypki` provisioner take their subject from the CSR (it may be empty, e.g. for
invitations in "simple DNS" mode) and their SANs from the invitation. TinyPKI only accepts a CSR whose subject is
exactly the invitation's Common Name, or empty if it has none: whoever redeems an invitation can't add an
organization or anything else. They also carry `TINYPKI_CRL_URL` as the
CRL distribution point, but only if Step CA's CRL names the same URL as its Issuing Distribution Point
(`STEPCA_CRL_IDP_URL`; the bundle sets both to the same address). Otherwise bootstrap prints a
warning and leaves the distribution point out, because relying parties reject a CRL whose distribution point
doesn't match.

## Onboarding the first administrator

1. Open the setup link from the logs, enter the code and obtain the administrator certificate.
2. Download `https://tinypki.localhost:8443/public/api/roots.pem`, check its fingerprint against the logs and import it
   as a trusted root CA in your system/browser.
3. Import the administrator certificate as a client certificate in your system/browser.
4. Visit the panel, `https://admin.tinypki.localhost:14443`, and select your client certificate. It's reachable only from the
   machine that runs TinyPKI until you change that: see [Panel and extranet](#panel-and-extranet).

> [!TIP]
> Browsers remember that no certificate was chosen before. If yours doesn't ask for the new one, restart it (close all
> windows) or try a private (incognito) window.

## Panel users

Panel users are managed on the "Panel users" page (and `/api/admins`). There are two roles:

* **Administrators** can do everything, including Step CA's configuration.
* **Operators** do the everyday work. They see all certificates, invitations and accounts, invite collaborators with the blueprints
  marked "Operators can invite collaborators with it" (new blueprints aren't), and revoke certificates and block accounts. They
  can't revoke certificates of panel users, invite new ones, or see and change any configuration.

The API enforces this; the panel only hides what an operator can't use. A role can be changed on the same page and applies at
once, also to certificates issued before. A client certificate signs in to the panel and the API when:

* a DNS SAN or an e-mail SAN of it equals a panel user's identity (its Common Name doesn't count),
* it was issued through a provisioner that is allowed for signing in, by default only `tinypki` (the same name from
  any other provisioner of the CA isn't enough, also if it's registered in TinyPKI),
* it is in TinyPKI's index of Step CA's database, not expired and not revoked.

Revoking a certificate in TinyPKI takes effect immediately, revoking it with other tools within seconds. If TinyPKI
can't read Step CA's database for 30 seconds, nobody can sign in (`503 INDEX_STALE`) until it works again, because
revocations could be missing from the index. Removing an administrator revokes all of their valid certificates
(reason "privilege withdrawn") and deletes administrator invitations with their name that weren't redeemed, so neither
works any more, also if the same name is invited again. The last administrator with a valid certificate can't be removed. Deleting an administrator invitation that
wasn't redeemed also removes its identity, unless a valid certificate or another pending invitation stands for it.

Who becomes a panel user depends on the blueprint's setting "Access to this panel" (`grants_role` in the API: `ADMIN`,
`OPERATOR` or `null`). Everyone invited with a blueprint that has a role there, such as `admin`, which bootstrap creates, gets
it: the invitation's identity (its first DNS or e-mail SAN) can sign in. Everyone invited with any
other blueprint is a regular user, so create at least one more blueprint for them, and one with the role "Operator" if you
need it. Changing this setting of a blueprint applies to new invitations only. Somebody who already has the other role can't
be invited; change their role instead. Regular invitations can't use a panel user's identity. A name that isn't
a panel user's yet can't be invited as one while valid certificates with that name exist (from a provisioner
allowed for signing in): they would become administrator certificates at once. Revoke them first.

Which provisioners are allowed for signing in is changed on the provisioner's page ("Allow signing in", or
`PUT /api/provisioners/<name>/sign-in`). Anyone who has the password of such a provisioner can issue a certificate with
an administrator's name, with Step CLI, and sign in; nobody has the key of `tinypki` except TinyPKI. Allowing a
provisioner is refused while valid certificates with administrators' names from it exist, and forbidding or removing
one is refused if no administrator could sign in afterwards. Blueprints for administrators need a provisioner that is
allowed.

TinyPKI never issues certificates for reserved names: its own Step CA admin (`tinypki-admin`) and the subjects of
all Step CA admins (read from Step CA's admin API; `step` when TinyPKI doesn't manage a provisioner). While that
list can't be read, TinyPKI issues no certificates at all.

To regain access, create an administrator invitation from the command line:
```
docker compose exec webapp python -m app.cli admin-link tinyadmin
```
With `--email` or `--phone`, a one-time code is required too. It uses a blueprint for administrators, and creates one if there is none. If their provisioners aren't allowed for
signing in, allow one first with
`python -m app.cli allow-sign-in <provisioner>`.

### Certificates without access to the panel

Somebody who opens `https://TINYPKI_HOSTNAME` with a valid certificate sees that it works, and which
[services](services.md) they can use. Panel users also find a link to the panel there. With
`TINYPKI_LANDING_URL=https://intranet.example.com` in `.env`, there is also a button that takes them there. All other
endpoints of the API still refuse them; revoked and expired certificates are errors.

### An expired certificate in the browser

Nobody needs a certificate to open `https://TINYPKI_HOSTNAME`, but one that the browser presents must be valid. With an expired one, or
one of another CA, the connection fails and the browser shows an error of its own, such as `ERR_BAD_SSL_CLIENT_AUTH_CERT`. This
happens to collaborators who come for a new certificate after the old one has expired. They can:

* choose "Cancel" when the browser asks for a certificate. It remembers the choice until it's restarted, so restart it or open a
  private window to be asked again;
* or delete the expired certificate from the browser or the system.

## Inviting collaborators

An invitation is a code that a person or a device exchanges for a certificate. It's based on a *blueprint*, which says what the
certificates are like. The one called `admin` is only for administrators, so create another one under "Blueprints" first:

| Setting | |
|---|---|
| Access to this panel | "None" for everybody who isn't a [panel user](#panel-users) |
| Operators can invite collaborators with it, Available without an invitation | who else can give out certificates: [operators](#panel-users), or collaborators [on their own](#certificates-without-an-invitation) |
| Subject | whether you enter an e-mail address, a DNS name, or a common name and any alternative names. Access depends on the alternative names, at least one of which is required; the common name is only shown |
| Key algorithm | ECDSA P-384 by default. RSA is for programs that don't know it |
| Private key | generated in the browser, so that nobody else ever has it, or on the server, for browsers and devices that can't do that |
| Invitation validity | how long the code can be used |
| Default certificate validity | how long the certificate works; it can be changed for each invitation, up to the provisioner's limit (2 years for `tinypki`) |

Then choose the blueprint under "Invitations", enter the names, and give the person the link and the code. Whoever has the code can use
it, once, so send it in a way that you trust, or [require more than the code](#verifying-invited-collaborators). At the end the person
downloads a `.p12` file with the certificate and its key, protected by a password that the page shows, and installs it in the system or
the browser (Firefox has a store of its own). TinyPKI keeps neither the key nor the password.

### When a certificate expires

Certificates of collaborators aren't renewed, and TinyPKI **doesn't remind anybody**. Invite the person again before the date on the page
"Certificates"; the old certificate works until it expires. This goes for administrators too: when the last administrator's
certificate has expired, `admin-link` [lets you in again](#panel-users).

## Verifying invited collaborators

By default, whoever has the invitation code gets the certificate. An invitation can require more, in any combination:

* **a code sent by e-mail** to an address you enter,
* **a code sent by SMS** to a number you enter,
* **signing in** with an [identity provider](#identity-providers), with any account, or only with the one that has a given
  username or e-mail address.

The recipient sees only a part of the address or number. Codes have 6 digits, work for 10 minutes and allow 5 attempts; one
can be sent per minute, and 10 per day, to one address. An invitation can't be used any more after 5 wrong codes altogether,
whichever codes they were entered for and from whichever browser: it's shown as failed, and you create a new one. Without an
invitation, 5 wrong codes [block the account](#accounts) that signed in. What has been confirmed counts only in the browser that did it, for 30
minutes. If the identity provider vouches for the same e-mail address, no code is sent to it.

E-mail needs an SMTP server, in `.env`:
```
TINYPKI_SMTP_HOST=smtp.example.com
TINYPKI_SMTP_FROM=pki@example.com
TINYPKI_SMTP_USERNAME=pki@example.com
TINYPKI_SMTP_PASSWORD=...
```
`TINYPKI_SMTP_SECURITY` is `starttls` (default, port 587), `tls` (port 465) or `none` (port 25; only for a server on the same
host or network); `TINYPKI_SMTP_PORT` changes the port. The server's certificate has to be from a public CA or from this
Step CA.

SMS are sent through [Twilio](https://www.twilio.com/docs/messaging):
```
TINYPKI_TWILIO_ACCOUNT_SID=AC...
TINYPKI_TWILIO_AUTH_TOKEN=...
TINYPKI_TWILIO_FROM=+15005550006
```
`TINYPKI_TWILIO_FROM` is a number you have there, or the SID of a messaging service (`MG...`).

Run `docker compose up -d` after changing `.env`, and `doctor --deep` to check the connection to the SMTP server. If a
message can't be sent, the reason is in `docker compose logs webapp`.

## Identity providers

Collaborators can prove who they are with an account elsewhere: at any OpenID Connect provider (Google, Microsoft Entra ID,
Keycloak, Authentik, ...), or at a service that only has OAuth 2.0, such as GitHub.

This is off by default. Set `TINYPKI_ENABLE_OIDC=true` for OpenID Connect, or `TINYPKI_ENABLE_OAUTH=true` for GitHub and others with
only OAuth 2.0, in `.env`, and run `docker compose up -d` (see [Feature switches](feature-switches.md)). Then add the provider on
the "Identity providers" page. The form is filled in for the best known ones; you need to:

1. register an application at the provider, with the redirect URI that the form shows,
2. enter its client ID and secret (stored encrypted with TinyPKI's master secret),
3. press "Test signing in" on the list. It shows what the provider sent and what TinyPKI made of it, and issues nothing.

A provider never gives access to the panel. It is used by invitations that require signing in, and by blueprints available
without an invitation.

### Mapping

Each provider names its data differently. The mapping says where the attributes are, with
[JMESPath](https://jmespath.org/tutorial.html) expressions:

| Attribute | |
|---|---|
| `id` | Identifies the account; it must never change or pass to another person. OpenID Connect: always the claim `sub` |
| `username`, `name`, `email` | Can be used in certificates and conditions |
| `email_verified` | The provider vouches for the address. If it's anything but true, TinyPKI sends a code to it before it counts |
| `groups` | A list, for conditions |
| others | Any name you choose, for conditions |

With OpenID Connect, the expressions are applied to the claims of the ID token and of the userinfo endpoint. With OAuth 2.0,
you enter the addresses to read the user's data from, each with a name, and the expressions start with these names: for GitHub,
`user.login`, or `emails[?primary].email | [0]`. If an address answers "404 Not Found", its data are `null`.

### GitHub

There are two ways to connect it:

| | GitHub OAuth | GitHub App in an organization |
|---|---|---|
| Create it in | your or an organization's Developer settings → OAuth Apps | the organization's Developer settings → GitHub Apps |
| `groups` | all organizations of the user that let the app see them | only this organization, if the user is a member |
| GitHub asks users for | their e-mail addresses and read access to all their organizations, teams and projects (the scope `read:org`; GitHub has no narrower one) | their e-mail addresses, and in general terms to "act on your behalf", although the app can only read what is below |

A GitHub App needs no webhook, and these permissions, all read-only: "Members" of the organization and "Email addresses" of
the account. Use the redirect URI as its callback URL, generate a client secret, and install the app in the organization.

For a condition on the organization, use `groups` and its name as in `https://github.com/<name>`. If it's missing from
`groups` of an OAuth app, the organization hasn't approved the app: an owner can do so in the organization's settings, under
Third-party Access.

### Certificates without an invitation

A blueprint that is "Available without an invitation" gives certificates to collaborators who sign in at
`https://TINYPKI_HOSTNAME:8443/access` with the provider chosen there:

* **Conditions** limit who gets one: an attribute has to be one of the given values (for lists such as `groups`, any element),
  or the e-mail address has to be in one of the given domains. All conditions have to be met.

  > [!CAUTION]
  > Without conditions, *everybody* with an account at the provider gets a certificate. That's fine for your own Keycloak;
  > for GitHub or Google it's the whole world.
* **Names** in the certificate come from the account: `{username}`, `{email}`, `{name}` or `{id}`, also inside a longer name.
  E-mail addresses are confirmed with a code unless the provider vouches for them.
  * The **alternative names** say who somebody is to TinyPKI and to [services](services.md). At least one is required, and
    `email:{email}` is the best one.
  * For usernames, use a domain below TinyPKI's own, in which there are no servers: `dns:{username}.users.tinypki.localhost`, with
    your `TINYPKI_HOSTNAME` instead of `tinypki.localhost`. The panel suggests it. Without such a domain, usernames with a dot
    are refused, because they could be the name of any host. Usernames that can't be a part of a DNS name, such as ones with `_`,
    `@` or spaces, get no certificate.
  * The **common name** is only shown, and gives access to nothing of TinyPKI's. Other programs may look at it.
* A name can't be used if it's reserved, a panel user's, or in a valid certificate or a pending invitation of somebody else.
* An account can have 3 valid certificates of the blueprint by default.

Such a blueprint can't give access to the panel. Invitations with it work as with any other.

### Accounts

The "Accounts" page lists everybody who got a certificate, or entered a one-time code, after signing in, with their valid
certificates.

An account is blocked when 5 wrong codes have been entered with it in the
[self-service](#certificates-without-an-invitation), however many codes were sent and browsers were used. It can't get
certificates until you unblock it, which also starts the count from zero; the ones it has stay valid. Ask the person first: if
it wasn't them, somebody else uses their account at the provider, or claims an address there that isn't theirs. Wrong attempts
don't count any more once the same code is entered correctly.

> [!IMPORTANT]
> Deleting or disabling somebody's account at the provider doesn't affect certificates they already have, and neither does
> removing them from a group. Block the account in TinyPKI: that revokes all certificates it obtained and prevents new ones.
> A short validity (e.g. 30 days) limits how long a forgotten certificate works. See
> [Offboarding and access reviews](#offboarding-and-access-reviews).

Changing a provider's issuer (or, with OAuth 2.0, its authorization URL) makes all of its accounts new ones, because ids are
only unique within one provider.

### Ending access

| To stop | |
|---|---|
| one person | Block the account: revokes its certificates and prevents new ones |
| new certificates without an invitation | Turn off "Available without an invitation" in the blueprint |
| everything through a provider | Delete the provider. Its blueprints then only work with invitations, and pending invitations that require signing in with it are deleted. You choose whether to revoke the certificates its users have; otherwise they work until they expire |

Certificates of panel users are never revoked together with a provider: remove those users on the "Panel users" page.

## Offboarding and access reviews

> [!IMPORTANT]
> A certificate works until it expires or is revoked, whatever happens to its owner in the meantime. TinyPKI doesn't find out
> that somebody has left the company, an organization on GitHub or a group: it checks that only when they sign in to get a
> certificate. **Make revoking certificates a part of your offboarding procedure.**

When somebody leaves, or no longer needs access:

1. **Panel users:** if they are one, remove them on that page. This revokes the certificates they could sign in to the panel with.
2. **Accounts:** if they signed in with an identity provider, block their account; every account, if they have several. This
   revokes all certificates it obtained and prevents new ones.
3. **Invitations:** delete the ones for them that haven't been redeemed.
4. **Certificates:** search for their name and e-mail address, and revoke what is left. Certificates from an invitation without
   signing in don't belong to any account, so only this step finds them. Think of their devices and services too.

Services that accept the certificates have to check the CRL (see [CRL](#crl) for its address) and refresh it regularly. Otherwise
a revoked certificate still works there.

### Automatic offboarding

Whatever disables accounts in your organization can call TinyPKI's API as well. Invite the script with a blueprint for
operators, whose access is enough for this, and convert its certificate:
```
openssl pkcs12 -in bundle.p12 -noenc -out offboarding.pem
```
This blocks the accounts with exactly this username at the provider; the search itself also finds parts of names:
```
TINYPKI=https://pki-admin.example.lan:14443    # the panel's address
PROVIDER=GitHub
USERNAME=janusz

curl -fsS --cert offboarding.pem --cacert root_ca.crt -G "$TINYPKI/api/accounts" --data-urlencode "search=$USERNAME" |
  jq -r --arg p "$PROVIDER" --arg u "$USERNAME" '.accounts[] | select(.provider_name == $p and .username == $u) | .id' |
  while read -r id; do
    curl -fsS --cert offboarding.pem --cacert root_ca.crt -X POST "$TINYPKI/api/accounts/$id/block"
  done
```
Certificates that don't belong to an account can be found with
`GET /api/x509/certs?search=` and revoked with `POST /api/x509/revoke`; all endpoints are described at `/public/docs`.
An operator can't touch panel users, so remove those by hand. The script's own certificate expires as well: replace it in time.

### Access reviews

Offboarding gets forgotten sometimes, so compare who has access with who should have it regularly, e.g. every quarter:

* the pages "Panel users", "Accounts" and "Certificates": does everybody there still need it?
* the identity providers and the conditions of blueprints: do they still let in the right collaborators?

This lists the accounts with valid certificates, to be compared with the list of your collaborators, by hand or by a script (100 per
page; add `?page_no=2` and so on):
```
curl -fsS --cert offboarding.pem --cacert root_ca.crt "$TINYPKI/api/accounts" |
  jq -r '.accounts[] | select(.valid_certificates != []) | [.id, .provider_name, .username, .email] | @tsv'
```
A short validity of certificates is a review of its own: whoever has to sign in again every 30 days gets no new certificate
once they no longer meet the blueprint's conditions.

## Using an existing JWK provisioner instead

If Step CA doesn't have remote provisioner management enabled, register an existing JWK provisioner instead:
```
docker compose run --rm bootstrap python3 -m app.cli bootstrap --provisioner my-provisioner --provisioner-password-file /path/to/password
```
TinyPKI then uses that provisioner as-is: configure its template and maximum duration in Step CA yourself. If no other
provisioner is allowed for signing in to the panel yet, this one is.

JWK provisioners that TinyPKI uses, here or in the panel, need an EC key (P-256, which is Step CA's default, P-384 or
P-521), an RSA key of at least 2048 bits, or an Ed25519 key. Others are refused.

## Checking the setup

`doctor` checks TinyPKI's database and schema, the connection to Step CA and the pinned root, the access to Step
CA's database (and whether the role has more rights than needed), the bootstrap state and stored provisioners
(including whether they can be decrypted with the current master secret), the CRL's Issuing Distribution Point, the
index and the administrators, and says what to fix:
```
docker compose exec webapp python -m app.cli doctor
```
With `--deep` it also authenticates to Step CA's admin API as TinyPKI (issuing a short-lived certificate).

## Updating

Versions 4.x can be updated to newer versions 4.x. There is no way to update from versions 1 to 3: install version 4 anew.
With the database of such a version, `webapp` doesn't start, and says `Can't locate revision identified by ...` in its log.

1. [Make a backup](#backup-and-restore). There is no way back to an older version other than restoring one.
2. Read what the [new version](https://github.com/tinypki/tinypki/releases) changes.
3. Replace `compose.yml` with the one of the new version, and set `TINYPKI_VERSION` in `.env` to the same version. `.env` and
   `compose.override.yml` stay otherwise as they are.
4. Run
   ```
   docker compose pull
   docker compose up -d
   ```
   The database is updated on start. `docker compose exec webapp python -m app.cli doctor` checks the result.

In the [attach mode](attach.md) it's the same with `compose.attach.yml`, and with [its own backup](attach.md#backups).

The project is still young. Within version 4, these are meant to keep working: the settings in `.env`, the data, the backups, the
addresses in certificates and the headers that [services](services.md) get (with one exception, [below](#from-40-to-41)). The panel's API and the inside of `compose.yml`, such as
the names of services and networks, may change with every version.

### From 4.0 to 4.1

Since version 4.1, only the alternative names of a certificate say whose it is. The common name used to count too, so a username or a
full name could pass for somebody's e-mail address. If you don't use common names, nothing changes. Otherwise:

* Panel users, collaborators of services and conditions of access groups that are given by the common name don't match any more. Name the
  e-mail address or the DNS name in the certificate instead. **Do so before the update for your own certificate**: an administrator whose
  identity is only their common name can't sign in afterwards. If nobody can, make a new invitation with
  `docker compose exec webapp python -m app.cli admin-link <name>`.
* `Remote-User` is the first e-mail address, or else the first DNS name. Services that sign users in with it may take somebody with
  another common name for a new user: rename the accounts there first.
* Blueprints for self-service that have only a common name give no certificates until you add an alternative name, and invitations with
  only a common name can't be redeemed.

`doctor` lists the names, blueprints and invitations that this concerns.

## Backup and restore

```
mkdir -p backups
docker compose run --rm backup
```
writes `backups/tinypki-<time>.tar` with dumps of both databases and the `secrets` and `step` volumes. It contains
every secret of the installation (including Step CA's keys and password): store it accordingly. Create the
`backups` directory yourself, so that the files belong to your user.

To restore, on a new host or after discarding the current installation (`docker compose down -v`, irreversible):
```
docker compose run --rm restore tinypki-<time>.tar
docker compose up -d
```
`restore` refuses to run unless the `secrets`, `step` and `pgdata` volumes are empty.

> [!IMPORTANT]
> * Keep `.env`, `compose.yml`, and `compose.override.yml` and `dns-credentials.env` if you have them, as well: they aren't in the
>   backup, and the addresses have to stay the same.
> * Whatever happened after the backup is lost, **also revocations**: certificates revoked since then work again. Revoke them once
>   more, and make backups regularly, for example every night with `cron`.

Certificates of the portal and the services aren't in the backup either; TinyPKI and Caddy obtain new ones on start.

## CA certificates

The page "CA certificates" (and `/api/x509/authorities`) shows Step CA's root and intermediate certificates, and downloads each
as PEM or DER. Operators see it too. Everybody else gets them, as PEM, from `https://TINYPKI_HOSTNAME:8443/public/api/roots.pem` and
`/public/api/intermediates.pem`.

In the bundle both are valid for 10 years from the first start, and nothing renews them. No certificate works longer than they do.

## Configuring Step CA

The "Step CA" section of the panel (and `/api/step-ca`) covers Step CA's remote provisioner management:

* **Provisioners** - all provisioners of Step CA. JWK and ACME ones can be created, changed and deleted: validity and
  renewal of certificates, X.509 and SSH templates, keys, ACME challenges, device attestation and directory metadata,
  webhooks. Provisioners of other types are only listed. "In use" marks the ones whose key TinyPKI holds, to issue
  and revoke certificates.
* **Name policy** - which names Step CA may issue certificates for, through any provisioner.
* **CA administrators** - who may configure Step CA with Step CLI. They have nothing to do with the panel's
  administrators.

TinyPKI does this as its Step CA admin `tinypki-admin`, so it needs the managed bootstrap. As that admin isn't a super
admin, changes of CA administrators ask for the name, provisioner and password of one (`step`, `admin`, and the password
from the `secrets` volume, see below). They are used for that request only and never stored. A name can't become a CA
administrator's while unexpired certificates with it exist from the same provisioner, even revoked ones: Step CA would
accept them, because it doesn't check whether an administrator's certificate is revoked.

Any administrator of the panel can change all of this. Every change is logged by `webapp`, with the identity of whoever
made it.

TinyPKI protects its own access: it obtains a new Step CA admin certificate after each change of the name policy or of
its provisioner `tinypki`, and reverts the change if that fails. The provisioner's key and name can't be changed, and
it can't have webhooks. Running bootstrap again resets the provisioner's certificate template and validity. The key of a
provisioner used by a Step CA super admin can only be changed with Step CLI.

> [!WARNING]
> Don't delete the name policy with Step CLI (`step ca policy authority remove`). With PostgreSQL, Step CA 0.31.0
> leaves an entry behind that it can't read, and **doesn't start any more**. The panel stores an empty policy instead.
> If it has happened already, delete the entry:
> ```
> docker compose exec db psql -U postgres stepca -c "DELETE FROM authority_policies WHERE nvalue IS NULL"
> ```
> Also avoid `step ca admin update`: until its next restart, Step CA then miscounts its super admins and may refuse to
> remove any of them, or let you remove the last one. The panel removes and adds the admin instead.

### ACME for servers

Servers can obtain and renew certificates by themselves, with any ACME client (certbot, Caddy, Traefik, cert-manager...):

1. Create a provisioner of the type ACME under "Provisioners", for example `servers`. Its page shows the address of its
   directory: `https://TINYPKI_ADMIN_HOSTNAME:TINYPKI_ADMIN_PORT/acme/servers/directory`.
2. Make the client trust your root certificate, from `https://TINYPKI_HOSTNAME:8443/public/api/roots.pem`. For example:
   ```
   REQUESTS_CA_BUNDLE=roots.pem certbot certonly --standalone -d app.example.lan \
     --server https://pki-admin.example.lan:14443/acme/servers/directory
   ```

Certificates are valid for 24 hours unless you change it, so the client has to renew them automatically.

ACME is available at the panel's address, so servers have to be able to reach that one (see
[Panel and extranet](#panel-and-extranet)); on the extranet it isn't. Nobody needs a client certificate for it. Nothing is open until
you create a provisioner.

Between Caddy and Step CA there is a small service, `acme`, the same program as [the DMZ](#the-dmz). It knows the resources of
an ACME server and refuses everything else, so the rest of Step CA's API stays unreachable from outside. It checks the form of
requests and answers, but not signatures and names: those are up to Step CA.

* Step CA has to reach the server to check that it controls the name: on port 80 for `http-01`, or 443 for `tls-alpn-01`. It
  resolves names with the DNS of the host that runs Docker; that host's `/etc/hosts` doesn't count. With `dns-01` it only
  needs the DNS record.
* Other machines can't use it while the panel's hostname ends with `.localhost`.

> [!WARNING]
> ACME asks for no password: **everybody who can reach the panel's address** can get a certificate for each name or IP address they
> control, without an invitation, and make Step CA connect to it. If that address can be reached from the Internet, that
> means everybody's own domains. Limit it with the "Name policy" to your own domains (it applies to all provisioners), or
> with a firewall. By default these certificates are for clients too, so services that accept any client certificate of your CA
> would accept them; choose only "server" in the provisioner's certificate template. They never give access to the panel.

### Keys and validity

Keys of new JWK provisioners are P-384 unless another algorithm is chosen: RSA (2048, 3072 or 4096 bits), P-256, P-521 or
Ed25519. "Change key" replaces the key of an existing one, also with another algorithm. The key only signs requests for
certificates; the algorithm of the certificates' own keys is set in blueprints.

The shortest, default and longest validity are given in minutes, hours, days or years (365 days). Step CA only knows
hours, minutes and seconds, so TinyPKI converts them. Empty ones are inherited: 5 minutes, 24 hours and 24 hours for X.509
certificates, unless `ca.json` says otherwise. TinyPKI refuses combinations that contradict each other or these inherited
values, such as a default of 48 hours without a longest validity: Step CA would accept it and then fail to issue
certificates. TinyPKI can't read `ca.json`; if yours has other limits, set all three.

### Certificate templates

Except for `tinypki`, provisioners use Step CA's default X.509 template, whose certificates don't say where the CRL is.
The simple view of a provisioner's template sets:

- whether certificates are for servers, clients or both. What TinyPKI itself needs, such as clients for `tinypki`,
  can't be turned off;
- an organization, organizational unit and country for every certificate. If any of them is set, only the Common Name is
  taken from the CSR's subject, and everything else in it is ignored;
- the address of the CRL.

It applies to new certificates; renewed ones keep what they had. The advanced view edits the template itself, starting
with the current one.

TinyPKI offers the simple view as long as the template is exactly one that it would write itself. Once it has been
edited, in the advanced view or with any other tool, only the advanced view is left; clearing the template returns to Step
CA's default one. Settings changed elsewhere after the page was opened are never overwritten.

### What isn't available

* External Account Binding keys, and name policies of single provisioners or ACME accounts: open source Step CA answers
  "not implemented" (they are part of Smallstep's commercial offer). ACME provisioners can require External Account
  Binding, but then no new account can be registered.
* Settings in `ca.json` (default validity, CRL, database, SSH CA keys): Step CA doesn't offer them remotely.

**Read more:** [Configuring step-ca Provisioners](https://smallstep.com/docs/step-ca/provisioners/),
[certificate templates](https://smallstep.com/docs/step-ca/templates/),
[webhooks](https://smallstep.com/docs/step-ca/webhooks/), [policies](https://smallstep.com/docs/step-ca/policies/).

### Step CLI

To act as the super admin with Step CLI, obtain a certificate for `step` from the `admin` provisioner
and keep it out of the browser. Its password is in the `secrets` volume:
```
docker compose run --rm --no-deps bootstrap cat /run/secrets/bootstrap/stepca_password > stepca_password
step ca certificate step step.crt step.key --provisioner admin --password-file stepca_password --not-after 1h
```
