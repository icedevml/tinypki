# Tutorial: TinyPKI on the Internet, with a wildcard certificate

This is the recommended way to install TinyPKI: from scratch, with a certificate authority of its own for client certificates, and a
public wildcard certificate from Let's Encrypt for its addresses. Why this one:

* **Collaborators only install their client certificate**, which an ordinary user of a computer can usually do without an administrator.
  They don't have to trust your private CA: the portal and the services identify themselves with a publicly trusted certificate, so
  browsers show no warnings. A private CA in the list of trusted ones is a lot to ask, especially on somebody's own device.
* **New services need no further setup of DNS or certificates.** One DNS record and one wildcard name cover them all: publish a service in
  the panel, and it's available in a few seconds.
* **The names of your services stay private.** Every public certificate ends up in the public logs of Certificate Transparency, where
  anybody can look for `grafana.example.com`. With a wildcard certificate, they only see `*.gw.example.com`.

The price is an API key for your DNS, which TinyPKI keeps away from everything that faces the Internet.
[Certificates of TinyPKI's addresses](setup-guide.md#certificates-of-tinypkis-addresses) compares it with the other ways.

## The domain

You need **a public domain of your own**. The tutorial assumes that you have `example.com`, with its DNS at OVH; for others, see
[Other DNS providers](#other-dns-providers).

Set a part of it aside for TinyPKI. Here it's `gw.example.com`: everything under it, `*.gw.example.com`, is only for TinyPKI and the services that
it publishes. You can go on using `example.com` itself and all its other subdomains, such as `www.example.com`, for ordinary public
websites, on any server. They have nothing to do with TinyPKI, and the key of the wildcard certificate is good for none of them.

At the end you'll have:

| Address | |
|---|---|
| `https://pki.gw.example.com:8443/access` | the portal, where collaborators get their certificates |
| `https://<service>.gw.example.com` | your internal websites, only for collaborators with a certificate |
| `https://admin.tinypki.localhost:14443` | the panel, only through an SSH tunnel or a VPN |

## 1. What you need

* A Linux server with [Docker Engine](https://docs.docker.com/engine/install/) 26 and Docker Compose 2.26, or later.
* Ports 443, 8443 and 80 open to it from the Internet. If it's behind a router, forward them. Port 80 isn't needed for the wildcard
  certificate, but for the [CRL](setup-guide.md#crl).
* The public domain from above, whose DNS provider has an API.

## 2. DNS records

Add one record to the zone `example.com`, with the public address of your server:

| Name | Type | Value |
|---|---|---|
| `*.gw` | `A` | `203.0.113.10` |

It covers the portal and every service that you'll ever publish. At OVH, it's under Web Cloud → Domain names → `example.com` → DNS zone
→ Add an entry. (For IPv6, see [IPv6](setup-guide.md#ipv6) before you add an `AAAA` record.)

If the domain has `CAA` records, one of them has to allow Let's Encrypt to issue wildcard certificates:
`0 issuewild "letsencrypt.org"`.

## 3. Access to the DNS API (OVH)

To prove that the domain is yours, TinyPKI adds a `TXT` record to it for a moment, now and with every renewal. It needs an API key for that.

1. Open this address, with your domain instead of `example.com` in all three places, and sign in. For an account at OVH Canada, the
   host is `ca.api.ovh.com` and the path `/createToken/`.
   ```
   https://auth.eu.ovhcloud.com/api/createToken?POST=/domain/zone/example.com/record&POST=/domain/zone/example.com/refresh&DELETE=/domain/zone/example.com/record/*
   ```
2. The form should list exactly these rights; add them if it doesn't:

   | Method | Path |
   |---|---|
   | `POST` | `/domain/zone/example.com/record` |
   | `POST` | `/domain/zone/example.com/refresh` |
   | `DELETE` | `/domain/zone/example.com/record/*` |
3. Choose **unlimited** validity: otherwise the renewal fails once the key has expired. If your server has a fixed address, allow only
   that one.
4. Keep the three values that it shows for the next step.

> [!NOTE]
> OVH can't limit a key to one name in a zone, so whoever has it can change all records of `example.com`. If that's too much, see
> [A zone only for the challenge](#a-zone-only-for-the-challenge).

## 4. Configuration

On the server:
```
mkdir tinypki && cd tinypki
curl -O https://raw.githubusercontent.com/tinypki/tinypki/v4.1.0/compose.yml
install -m 600 /dev/null dns-credentials.env
```

Put the API key into `dns-credentials.env`, without quotes:
```
OVH_ENDPOINT=ovh-eu
OVH_APPLICATION_KEY=...
OVH_APPLICATION_SECRET=...
OVH_CONSUMER_KEY=...
```

And this into a new file `.env`:
```
TINYPKI_VERSION=4.1.0
TINYPKI_CA_NAME=Example Ltd
TINYPKI_HOSTNAME=pki.gw.example.com

COMPOSE_PROFILES=dns-01
TINYPKI_PUBLIC_ACME=https://acme-staging-v02.api.letsencrypt.org/directory
TINYPKI_PUBLIC_ACME_CHALLENGE=dns-01
TINYPKI_WILDCARD_DOMAIN=gw.example.com
TINYPKI_DNS_PROVIDER=ovh
```

* `TINYPKI_CA_NAME` is shown in certificates and **can't be changed later**. The hostname is a part of every certificate too, so
  choose it now.
* The portal and the services have to be directly under `TINYPKI_WILDCARD_DOMAIN`: `wiki.gw.example.com`, but not `wiki.it.gw.example.com`.
* `TINYPKI_PUBLIC_ACME` is Let's Encrypt's test environment for now. The real one issues only 5 certificates a week for the same
  name, and TinyPKI takes two: one for the portal and one for the services.

## 5. Start

```
docker compose up -d
docker compose logs -f wildcard
```

After a minute or two, the log should say twice that the server responded with a certificate. If there is an error instead, fix it and run
`docker compose up -d --force-recreate wildcard`; see also [If it doesn't work](#if-it-doesnt-work).

Then switch to real certificates: in `.env`, set
```
TINYPKI_PUBLIC_ACME=letsencrypt
```
and run `docker compose up -d` again. Once the log shows two new certificates, `https://pki.gw.example.com:8443/access` opens without a
warning. From now on, they are renewed automatically.

## 6. Your administrator certificate

On its first start, TinyPKI has set up its certificate authority and an invitation for you:
```
docker compose logs bootstrap
```

1. Open the link from the log, enter the code, and save the `.p12` file and the password that the page shows.
2. Import the file as a client certificate: into the system for Chrome, Edge and Safari, or into Firefox itself (Settings → Certificates → Your
   Certificates).
3. The panel's own certificate is from your new CA, so your browser has to trust it. Download
   `https://pki.gw.example.com:8443/public/api/roots.pem`, compare its fingerprint with the one in the log, and import it as a
   trusted authority. Only administrators need this:
   ```
   openssl x509 -in roots.pem -noout -fingerprint -sha256
   ```
4. The panel can't be reached from the Internet. Open an SSH tunnel from your computer to the server, and keep it open:
   ```
   ssh -L 14443:127.0.0.1:14443 <server>
   ```
5. Open `https://admin.tinypki.localhost:14443` and choose your certificate. If the browser doesn't ask for it, restart it.

If you have a VPN to the server, the panel can listen there instead, which is more convenient for several administrators: see [Panel and extranet](setup-guide.md#panel-and-extranet).

## 7. The first service and the first collaborator

In the panel:

1. **Blueprints** → create `employees`, with the subject "E-mail" and no access to the panel. The existing one, `admin`, makes everybody an
   administrator.
2. **Access groups** → create `staff`, with the condition "Blueprint" and the value `employees`.
3. **Services** → "Publish service": the hostname `wiki.gw.example.com`, the address at which the server reaches it, e.g.
   `http://10.0.0.5:3000`, and the group `staff`. DNS and the certificate are there already.
4. **Invitations** → invite somebody with the blueprint `employees`, and send them the link and the code.

They import their certificate as you did, without the root certificate, and open `https://wiki.gw.example.com`. Without a certificate,
the connection just fails.

Instead of an invitation, collaborators can also sign in with an account at GitHub, Google or your own identity provider (OpenID Connect or
OAuth 2.0). That's optional and off by default: see [Identity providers](setup-guide.md#identity-providers).

> [!IMPORTANT]
> The service must be reachable **only** through TinyPKI, and needs a few settings of its own. Read
> [Before you publish a service](services.md#before-you-publish-a-service).

## 8. Before you rely on it

* **Make a backup**, and repeat it regularly. It contains all keys, so store it safely, together with `compose.yml`, `.env` and
  `dns-credentials.env`, which aren't in it:
  ```
  mkdir -p backups
  docker compose run --rm backup
  ```
* **Check the setup** with `docker compose exec webapp python -m app.cli doctor`.
* **Invite a second administrator**, or note how to [regain access](setup-guide.md#panel-users): certificates expire, and nobody reminds you.
* Read [Updating](setup-guide.md#updating) before you change `TINYPKI_VERSION`, and the [Security Guide](security-guidelines.md).

## Other DNS providers

Only two things change: `TINYPKI_DNS_PROVIDER` in `.env`, and the variables in `dns-credentials.env`. TinyPKI uses
[lego](https://go-acme.github.io/lego/dns/), which supports more than a hundred providers; its page for yours has the code, the variables and
the permissions that the key needs. For example:

| Provider | `TINYPKI_DNS_PROVIDER` | `dns-credentials.env` | Where to get it |
|---|---|---|---|
| Cloudflare | `cloudflare` | `CF_DNS_API_TOKEN` | an API token with the permissions Zone / DNS / Edit and Zone / Zone / Read, only for this zone. Leave the record `*.gw` at "DNS only": Cloudflare's proxy would break mTLS |
| Hetzner | `hetzner` | `HETZNER_API_TOKEN` | an API token with read and write access, of the project in the Hetzner Console that has the zone |
| Amazon Route 53 | `route53` | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION`, `AWS_HOSTED_ZONE_ID` | an IAM user with the policy from [lego's page](https://go-acme.github.io/lego/dns/route53/), limited to the zone |
| Gandi | `gandiv5` | `GANDIV5_PERSONAL_ACCESS_TOKEN` | a personal access token that may manage the domain's records |
| DigitalOcean | `digitalocean` | `DO_AUTH_TOKEN` | a personal access token that may manage domains |

The key must not expire, or you have to replace it in time: the certificates are renewed about every two months. After changing
`dns-credentials.env`, run `docker compose up -d --force-recreate wildcard`.

### A zone only for the challenge

If your provider has no API, or its keys allow too much, let another zone answer for the challenge. Take a domain that is used for nothing
else, for example `example-acme.net`, at any provider from lego's list, and add one record to `example.com` by hand:

| Name | Type | Value |
|---|---|---|
| `_acme-challenge.gw` | `CNAME` | `gw.example-acme.net.` |

Then use the provider and the key of `example-acme.net`. lego follows the record, and nobody with this key can change `example.com`.

## If it doesn't work

| | |
|---|---|
| `docker compose up` says that `dns-credentials.env` doesn't exist | create it next to `compose.yml`, see [Configuration](#4-configuration) |
| The log of `wildcard` says that the API refused the request (OVH: e.g. `This call has not been granted` or `This application key is invalid`) | the key is mistyped, lacks one of the rights, is for another zone, has expired, or doesn't allow the server's address |
| It waits for the propagation of the record and gives up | the provider's DNS servers are slow. Allow more time in `dns-credentials.env`, e.g. `OVH_PROPAGATION_TIMEOUT=300`; other providers have a variable like it |
| The browser still warns about the portal | it has the test certificate: did you set `TINYPKI_PUBLIC_ACME=letsencrypt` and run `docker compose up -d`? |
| The portal doesn't open at all | `docker compose logs caddy-portal` says what it's waiting for. Otherwise check the `A` record, the firewall and port 8443 |
| A published service doesn't open | "Not published" in the panel says why, or `docker compose logs gateway` |

TinyPKI tries again by itself 15 minutes after an error.
