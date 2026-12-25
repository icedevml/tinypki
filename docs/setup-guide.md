# Setup Guide

## Prerequisites

1. Install [Docker Engine](https://docs.docker.com/engine/install/)
2. Optionally, install [Step CLI](https://github.com/smallstep/cli/releases) for advanced Step CA configuration

## Configuration

The whole bundle is a single `compose.yml`. Its settings are in `.env` next to it; two of them matter from the start:
```
TINYPKI_HOSTNAME=pki.example.lan
TINYPKI_CA_NAME=Example Ltd
```
The address where people get certificates, the CRL distribution point and Step CA's CRL Issuing Distribution Point follow
from the hostname. The panel has [an address of its own](#panel-and-extranet). The rest is optional:

| Variable | Default | |
|---|---|---|
| `TINYPKI_HOSTNAME` | `tinypki.localhost` | see [Hostname](#hostname) |
| `TINYPKI_ADMIN_HOSTNAME`, `TINYPKI_ADMIN_BIND`, `TINYPKI_ADMIN_PORT` | `admin.tinypki.localhost`, `127.0.0.1`, `8443` | see [Panel and extranet](#panel-and-extranet) |
| `TINYPKI_CA_NAME` | `TinyPKI` | see [Name of the CA](#name-of-the-ca) |
| `TINYPKI_HTTPS_PORT`, `TINYPKI_HTTP_PORT` | `443`, `80` | see [Ports](#ports) |
| `TINYPKI_PUBLIC_ACME`, `TINYPKI_PUBLIC_ACME_EMAIL` | | see [Certificates of TinyPKI's addresses](#certificates-of-tinypkis-addresses) |
| `TINYPKI_LANDING_URL` | | see [Certificates without access to the panel](#certificates-without-access-to-the-panel) |
| `TINYPKI_SMTP_...`, `TINYPKI_TWILIO_...` | | see [Verifying invited people](#verifying-invited-people) |
| `TINYPKI_DISABLE_...`, `TINYPKI_REQUIRE_CODE` | | turn off features you don't use, or always require a one-time code: see [Feature switches](feature-switches.md) |

### Panel and extranet

TinyPKI has two addresses, each with a reverse proxy of its own (both are Caddy):

| | Extranet | Panel |
|---|---|---|
| Address | `https://TINYPKI_HOSTNAME:TINYPKI_HTTPS_PORT` | `https://TINYPKI_ADMIN_HOSTNAME:TINYPKI_ADMIN_PORT` |
| For | everybody who gets a certificate or uses a service; it can face the Internet | administrators and operators, and servers that use ACME |
| Offers | the page `/access`, where invitations are redeemed, the list of a person's services, the CRL and the root certificates, and [published services](services.md) | the panel, the API and its documentation, [ACME](#acme-for-servers) |
| Without a client certificate | everything except the services | only a page that says so, and ACME |
| Service in `compose.yml` | `gateway` | `caddy-admin` |

The panel listens on `127.0.0.1` by default, so only the machine that runs TinyPKI can reach it. To open it from elsewhere,
either

* use an SSH tunnel, with the same port at both ends: `ssh -L 8443:127.0.0.1:8443 <server>`. The default hostname,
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

What the separation protects from: the extranet's reverse proxy is the part that strangers talk to, and its configuration
changes when services are published. It has a token of its own, with which `webapp` refuses everything that isn't a part of
the extranet, even with an administrator's certificate. It has no connection to Step CA and the database, and can't read
the panel's key. Its pages contain no code of the panel.

What it doesn't: people redeem invitations at the same `webapp` that holds the key of TinyPKI's provisioner. An error there
would still be serious, so keep TinyPKI up to date.

### Name of the CA

`TINYPKI_CA_NAME` becomes a part of the CA's certificates: `Example Ltd Root CA` and `Example Ltd Intermediate CA`. It is
used only when the CA is created, on the first start. Afterwards it can't be changed without replacing the CA and every
certificate; `ca` then logs a warning if the variable has another value.

### Ports

The extranet uses the ports `443` and `80`, the panel `8443`. Choose `TINYPKI_HTTP_PORT` before issuing certificates: the
CRL's address, with its port, is a part of every one of them.

### Hostname

* `tinypki.localhost`, or any other name ending with `.localhost`, is for trying TinyPKI out on a single machine.
  Browsers resolve these names to the machine they run on, without DNS or `/etc/hosts`, so other machines can't reach
  TinyPKI under them.
* For any other name, set up DNS (or `/etc/hosts`) so that it points to TinyPKI.

Choose the hostname before issuing certificates: the CRL's URL is a part of every certificate. After changing it, run
bootstrap by hand (see below), so that new certificates get the new URL.

> [!NOTE]
> The default used to be `tinypki.home`. To keep it in an existing installation, set `TINYPKI_HOSTNAME=tinypki.home`.

### Certificates of TinyPKI's addresses

By default, TinyPKI issues these certificates itself, with your CA, and renews them 30 days before they expire. People see a
warning until they trust your root. If the extranet can be reached from the Internet, a public CA can issue its certificate
instead:
```
TINYPKI_PUBLIC_ACME=letsencrypt
TINYPKI_PUBLIC_ACME_EMAIL=pki@example.com
```
`TINYPKI_PUBLIC_ACME` can also be the `https://` address of another CA's ACME directory. The e-mail address is optional.
The panel's certificate is always from your CA, whose root administrators need to have anyway.

* The hostname has to be in public DNS, and port 80 or 443 of that address has to lead to `gateway`: public CAs connect to
  these two ports only.
* Names in certificates of public CAs are published in Certificate Transparency logs, so everybody can learn your
  hostname.
* There is no fallback. If the public CA refuses, the extranet has no certificate and can't be opened; the reason is in
  `docker compose logs gateway`. Remove the variable to return to your own CA.
* Only certificates of the extranet and of [published services](services.md) change. The ones TinyPKI issues, and what Caddy accepts for signing in, are still from your
  CA. Names ending with `.localhost` can't have a public certificate.

### Services

The extranet's reverse proxy can also publish other internal websites, for people whose certificate gives them access: see
[Services behind the reverse proxy](services.md).

### Plain HTTP

The CRL is served over plain HTTP at `http://TINYPKI_HOSTNAME:TINYPKI_HTTP_PORT/public/api/crl`; every other HTTP
request is redirected to HTTPS.

TinyPKI always sends `Strict-Transport-Security`: after their first visit, browsers use HTTPS for this hostname only
and don't offer to ignore certificate errors. With the standard ports that changes nothing. With other ports (like
`9080` and `9443`) a browser no longer opens `http://TINYPKI_HOSTNAME:9080/...`, not even the CRL; clients
that check revocation aren't browsers and aren't affected. Don't serve anything else over plain HTTP under the same
hostname.

Redeeming invitations (`/public/api/redeem/*`) is limited to 30 requests per minute and client address; change it
with `TINYPKI_REDEEM_RATE_LIMIT` in the `webapp` service's environment (`0` turns it off).

To build the images from this repository instead of pulling them:
```
docker compose -f compose.yml -f compose.build.yml up -d --build
```

### Secrets

On every start the one-off `secrets` service generates the secrets that don't exist yet into the `secrets` volume,
one directory per service, each readable only by the user that service runs as; existing secrets are never
replaced. TinyPKI itself needs a single master secret, from which it derives its at-rest encryption,
redeem code and proxy keys. The PostgreSQL roles are separate: `stepca` owns Step CA's database, `tinypki` owns
TinyPKI's database and may only read the three Step CA tables it indexes.

> [!CAUTION]
> Back up the `secrets` volume together with the `pgdata` and `step` volumes. Losing the master secret makes
> the provisioner keys stored in TinyPKI unreadable.

The `webapp` runs as an unprivileged user (uid 10001), which owns its secrets. The `secrets` service, running as
root, also hands over secrets that were created by earlier versions.

To run TinyPKI outside of the bundle, see the variables documented in `webapp/app/config.py`
(`TINYPKI_SECRET`, `TINYPKI_DATABASE_URL`, `STEPCA_URL`, `STEPCA_DATABASE_URL`, ...); every variable may also be
read from a file with the `_FILE` suffix.

## Bootstrap

TinyPKI prepares Step CA and itself on the first start, in the one-off `bootstrap` service. Apart from Step CA
itself, it is the only service that can read Step CA's admin password; the `webapp` never sees it.
The password of Step CA's first JWK provisioner (`admin`, whose super admin is `step`) is used once to:

1. replace the key of `admin`, which Step CA always creates on the curve P-256, with a P-384 one encrypted with the same
   password. This happens only in the first bootstrap of the bundle, whose Step CA is new; an existing Step CA
   (`compose.attach.yml`) keeps its keys. Set `TINYPKI_BOOTSTRAP_ROTATE_ADMIN_KEY: "false"` in `compose.yml` to skip it;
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

Bootstrap is idempotent. To run it again by hand (e.g. after changing `TINYPKI_PUBLIC_URL`):
```
docker compose run --rm bootstrap python3 -m app.cli bootstrap
```

### Certificate template

Certificates issued through the `tinypki` provisioner take their subject from the CSR (it may be empty, e.g. for
invitations in "simple DNS" mode) and their SANs from the invitation. TinyPKI only accepts a CSR whose subject is
exactly the invitation's Common Name, or empty if it has none: whoever redeems an invitation can't add an
organization or anything else. They also carry `TINYPKI_CRL_URL` as the
CRL distribution point, but only if Step CA's CRL names the same URL as its Issuing Distribution Point
(`STEPCA_CRL_IDP_URL`; both are set from the same hostname in the bundle). Otherwise bootstrap prints a
warning and leaves the distribution point out, because relying parties reject a CRL whose distribution point
doesn't match.

## Onboarding the first administrator

1. Open the setup link from the logs, enter the code and obtain the administrator certificate.
2. Download `https://tinypki.localhost/public/api/roots.pem`, check its fingerprint against the logs and import it
   as a trusted root CA in your system/browser.
3. Import the administrator certificate as a client certificate in your system/browser.
4. Visit the panel, `https://admin.tinypki.localhost:8443`, and select your client certificate. It's reachable only from the
   machine that runs TinyPKI until you change that: see [Panel and extranet](#panel-and-extranet).

> [!TIP]
> Browsers remember that no certificate was chosen before. If yours doesn't ask for the new one, restart it (close all
> windows) or try a private (incognito) window.

## Panel users

Panel users are managed on the "Panel users" page (and `/api/admins`). There are two roles:

* **Administrators** can do everything, including Step CA's configuration.
* **Operators** do the everyday work. They see all certificates, invitations and accounts, invite people with the blueprints
  marked "Operators can invite people with it" (new blueprints aren't), and revoke certificates and block accounts. They
  can't revoke certificates of panel users, invite new ones, or see and change any configuration.

The API enforces this; the panel only hides what an operator can't use. A role can be changed on the same page and applies at
once, also to certificates issued before. A client certificate signs in to the panel and the API when:

* its Common Name, a DNS SAN or an e-mail SAN equals a panel user's identity,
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
it: the invitation's identity (the Common Name, or else the first DNS or e-mail SAN) can sign in. Everyone invited with any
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

When upgrading from a version without this setting, `tinypki` and the provisioner that bootstrap registered stay allowed.
Administrators with certificates from other provisioners need new ones, or that provisioner has to be allowed.

Before blueprints had this setting, it was chosen for each invitation. The upgrade leaves existing blueprints (also the
one named `default`) for regular users and adds the blueprint `admin` for administrators. Administrators and invitations
stay as they are. In the API, `grants_role` of blueprints replaces `grants_admin`, and `not_after_days` and
`invitation_validity_days` became `not_after` and `invitation_validity`, with a unit: `12h`, `90d`, `1y`. Requests with
the old fields are refused.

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

## Verifying invited people

By default, whoever has the invitation code gets the certificate. An invitation can require more, in any combination:

* **a code sent by e-mail** to an address you enter,
* **a code sent by SMS** to a number you enter,
* **signing in** with an [identity provider](#identity-providers), with any account, or only with the one that has a given
  username or e-mail address.

The recipient sees only a part of the address or number. Codes have 6 digits, work for 10 minutes and allow 5 attempts; one
can be sent per minute, and 10 per day, to one address. An invitation can't be used any more after 5 wrong codes altogether,
whichever codes they were entered for and from whichever browser: it's shown as failed, and you create a new one. What has been confirmed counts only in the browser that did it, for 30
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

People can prove who they are with an account elsewhere: at any OpenID Connect provider (Google, Microsoft Entra ID,
Keycloak, Authentik, ...), or at a service that only has OAuth 2.0, such as GitHub. Add it on the "Identity providers" page.
The form is filled in for the best known ones; you need to:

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
| GitHub asks people for | their e-mail addresses and read access to all their organizations, teams and projects (the scope `read:org`; GitHub has no narrower one) | their e-mail addresses, and in general terms to "act on your behalf", although the app can only read what is below |

A GitHub App needs no webhook, and these permissions, all read-only: "Members" of the organization and "Email addresses" of
the account. Use the redirect URI as its callback URL, generate a client secret, and install the app in the organization.

For a condition on the organization, use `groups` and its name as in `https://github.com/<name>`. If it's missing from
`groups` of an OAuth app, the organization hasn't approved the app: an owner can do so in the organization's settings, under
Third-party Access.

### Certificates without an invitation

A blueprint that is "Available without an invitation" gives certificates to people who sign in at
`https://TINYPKI_HOSTNAME/access` with the provider chosen there:

* **Conditions** limit who gets one: an attribute has to be one of the given values (for lists such as `groups`, any element),
  or the e-mail address has to be in one of the given domains. All conditions have to be met.

  > [!CAUTION]
  > Without conditions, *everybody* with an account at the provider gets a certificate. That's fine for your own Keycloak;
  > for GitHub or Google it's the whole world.
* **Names** in the certificate come from the account: `{username}`, `{email}`, `{name}` or `{id}`, also inside a longer name such
  as `dns:{username}.example.com`. E-mail addresses are confirmed with a code unless the provider vouches for them.
* A name can't be used if it's reserved, a panel user's, or in a valid certificate or a pending invitation of somebody else.
* An account can have 3 valid certificates of the blueprint by default.

Such a blueprint can't give access to the panel. Invitations with it work as with any other.

### Accounts

The "Accounts" page lists everybody who got a certificate by signing in, with their valid certificates.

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

Certificates of panel users are never revoked together with a provider: remove those people on the "Panel users" page.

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

Services that accept the certificates have to check the CRL (see [Plain HTTP](#plain-http) for its address) and refresh it
regularly. Otherwise a revoked certificate still works there.

### Automatic offboarding

Whatever disables accounts in your organization can call TinyPKI's API as well. Invite the script with a blueprint for
operators, whose access is enough for this, and convert its certificate:
```
openssl pkcs12 -in bundle.p12 -noenc -out offboarding.pem
```
This blocks the accounts with exactly this username at the provider; the search itself also finds parts of names:
```
TINYPKI=https://pki-admin.example.lan:8443    # the panel's address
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
* the identity providers and the conditions of blueprints: do they still let in the right people?

This lists the accounts with valid certificates, to be compared with the list of your people, by hand or by a script (100 per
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
`restore` refuses to run unless the `secrets`, `step` and `pgdata` volumes are empty. Caddy's certificate isn't part
of the backup; it obtains a new one on start.

## CA certificates

The page "CA certificates" (and `/api/x509/authorities`) shows Step CA's root and intermediate certificates, and downloads each
as PEM or DER. Operators see it too. Everybody else gets them, as PEM, from `https://TINYPKI_HOSTNAME/public/api/roots.pem` and
`/public/api/intermediates.pem`.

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
2. Make the client trust your root certificate, from `https://TINYPKI_HOSTNAME/public/api/roots.pem`. For example:
   ```
   REQUESTS_CA_BUNDLE=roots.pem certbot certonly --standalone -d app.example.lan \
     --server https://pki-admin.example.lan:8443/acme/servers/directory
   ```

Certificates are valid for 24 hours unless you change it, so the client has to renew them automatically.

ACME is available at the panel's address, so servers have to be able to reach that one (see
[Panel and extranet](#panel-and-extranet)); on the extranet it isn't. Nobody needs a client certificate for it. Caddy passes on
only `/acme/<provisioner>/...`, and the rest of Step CA's API stays unreachable from outside. Nothing is open until you create
a provisioner.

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

## Using TinyPKI with an external reverse proxy

TinyPKI consists of two HTTP services: `webapp` (the API) and `frontend` (static files: of the panel on port 8080, of the
extranet's pages on port 8081). The bundled reverse proxies verify client certificates in front of them. You can use your own
one instead. [Services](services.md) are published by the bundled `gateway` only.

The panel and the extranet need an address each, and each address its own token. For nginx:
```
    # in both servers
    #   ssl_client_certificate: Step CA's root and intermediate
    #   X-TinyPKI-Proxy:        the token and the verified client certificate, separated by a space, in ONE header

    # the extranet
    server {
        listen 443 ssl;
        server_name pki.example.com;

        ssl_certificate         /etc/nginx/ssl/extranet.crt;
        ssl_certificate_key     /etc/nginx/ssl/extranet.key;
        ssl_client_certificate  /etc/nginx/ssl/client_chain.crt;
        ssl_verify_client       optional;

        # required: browsers must never use plain HTTP for this host
        add_header Strict-Transport-Security "max-age=31536000" always;

        # nothing else of the API belongs here
        location ~ ^/(public/api/|public/healthz$|api/me$) {
            proxy_pass http://tinypki-container:8080;

            proxy_set_header Host                  $host;
            proxy_set_header X-Forwarded-For       $proxy_add_x_forwarded_for;
            proxy_set_header X-TinyPKI-Proxy       "<<GATEWAY_AUTH_TOKEN>> $ssl_client_escaped_cert";
        }

        location / {
            proxy_pass http://tinypki-frontend-container:8081;

            # wherever the header isn't set, remove what the client sent in it
            proxy_set_header X-TinyPKI-Proxy       "";
        }
    }

    # the panel, on an address that the Internet can't reach
    server {
        listen 10.8.0.1:443 ssl;
        server_name pki-admin.example.lan;

        ssl_certificate         /etc/nginx/ssl/panel.crt;
        ssl_certificate_key     /etc/nginx/ssl/panel.key;
        ssl_client_certificate  /etc/nginx/ssl/client_chain.crt;
        # "optional" if servers obtain certificates with ACME, which they can't do with "on"
        ssl_verify_client       on;

        add_header Strict-Transport-Security "max-age=31536000" always;

        # every path that isn't listed here belongs to the frontend
        location ~ ^/(api/|public/docs|public/healthz$|openapi\.json$) {
            proxy_pass http://tinypki-container:8080;

            proxy_set_header Host                  $host;
            proxy_set_header X-Forwarded-For       $proxy_add_x_forwarded_for;
            proxy_set_header X-TinyPKI-Proxy       "<<PROXY_AUTH_TOKEN>> $ssl_client_escaped_cert";
        }

        # only if servers obtain certificates with ACME: Step CA, for the provisioner "servers" and nothing else
        location ~ ^/acme/servers/ {
            proxy_pass https://step-ca-container:9000;
            proxy_ssl_trusted_certificate /etc/nginx/ssl/root_ca.crt;
            proxy_ssl_verify on;
            proxy_ssl_name ca;

            # with the port: clients get addresses built from it
            proxy_set_header Host                  $http_host;
            proxy_set_header X-TinyPKI-Proxy       "";
        }

        location / {
            proxy_pass http://tinypki-frontend-container:8080;
            proxy_set_header X-TinyPKI-Proxy       "";
        }
    }
```
The two tokens are derived from the master secret. Print them, or set `PROXY_AUTH_TOKEN` and `GATEWAY_AUTH_TOKEN` explicitly:
```
docker compose exec webapp python -m app.cli proxy-token
docker compose exec webapp python -m app.cli proxy-token --extranet
```
Don't use the panel's token for the extranet: it opens the whole API.

Tell `webapp` both addresses in its environment, exactly as browsers use them: `TINYPKI_PUBLIC_URL=https://pki.example.com` and
`TINYPKI_ADMIN_URL=https://pki-admin.example.lan`. It refuses changes requested by pages of any other address. In the bundle and
the attach mode, they follow from `TINYPKI_HOSTNAME`, `TINYPKI_ADMIN_HOSTNAME` and the ports.

The `X-TinyPKI-Proxy` header carries the token and the client certificate that the proxy verified (URL-encoded PEM
as nginx provides it, or Base64 DER; nothing after the token when the client presented no certificate). TinyPKI reads
the certificate from nowhere else, so a proxy that authenticates itself always replaces whatever the client sent in
that header. Send it only to `webapp`, and never let clients reach `webapp` directly: without a correct token it
answers only the public endpoints (`/public/...`).

`proxy_ssl_name` has to be one of the names in Step CA's `dnsNames`. If the proxy publishes ACME, set `TINYPKI_ACME_URL` in
the environment of `webapp` (`https://pki-admin.example.lan/acme`), so that the panel shows the right addresses.

Your proxy must also:

* send `Strict-Transport-Security` (as above),
* remove the client's `X-TinyPKI-Proxy` header wherever it doesn't set its own (`frontend`, plain HTTP for the CRL),
* pass the client's address in `X-Forwarded-For` (the last entry is used), for the rate limit of
  `/public/api/redeem/*` (`TINYPKI_REDEEM_RATE_LIMIT`, 30 requests per minute and address by default); without it
  all clients share one limit.
