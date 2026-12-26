# Services behind the reverse proxy

People often need a certificate to get to something: Grafana, a wiki, an internal application. A reverse proxy only for this
(the Caddy called `gateway`, see [Panel and extranet](setup-guide.md#panel-and-extranet)) can publish such services, also to the Internet, and let in only people whose certificate gives them access. They get
the certificate from an invitation or by signing in, and open `https://grafana.example.com` in the same browser. No VPN is
needed, and the services don't need to know anything about certificates.

Every request is checked, not just the first one:

1. Caddy verifies during the TLS handshake that the certificate is from your CA. Nobody gets further without one, under any
   hostname: this Caddy serves nothing else.
2. It asks TinyPKI, through the [DMZ](setup-guide.md#the-dmz), whether the certificate is valid and gives access to this service. Revoking it, or changing who can use the
   service, takes effect with the next request.
3. Only then does the service get the request.

Who gets in depends on the whole hostname, never on the path. Programs often disagree about what a path like `/public/..;/admin`
means, and rules for paths have been bypassed that way in many reverse proxies. If a part of an application is for other people,
publish it under a hostname of its own.

If TinyPKI doesn't answer, or doesn't know the latest revocations, nobody gets in. Whoever isn't named explicitly has no
access; there is no "everybody with a certificate" by accident.

Only services that speak HTTP can be published, WebSocket included. SSH, RDP and databases can't.

## Publishing a service

1. Add its hostname to DNS, with the same address as `TINYPKI_HOSTNAME`. It has to be a name of its own; a path of
   TinyPKI's address isn't possible. Services are on port `443`, unless you
   [change it](setup-guide.md#ports).
2. Create a group under "Access groups", for example `staff`, unless you only want to name single people.
3. Under "Services", choose "Publish service" and enter:
   * **Public hostname**, for example `grafana.example.com`,
   * **Internal address**, for example `http://10.0.0.5:3000`: how Caddy reaches the service,
   * the groups and people who can use it.

After a few seconds it's available. If not, "Not published" in the list says why, and otherwise
`docker compose logs gateway`.

> [!IMPORTANT]
> The service has to be reachable **only** through Caddy. Whoever can connect to its internal address directly needs no
> certificate, and can claim to be anybody in the headers below. Use a firewall, or a Docker network.

To publish a container of another Compose project, connect `gateway` to its network in a `compose.override.yml` and enter the
container's name, for example `http://grafana:3000`:
```yaml
services:
  gateway:
    networks: [edge, extranet, monitoring]
networks:
  monitoring:
    external: true
```
A service on the host itself is reached under the host's address, not `localhost`, which would be Caddy's own container.
TinyPKI refuses that and the names of its own containers and addresses, so that the panel can't publish Step CA, the database or
itself; `gateway` has no connection to them anyway. An administrator can publish everything else that it can connect to.

### If the service uses HTTPS

With `https://` in the internal address, its certificate has to be for the host in that address, from a public CA or from the
one in "CA of the internal address". There is no way to skip the check.

Services get the public hostname in the `Host` header. If one only answers under its internal name, enter that as "Host header".

### Certificates of the hostnames

They come from the same place as [the portal's](setup-guide.md#certificates-of-tinypkis-addresses): with `TINYPKI_PUBLIC_ACME`, from the public CA, one for each
service, whose name becomes public that way, or a wildcard one for all of them. Without it, or for names ending with `.localhost`, TinyPKI issues them for 90 days with your CA and renews them.

## Access groups

Nobody is added to a group by hand. A group has rules, and whoever's certificate meets **one** of them belongs to it. A rule
has conditions, which **all** have to be met; one of the values is enough for a condition.

| Condition | Meets it |
|---|---|
| Blueprint | a certificate that TinyPKI issued with this blueprint |
| Name or e-mail | the common name, or a DNS name or e-mail address in the certificate; `*@example.com` for a whole domain |
| Identity provider | a certificate whose owner signed in with it, on their own or with an invitation |
| Organization (O), organizational unit (OU) | the certificate's subject |
| Provisioner | a certificate issued through it |

**Prefer blueprints.** A blueprint for each kind of people, for example `employees` and `contractors`, says who somebody is at
the moment they are invited, and they can't choose it. O and OU don't work well for this: they are set in a
[provisioner's template](setup-guide.md#certificate-templates), so everybody with a certificate from that provisioner has the same ones.

* TinyPKI only knows the blueprint and the identity provider of certificates it issued itself. One that was renewed directly with
  Step CA counts as another certificate, without them.
* Conditions on the identity provider's own data, such as groups at GitHub, belong to the
  [blueprint](setup-guide.md#certificates-without-an-invitation). They are checked when the certificate is issued, not later.
* A blueprint or identity provider that a group uses can't be deleted, and neither can a group that a service uses.

## Whose certificates count

A name only means something if not everybody can get a certificate with it. That's why services accept only certificates of
provisioners allowed for signing in to the panel, by default `tinypki`. Others, such as ACME provisioners, have to be chosen for each
service under "Accepted provisioners". With ACME, whoever controls a DNS name gets a certificate for it.

[Operators](setup-guide.md#panel-users) choose the names in the certificates they invite people to. If a service names people, an operator
can invite somebody under such a name. If that isn't acceptable, use groups with blueprints that aren't available to operators.

## Who somebody is

Services get these headers, unless "Tell the service who it is" is off:

| Header | |
|---|---|
| `Remote-User` | the common name, or else the first DNS name or e-mail address, in lower case |
| `Remote-Name` | the common name as it is in the certificate |
| `Remote-Email` | the first e-mail address in the certificate, in lower case |
| `Remote-Groups` | this service's access groups that the person belongs to, separated by commas |

Headers without a value are left out. Values are UTF-8. Caddy removes these headers from what people send themselves, so the
service can use them to sign people in without a password. That includes other spellings of
the names, such as `Remote_User`. It also removes what other reverse proxies would tell a service, such as `Forwarded`, `X-Real-IP`,
`X-Original-URL` or `X-SSL-Client-Cert`. The client's address, as Caddy sees it, is in `X-Forwarded-For`. For Grafana:
```
GF_AUTH_PROXY_ENABLED=true
GF_AUTH_PROXY_HEADER_NAME=Remote-User
GF_AUTH_PROXY_HEADERS=Name:Remote-Name Email:Remote-Email
```

## What people see

* **Without a certificate**, or with an expired one or one of another CA: nothing. The TLS handshake fails, and the browser shows
  an error of its own.
  Whoever scans your addresses doesn't learn what the service is, or how to get in. Tell people to get their certificate at
  `https://TINYPKI_HOSTNAME:8443/access` first, and to restart the browser after installing it: browsers remember that no
  certificate was chosen.
* **With a certificate that gives no access**: a page that says who they are and which service it is.
* **At `https://TINYPKI_HOSTNAME:8443`**: the list of services they can use.

Administrators see on a certificate's page which services it gives access to, and why. The webapp's log has a line for every refused
request, and for granted access at most one every 5 seconds per person and service. Connections closed because
there was no certificate aren't in it.

## Limits

* A service isn't invisible: its hostname is in DNS, and whoever connects to it sees the server's certificate and that a client
  certificate of your CA, by its name, is asked for. TLS works that way. With a
  [wildcard certificate](setup-guide.md#public-ca-with-dns-01), at least names that don't exist look the same. The service itself gets no request from them.
* A client can send headers after the body of a request ("trailers"), and Caddy passes them on, whatever their names are. Nearly all
  programs keep them apart from the headers. Don't let a service merge them, e.g. with `MergeTrailers` in Apache.
* Connections can only be upgraded to WebSocket, not to other protocols, such as `h2c`.
* An open WebSocket isn't checked again until it's closed, which Caddy does after an hour. After revoking a certificate, existing
  connections can last that long; restart `gateway` to close them at once.
* If Caddy can't start with the configuration of the services, it starts without them. The portal and the panel don't depend
  on it, so you can fix it there.
* It works with the bundled `gateway` only, in the bundle and in the [attach mode](attach.md). With
  [your own reverse proxy](setup-guide.md#using-tinypki-with-an-external-reverse-proxy) nothing is published.
* `TINYPKI_DISABLE_GATEWAY=true` turns all of it off: see [Feature switches](feature-switches.md).
