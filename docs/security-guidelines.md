# Security guidelines

1. If you wish to expose Step CA to the public internet directly, we recommend to hide it behind a reverse proxy and only allow whitelisted endpoints to pass through.
   For example, if you only need to expose ACME provisioner to the public internet, the reverse proxy shouldn't allow anything apart from `/acme/<provisioner>/` routes.
   The bundled Caddy does that, once you create an ACME provisioner: see [ACME for servers](setup-guide.md#acme-for-servers) for who can
   obtain certificates then, and how to limit it.
2. Make sure that none of your JWK provisioners is using a weak (<32 characters secure random) password. As per Step CA design, the provisioner configuration
   is remotely and publicly discoverable. In consequence, passwords for JWK provisioners may be offline brute-forced, so make sure to use really strong values everywhere.
3. Make sure that nobody could accidentally obtain a certificate that would qualify them as a superadmin or admin role with the Remote Provisioner Management feature.
   By default, any certificate with `CN=step` (or DNS SAN=`step`) issued by the first JWK provisioner is [treated as a superadmin](https://smallstep.com/docs/step-ca/provisioners/#authenticating-as-an-admin).
   TinyPKI refuses to issue certificates for the subjects of Step CA's admins and for its own admin identity (`tinypki-admin`).
   Step CA doesn't check whether an admin's certificate is revoked: to take the role away, remove the admin.
4. TinyPKI's own Step CA admin can manage provisioners (but not admins), and TinyPKI holds the key of its provisioner. Protect TinyPKI's database and
   its master secret (`TINYPKI_SECRET`, in the `secrets` volume) like the CA itself: together they give the
   provisioner's key.

   **In this version, the difference between a TinyPKI administrator and a Step CA super admin is not a security
   boundary.** TinyPKI's own admin is of the type `ADMIN`, the panel asks for a super admin's password before it
   changes Step CA's admins, and it doesn't let the key of a super admin's provisioner be replaced. This guards
   against mistakes, not against a TinyPKI administrator who means to get around it: whoever can write a
   provisioner's certificate template decides what its certificates contain, including the subject (the checks of
   reserved names look at the names of an invitation, not at what a template makes of them) and the extension by
   which Step CA recognizes the provisioner of an admin's certificate. With such a certificate and network access
   to Step CA's API, they can act as a super admin. Treat every TinyPKI administrator as someone who controls the
   CA, give the role only to people you would also give Step CA's super admin to, and keep Step CA's API
   unreachable for everyone else (the bundle publishes it on `127.0.0.1` only).
5. Never expose the `webapp` container's port to anything but the reverse proxy. The proxy authenticates itself and
   passes the verified client certificate in the `X-TinyPKI-Proxy` header; `webapp` trusts whoever knows that token.
6. Removing a TinyPKI administrator revokes their certificates, and an administrator invitation is refused while
   valid certificates with the same name exist: administrators are recognized by the name in their certificate.
   Only certificates of provisioners allowed for signing in count, by default those of `tinypki`, whose key only TinyPKI
   has. Allow another one only if everybody who knows its password may be an administrator of TinyPKI.
7. Operators can't change the configuration, but they can invite anybody with the blueprints available to them and revoke
   everybody's certificates except panel users'. They choose the names in these certificates, apart from the ones of panel
   users, so services that decide by the name alone trust operators too. Make a blueprint available to operators only if
   that's acceptable.
8. An identity provider that a blueprint uses for self-service decides who gets certificates and with which names. Its
   administrators, and whoever takes over an account there, can get them without anybody at your side noticing.
   * Set conditions for every provider that isn't your own.
   * On many services, people choose and change their username and full name themselves. TinyPKI doesn't give a name to a
     second account while the first one has a valid certificate with it, but after that the name is free. Where it matters
     who somebody is, use `{email}` or `{id}`, which TinyPKI or the provider has verified.
   * Deleting an account at the provider doesn't revoke its certificates; block it in TinyPKI.

   Revoke certificates when people leave, and review regularly who has access:
   [Offboarding and access reviews](setup-guide.md#offboarding-and-access-reviews).
9. SMS can be intercepted, and phone numbers taken over. A code by SMS protects against a leaked invitation, not against
   somebody determined; prefer signing in with an account that has two-factor authentication.
10. The API documentation (`/public/docs`) and the panel load nothing from other hosts, so TinyPKI works without
    access to the Internet. It connects to other hosts only for what you configure: identity providers, SMTP, Twilio and a
    public ACME server.

11. Turn off what you don't use: identity providers, certificates without an invitation, or invitations. A one-time code can
    be made obligatory for every certificate. See [Feature switches](feature-switches.md).
12. [Services behind the reverse proxy](services.md) trust it to tell them who somebody is. Make sure that nobody can connect to
    them past it. Publishing a service gives people on the Internet a way into your network, and every TinyPKI administrator can
    publish anything that Caddy can reach: if that's too much, limit what Caddy's container can connect to with a firewall, or
    set `TINYPKI_DISABLE_GATEWAY`.

Also see [Production considerations when running a certificate authority server](https://smallstep.com/docs/step-ca/certificate-authority-server-production/) article.
