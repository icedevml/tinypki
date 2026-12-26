# Security guidelines

1. If you wish to expose Step CA to the public internet directly, we recommend to hide it behind a reverse proxy and only allow whitelisted endpoints to pass through.
   For example, if you only need to expose ACME provisioner to the public internet, the reverse proxy shouldn't allow anything apart from `/acme/<provisioner>/` routes.
   The panel's Caddy and the `acme` service behind it do that, once you create an ACME provisioner: see [ACME for servers](setup-guide.md#acme-for-servers) for who can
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
   CA, give the role only to those you would also give Step CA's super admin to, and keep Step CA's API
   unreachable for everyone else (the bundle publishes it on `127.0.0.1` only).
5. Never expose the `webapp` container's port to anything but the panel's reverse proxy and `dmz`. They authenticate themselves
   and pass the verified client certificate in the `X-TinyPKI-Proxy` header; `webapp` trusts whoever knows the token. The DMZ's
   token opens only what the extranet offers. The panel's token opens everything, so never give it to a reverse proxy that
   faces the Internet.
6. Removing a TinyPKI administrator revokes their certificates, and an administrator invitation is refused while
   valid certificates with the same name exist: administrators are recognized by the alternative names in their certificate.
   Only certificates of provisioners allowed for signing in count, by default those of `tinypki`, whose key only TinyPKI
   has. Allow another one only if everybody who knows its password may be an administrator of TinyPKI.
7. Operators can't change the configuration, but they can invite anybody with the blueprints available to them and revoke
   everybody's certificates except panel users'. They choose the names in these certificates, apart from the ones of panel
   users, so services that decide by the name alone trust operators too. Make a blueprint available to operators only if
   that's acceptable.
8. An identity provider that a blueprint uses for self-service decides who gets certificates and with which names. Its
   administrators, and whoever takes over an account there, can get them without anybody at your side noticing.
   * Set conditions for every provider that isn't your own.
   * On many services, users choose and change their username and full name themselves. TinyPKI doesn't give a name to a
     second account while the first one has a valid certificate with it, but after that the name is free. Where it matters
     who somebody is, use `{email}` or `{id}`, which TinyPKI or the provider has verified.
   * TinyPKI recognizes people only by alternative names (SANs), which say whether they are an e-mail address or a DNS name.
     The common name can look like either without being verified. Don't let other programs that accept these certificates
     decide by it.
   * Deleting an account at the provider doesn't revoke its certificates; block it in TinyPKI.

   Revoke certificates when collaborators leave, and review regularly who has access:
   [Offboarding and access reviews](setup-guide.md#offboarding-and-access-reviews).
9. SMS can be intercepted, and phone numbers taken over. A code by SMS protects against a leaked invitation, not against
   somebody determined; prefer signing in with an account that has two-factor authentication.
10. The API documentation (`/public/docs`) and the panel load nothing from other hosts, so TinyPKI works without
    access to the Internet. It connects to other hosts only for what you configure: identity providers, SMTP, Twilio and a
    public ACME server.
11. Signing in with identity providers is off by default: turn on only the protocol that you use. Turn off what else you don't
    use, such as invitations or services behind the reverse proxy. A one-time code can be made obligatory for every certificate.
    See [Feature switches](feature-switches.md).
12. [Services behind the reverse proxy](services.md) trust it to tell them who somebody is. Make sure that nobody can connect to
    them past it, and keep their own login unless they use what it tells them: see
    [Before you publish a service](services.md#before-you-publish-a-service). Publishing a service opens a way from the Internet into your network, and every TinyPKI administrator can
    publish anything that `gateway` can reach: if that's too much, limit what this container can connect to with a firewall, or
    set `TINYPKI_DISABLE_GATEWAY`.
13. Only the extranet needs to be reachable from the Internet. Keep the panel on a VPN or an SSH tunnel, as it is by default: see
    [Panel and extranet](setup-guide.md#panel-and-extranet). The parts that face the Internet can't connect to `webapp`, Step CA and the
    database, only to the [DMZ](setup-guide.md#the-dmz). Don't connect them to its other networks. Whoever took one of them over
    could still see what passes through it:
    * `caddy-portal` or `dmz`: codes of invitations and keys of certificates that the server generates. They could also exchange
      a certificate signing request for their own;
    * `caddy-http`: nothing that is secret. It could withhold the CRL or answer with an older one, mislead users who open an
      address with `http://`, or get a certificate of a public CA with `http-01` for your hostnames;
    * `gateway` or `dmz`: they could let anybody into published services, and `gateway` sees everything collaborators do there.

    If that happens, create the containers anew (`docker compose up -d --force-recreate caddy-portal gateway caddy-http dmz`) and
    revoke
    certificates issued at that time.
14. Before an update, [verify the images](setup-guide.md#verifying-the-images): the workflow that builds them signs where they come
    from.

Also see [Production considerations when running a certificate authority server](https://smallstep.com/docs/step-ca/certificate-authority-server-production/) article.
