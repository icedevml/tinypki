# Security guidelines

1. If you wish to expose Step CA to the public internet directly, we recommend to hide it behind a reverse proxy and only allow whitelisted endpoints to pass through.
   For example, if you only need to expose ACME provisioner to the public internet, the reverse proxy shouldn't allow anything apart from `/acme/acme/` routes.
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
7. The API documentation (`/public/docs`) and the panel load nothing from other hosts, so TinyPKI works without
   access to the Internet.

Also see [Production considerations when running a certificate authority server](https://smallstep.com/docs/step-ca/certificate-authority-server-production/) article.
