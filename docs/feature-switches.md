# Feature switches

Switches that turn functions of the whole installation on or off. They are environment variables of TinyPKI, so nobody can
change them in the panel, not even an administrator, and they win over everything that is configured there. The
endpoints of a feature that is off refuse every request before they look anything up, send or store anything.

Signing in with identity providers is **off by default**. Turn on only the protocol that you need:

| Variable | With `true` |
|---|---|
| `TINYPKI_ENABLE_OIDC` | OpenID Connect providers (Google, Entra ID, Keycloak, ...) can be used |
| `TINYPKI_ENABLE_OAUTH` | OAuth 2.0 providers without OpenID Connect (GitHub, ...) can be used |

Everything else is on by default. If you don't use a feature, turn it off. The last switch adds a requirement instead:

| Variable | With `true` |
|---|---|
| `TINYPKI_DISABLE_SELF_SERVICE` | Signing in alone never gives a certificate; an invitation is always needed |
| `TINYPKI_DISABLE_INVITATIONS` | Invitations can't be created or redeemed |
| `TINYPKI_DISABLE_GATEWAY` | The reverse proxy publishes no services |
| `TINYPKI_REQUIRE_CODE` | No certificate without a one-time code sent by e-mail or SMS |

Set them in `.env`, in both the bundle and the attach mode, and run `docker compose up -d`:
```
TINYPKI_ENABLE_OIDC=true
TINYPKI_DISABLE_GATEWAY=true
```
An empty value means `false`. TinyPKI doesn't start if a value is neither true nor false (`true`, `yes`, `on`, `1`, or
`false`, `no`, `off`, `0`), so a typo can't leave a feature on unnoticed. `doctor` shows which features are off.

## What all of them have in common

* **The panel** still shows the feature, with a message that it's turned off and by which variable. The API refuses to
  create, change or test anything that belongs to it: `403` with the code `FEATURE_DISABLED`.
* **The public endpoints** (`/public/api/redeem/...`) and the page `/access` refuse it in the same way, and `/access` doesn't
  offer it.
* **Whoever is half-way** when you turn a feature off gets no certificate either: having signed in, or having opened the
  invitation, doesn't help. It's checked once more right before a certificate is issued.
* **Nothing is deleted.** You can still see, and delete, what exists: providers, invitations, blueprints' settings. When the
  feature is turned on again, everything works as before, including invitations that haven't expired.
* **Certificates that have been issued stay valid.** Revoke them or block accounts as usual; that always works.

The switches are about TinyPKI. They don't affect other ways to get a certificate from Step CA, such as [ACME](setup-guide.md#acme-for-servers) or
Step CLI with a provisioner's password.

## `TINYPKI_ENABLE_OIDC` and `TINYPKI_ENABLE_OAUTH`

Each turns on one protocol, on both paths: certificates without an invitation, and invitations that require signing in. Without it,
providers of that kind can't be added, and TinyPKI makes no connections to them. What follows is about a protocol that is off.

* An invitation that requires signing in with such a provider can't be redeemed. It isn't enough to have its code.
* With both of them off, which is the default, the addresses for signing in (`/public/api/redeem/sign-in` and `/callback`) refuse every request.

GitHub counts as OAuth 2.0. For other providers, see "Protocol" on the page "Identity providers".

## `TINYPKI_DISABLE_SELF_SERVICE`

For installations that use identity providers only as an addition to invitations. Nobody gets a certificate for signing in
alone, even if a blueprint is "Available without an invitation". Invitations that require signing in work as before.

New blueprints can't be made available without an invitation. In existing ones the setting stays, without any effect.

## `TINYPKI_DISABLE_INVITATIONS`

Codes of invitations are refused, right or wrong, so they can't be guessed either. Certificates without an invitation don't
depend on this switch.

> [!IMPORTANT]
> Panel users are invited too, also the first administrator and the ones created with `admin-link`. While this is on, nobody
> can be given access to the panel, and the certificates of the present administrators can't be replaced when they expire.
> Before you turn it on, make sure that the first administrator has signed in, and note when the certificates expire.
> `doctor` fails if no administrator has a valid certificate while invitations are turned off.

If bootstrap runs for the first time with this switch on, it creates no invitation and logs a warning. To let a new
administrator in, or when nobody can sign in any more:

1. remove the variable from `.env` and run `docker compose up -d`,
2. run `docker compose exec webapp python -m app.cli admin-link <name>`,
3. redeem the invitation, then turn the switch on again.

## `TINYPKI_DISABLE_GATEWAY`

[Services behind the reverse proxy](services.md) can't be used by anybody. Their reverse proxy stops answering under their hostnames, and
TinyPKI refuses every request that still arrives. Services and access groups stay in the panel, where they can only be deleted,
and work again when the switch is turned off.

## `TINYPKI_REQUIRE_CODE`

Every certificate needs a one-time code that TinyPKI sends by e-mail or SMS, in addition to the invitation or to signing in.
It needs [an SMTP server or Twilio](setup-guide.md#verifying-invited-collaborators); without them, no certificates can be issued, and
`doctor` reports it.

* **Invitations** can only be created with an e-mail address or a phone number to send a code to. With both, both codes are
  needed. An invitation from before without either is refused; delete it and create a new one.
* **Without an invitation**, the code goes to the e-mail address of the account, even if the certificate doesn't contain it.
  An account without an address gets no certificate. SMS can't be used here, since TinyPKI doesn't know the number.
* **An address that the identity provider vouches for isn't enough.** Without this switch, no code is sent to an address that
  the provider says is verified; with it, one always is.
* **Administrators** too: `admin-link` needs `--email <address>` or `--phone <number>`. Bootstrap creates no invitation for the
  first administrator, because it has no address to send a code to: run
  `docker compose exec webapp python -m app.cli admin-link tinyadmin --email you@example.com`.

In the self-service case, somebody who has taken over the account at the identity provider often has its mailbox too. The code
is a real second factor only if the mailbox is protected separately. With invitations you choose the address or number yourself.

## Combinations

| You want | Set |
|---|---|
| only invitations | nothing, it's the default |
| only invitations, with a second factor | `TINYPKI_REQUIRE_CODE` |
| only your own OpenID Connect provider | `TINYPKI_ENABLE_OIDC`, `TINYPKI_DISABLE_INVITATIONS` (once the administrators have their certificates) |
| to issue nothing through TinyPKI, e.g. during an incident | `TINYPKI_DISABLE_INVITATIONS`, and neither `TINYPKI_ENABLE_OIDC` nor `TINYPKI_ENABLE_OAUTH` |

With the last one, the public endpoints for getting certificates refuse everything, while the panel, the list of certificates,
revoking and the CRL keep working.
