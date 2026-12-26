"""
Signing in with an external identity provider, to get a certificate. There are two kinds:

  - OIDC (OpenID Connect): endpoints are discovered from the issuer's URL, and the data about the user are the claims of
    the signed ID token, together with the response of the userinfo endpoint;
  - OAUTH2 (plain OAuth 2.0, e.g. GitHub): endpoints are configured, and the data are the responses of the provider's API,
    {name: response} for every configured data URL.

Expressions (JMESPath) that the administrator writes turn these data into a Profile, which is all that the rest of TinyPKI
sees. Both kinds use the authorization code flow with PKCE.
"""
import base64
import hashlib
import json
import re
from typing import Any, Optional
from urllib.parse import quote, urlencode

import httpx
import jmespath
import jwt
import structlog
from jwcrypto import jwt as jwe
from jwcrypto.common import JWException
from pydantic import BaseModel

from .atrest_key import create_atrest_jwk
from .exc import TinyPKIError, TinyPKIErrorReason
from .tls_trust import outbound_tls_context
from .validators import validate_subject_alt_name
from ..config import LOG_NAME, TINYPKI_PUBLIC_URL
from ..dbmodels.tinypki import IdentityProvider, ProviderKind

logger = structlog.stdlib.get_logger(LOG_NAME)

CALLBACK_PATH = "/public/api/redeem/callback"
# ID tokens signed with the client's secret (HS256) or not at all are never accepted
ID_TOKEN_ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"]
MAX_RESPONSE_BYTES = 1_000_000

ATTRIBUTES = ("id", "username", "name", "email", "email_verified", "groups")
ATTRIBUTE_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")


class IdentityError(RuntimeError):
    """Signing in failed; the message is for the user and the administrator."""


class Profile(BaseModel):
    """Who signed in."""
    # these two identify the account: see dbmodels' Account
    issuer: str
    id: str
    username: Optional[str] = None
    name: Optional[str] = None
    email: Optional[str] = None
    # the provider vouches that the e-mail address is the user's
    email_verified: bool = False
    groups: list[str] = []
    # attributes the administrator added to the mapping, for conditions
    custom: dict[str, list[str]] = {}

    def values(self, attribute: str) -> list[str]:
        if attribute == "groups":
            return self.groups
        if attribute in ("id", "username", "name", "email"):
            value = getattr(self, attribute)
            return [value] if value else []

        return self.custom.get(attribute, [])


def redirect_uri() -> str:
    if not TINYPKI_PUBLIC_URL:
        raise TinyPKIError(500, TinyPKIErrorReason.INVALID_REQUEST, "Identity providers need TINYPKI_PUBLIC_URL to be set.")

    return TINYPKI_PUBLIC_URL + CALLBACK_PATH


def provider_issuer(provider: IdentityProvider) -> str:
    """The namespace of the provider's user ids."""
    return provider.issuer if provider.kind is ProviderKind.OIDC else provider.authorization_url


# --- client secrets ---

def encrypt_client_secret(secret: str) -> str:
    key = create_atrest_jwk()
    token = jwe.JWT(header={"alg": "A256GCMKW", "enc": "A256GCM", "kid": key["kid"]},
                    claims={"secret": secret, "aud": "identity-provider"})
    token.make_encrypted_token(key=key)
    return token.serialize()


def decrypt_client_secret(provider: IdentityProvider) -> str:
    token = jwe.JWT(algs=["A256GCMKW", "A256GCM"], check_claims={"aud": "identity-provider"})

    try:
        token.deserialize(provider.client_secret_jwe, key=create_atrest_jwk())
    except JWException:
        raise IdentityError("TinyPKI can't decrypt the client secret. Enter it again in the provider's settings.")

    return json.loads(token.claims)["secret"]


# --- mapping ---

# the Ohm, Kelvin and Angstrom signs: in lower case they are ordinary letters, so "\u212aate" would become somebody else's "kate"
_LOOKALIKES = frozenset("\u2126\u212a\u212b")


def _text(value: Any) -> Optional[str]:
    """
    None for a text with invisible or control characters too. Without them it would be another one, which the provider never
    confirmed, and which may belong to somebody else.
    """
    if isinstance(value, str):
        text = value.strip()
        return text if text and text.isprintable() and _LOOKALIKES.isdisjoint(text) else None

    return str(value) if isinstance(value, int) and not isinstance(value, bool) else None


def _display_name(value: Any) -> Optional[str]:
    """People choose these freely, and in some languages they contain invisible characters."""
    return _text("".join(c for c in value if c.isprintable()) if isinstance(value, str) else value)


def _texts(value: Any) -> list[str]:
    values = value if isinstance(value, list) else [value]
    return [text for v in values if (text := "true" if v is True else "false" if v is False else _text(v))]


def normalize_email(value: Any) -> Optional[str]:
    """None unless it's an address that a certificate could contain, exactly as the provider gave it, except for the case."""
    text = (_text(value) or "").lower()

    try:
        return validate_subject_alt_name(f"email:{text}").partition(":")[2] if text else None
    except ValueError:
        return None


def map_profile(provider: IdentityProvider, data: dict) -> Profile:
    mapping = dict(provider.mapping)

    if provider.kind is ProviderKind.OIDC:
        # by the standard, nothing else identifies the user
        mapping["id"] = "sub"

    found = {}

    for attribute, expression in mapping.items():
        try:
            found[attribute] = jmespath.search(expression, data)
        except jmespath.exceptions.JMESPathError as e:
            raise IdentityError(f"The expression for \"{attribute}\" doesn't fit the provider's data: {e}")

    user_id = _text(found.get("id"))

    if not user_id:
        raise IdentityError("The provider's data don't contain the user's id: check the expression for \"id\".")

    return Profile(
        issuer=provider_issuer(provider),
        id=user_id,
        username=_text(found.get("username")),
        name=_display_name(found.get("name")),
        email=normalize_email(found.get("email")),
        # some providers send it as a string
        email_verified=found.get("email_verified") is True or found.get("email_verified") == "true",
        groups=_texts(found.get("groups")),
        custom={k: _texts(v) for k, v in found.items() if k not in ATTRIBUTES},
    )


# --- the protocols ---

async def _request(client: httpx.AsyncClient, what: str, method: str, url: str, *, optional: bool = False,
                   **kwargs) -> dict | list | None:
    """optional: None if the provider answers that there is no such thing (404)"""
    try:
        async with client.stream(method, url, **kwargs) as response:
            body = b""

            async for chunk in response.aiter_bytes():
                body += chunk

                if len(body) > MAX_RESPONSE_BYTES:
                    raise IdentityError(f"{what}: the response is too long.")
    except httpx.HTTPError as e:
        raise IdentityError(f"{what}: unable to reach {httpx.URL(url).host} ({e.__class__.__name__}: {e}).")

    if optional and response.status_code == 404:
        return None

    try:
        content = json.loads(body)
    except ValueError:
        content = None

    if isinstance(content, dict) and isinstance(content.get("error"), str):
        # also with status 200, e.g. from GitHub
        description = content.get("error_description")
        raise IdentityError(f"{what}: {content['error']}" + (f" ({description})" if description else "") + ".")

    if response.status_code != 200:
        raise IdentityError(f"{what}: the provider answered HTTP {response.status_code}.")

    if not isinstance(content, (dict, list)):
        raise IdentityError(f"{what}: the provider's response isn't JSON.")

    return content


async def _client() -> httpx.AsyncClient:
    # GitHub's API requires a User-Agent
    return httpx.AsyncClient(verify=await outbound_tls_context(), timeout=10,
                             headers={"Accept": "application/json", "User-Agent": "TinyPKI"})


def _https(metadata: dict, name: str) -> str:
    url = metadata.get(name)

    if not isinstance(url, str) or not url.startswith("https://"):
        raise IdentityError(f"The provider's configuration has no valid {name}.")

    return url


async def _discover(client: httpx.AsyncClient, provider: IdentityProvider) -> dict:
    metadata = await _request(client, "Reading the provider's configuration", "GET",
                              provider.issuer.rstrip("/") + "/.well-known/openid-configuration")

    if not isinstance(metadata, dict) or metadata.get("issuer") != provider.issuer:
        actual = metadata.get("issuer") if isinstance(metadata, dict) else None
        raise IdentityError(f"The provider calls itself {actual!r}, not {provider.issuer!r}: correct the issuer.")

    return metadata


def new_code_verifier_challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")


async def authorization_request(provider: IdentityProvider, *, state: str, nonce: str, verifier: str,
                                choose_account: bool = False) -> str:
    """The provider's address that the browser is sent to."""
    params = {
        "response_type": "code",
        "client_id": provider.client_id,
        "redirect_uri": redirect_uri(),
        "state": state,
        "code_challenge": new_code_verifier_challenge(verifier),
        "code_challenge_method": "S256",
    }

    if provider.scopes:
        params["scope"] = provider.scopes

    if choose_account:
        params["prompt"] = "select_account"

    if provider.kind is ProviderKind.OIDC:
        params["nonce"] = nonce

        async with await _client() as client:
            url = _https(await _discover(client, provider), "authorization_endpoint")
    else:
        url = provider.authorization_url

    return url + ("&" if "?" in url else "?") + urlencode(params)


def _verify_id_token(token: Any, keys: Any, provider: IdentityProvider, nonce: str) -> dict:
    if not isinstance(token, str):
        raise IdentityError("The provider sent no ID token: the scopes must include \"openid\".")

    try:
        header = jwt.get_unverified_header(token)
        candidates = [k for k in jwt.PyJWKSet.from_dict(keys).keys if k.public_key_use in (None, "sig")]

        if "kid" in header:
            candidates = [k for k in candidates if k.key_id == header["kid"]]

        if len(candidates) != 1:
            raise IdentityError("The ID token is signed with a key that the provider doesn't publish.")

        claims = jwt.decode(token, candidates[0].key, algorithms=ID_TOKEN_ALGORITHMS, audience=provider.client_id,
                            issuer=provider.issuer, leeway=60, options={"require": ["exp", "iat", "sub", "aud", "iss"]})
    except IdentityError:
        raise
    except Exception as e:  # noqa: whatever is wrong with it, it can't be trusted
        raise IdentityError(f"The provider's ID token is invalid ({e.__class__.__name__}: {e}).")

    if claims.get("nonce") != nonce:
        raise IdentityError("The provider's ID token belongs to another sign-in.")

    if claims.get("azp", provider.client_id) != provider.client_id:
        raise IdentityError("The provider's ID token was issued for another application.")

    return claims


def _merge_claims(claims: dict, userinfo: dict) -> dict:
    """
    The ID token's claims take precedence. An address and the statement that it's verified have to come from the same
    place: together they'd say something that the provider never did.
    """
    if "email" in claims:
        userinfo = {k: v for k, v in userinfo.items() if k != "email_verified"}
    elif "email" in userinfo:
        claims = {k: v for k, v in claims.items() if k != "email_verified"}

    return {**userinfo, **claims}


async def fetch_user_data(provider: IdentityProvider, *, code: str, nonce: str, verifier: str) -> dict:
    """Exchange the authorization code; returns the data that the mapping's expressions are for."""
    secret = decrypt_client_secret(provider)
    form = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri(), "code_verifier": verifier}
    is_oidc = provider.kind is ProviderKind.OIDC

    async with await _client() as client:
        metadata = await _discover(client, provider) if is_oidc else {}
        methods = metadata.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]
        auth = None

        if is_oidc and "client_secret_basic" in methods:
            auth = httpx.BasicAuth(quote(provider.client_id, safe=""), quote(secret, safe=""))
        else:
            form |= {"client_id": provider.client_id, "client_secret": secret}

        tokens = await _request(client, "Exchanging the authorization code", "POST",
                                _https(metadata, "token_endpoint") if is_oidc else provider.token_url, data=form, auth=auth)
        access_token = tokens.get("access_token") if isinstance(tokens, dict) else None
        bearer = {"Authorization": f"Bearer {access_token}"}

        if not is_oidc:
            if not isinstance(access_token, str):
                raise IdentityError("The provider sent no access token.")

            # e.g. GitHub's answer about an organization that the user isn't a member of
            return {name: await _request(client, f"Reading \"{name}\"", "GET", url, headers=bearer, optional=True)
                    for name, url in provider.data_urls.items()}

        keys = await _request(client, "Reading the provider's keys", "GET", _https(metadata, "jwks_uri"))
        claims = _verify_id_token(tokens.get("id_token") if isinstance(tokens, dict) else None, keys, provider, nonce)

        if metadata.get("userinfo_endpoint") and isinstance(access_token, str):
            userinfo = await _request(client, "Reading the user's data", "GET", _https(metadata, "userinfo_endpoint"),
                                      headers=bearer)

            if not isinstance(userinfo, dict) or userinfo.get("sub") != claims["sub"]:
                raise IdentityError("The provider sent the data of another user.")

            claims = _merge_claims(claims, userinfo)

        return claims
