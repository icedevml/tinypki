import base64

from jwcrypto import jwk

from ..config import derive_key


def create_atrest_jwk() -> jwk.JWK:
    """Symmetric key (A256GCMKW) for data TinyPKI encrypts at rest, derived from the master secret."""
    key = jwk.JWK(kty="oct", k=base64.urlsafe_b64encode(derive_key("atrest/v1")).decode("ascii").rstrip("="))
    key["kid"] = base64.urlsafe_b64encode(derive_key("atrest-kid/v1", 16)).decode("ascii").rstrip("=")
    return key
