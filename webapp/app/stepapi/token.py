"""One-time tokens (OTT) that authorize requests to Step CA with a JWK provisioner's key."""
import uuid
from datetime import datetime, timedelta, timezone

import jwt
from jwt.algorithms import ECAlgorithm

from ..config import STEPCA_URL
from ..internal.exc import TinyPKIError, TinyPKIErrorReason

# by the key's curve; Step CLI creates P-256 keys unless told otherwise
_ALGORITHMS = {"P-256": "ES256", "P-384": "ES384"}


def signing_algorithm(name: str, key: dict) -> str:
    """JWS algorithm for a provisioner's key (public or private JWK). Refuses keys TinyPKI can't sign with."""
    algorithm = _ALGORITHMS.get(key.get("crv")) if key.get("kty") == "EC" else None

    if not algorithm:
        kind = " ".join(filter(None, (key.get("kty"), key.get("crv"))))
        raise TinyPKIError(400, TinyPKIErrorReason.UNSUPPORTED_PROVISIONER_KEY,
                           f"{TinyPKIErrorReason.UNSUPPORTED_PROVISIONER_KEY.value} The key of '{name}' is {kind}.")

    return algorithm


def provisioner_token(provisioner: dict, path: str, subject: str, **claims) -> str:
    """`provisioner` includes its private key under "jwk"; `path` is the endpoint of Step CA the token is for."""
    key = provisioner["jwk"]
    algorithm = signing_algorithm(provisioner["name"], key)
    now = datetime.now(tz=timezone.utc)

    return jwt.encode(
        {
            "aud": STEPCA_URL + path,
            "exp": now + timedelta(minutes=5),
            "iat": now,
            "nbf": now,
            "jti": str(uuid.uuid4()),
            "iss": provisioner["name"],
            "sub": subject,
            **claims,
        },
        key=ECAlgorithm.from_jwk(key),
        headers={"kid": key["kid"]},
        algorithm=algorithm,
    )
