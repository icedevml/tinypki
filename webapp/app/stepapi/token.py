"""One-time tokens (OTT) that authorize requests to Step CA with a JWK provisioner's key."""
import uuid
from datetime import datetime, timedelta, timezone

import jwt
from jwcrypto.common import base64url_decode
from jwt.algorithms import ECAlgorithm, OKPAlgorithm, RSAAlgorithm

from ..config import STEPCA_URL
from ..internal.exc import TinyPKIError, TinyPKIErrorReason

# by the key's curve
_EC_ALGORITHMS = {"P-256": "ES256", "P-384": "ES384", "P-521": "ES512"}
_RSA_ALGORITHMS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512")
_MIN_RSA_BITS = 2048

_KEY_CLASSES = {"EC": ECAlgorithm, "RSA": RSAAlgorithm, "OKP": OKPAlgorithm}


def _rsa_bits(key: dict) -> int:
    return int.from_bytes(base64url_decode(key.get("n") or ""), "big").bit_length()


def describe_key(key: dict) -> str:
    """The kind of a JWK: EC P-384, RSA 3072, Ed25519, ..."""
    match key.get("kty"):
        case "RSA":
            return f"RSA {_rsa_bits(key)}"
        case "OKP":
            return key.get("crv") or "OKP"
        case _:
            return " ".join(filter(None, (key.get("kty"), key.get("crv"))))


def _find_algorithm(key: dict) -> str | None:
    match key.get("kty"):
        case "EC":
            return _EC_ALGORITHMS.get(key.get("crv"))
        case "RSA" if _rsa_bits(key) >= _MIN_RSA_BITS:
            # Step CLI's default, unless the key says otherwise
            return key["alg"] if key.get("alg") in _RSA_ALGORITHMS else "RS256"
        case "OKP" if key.get("crv") == "Ed25519":
            return "EdDSA"

    return None


def signing_algorithm(name: str, key: dict) -> str:
    """JWS algorithm for a provisioner's key (public or private JWK). Refuses keys TinyPKI can't sign with."""
    algorithm = _find_algorithm(key)

    if not algorithm:
        raise TinyPKIError(400, TinyPKIErrorReason.UNSUPPORTED_PROVISIONER_KEY,
                           f"{TinyPKIErrorReason.UNSUPPORTED_PROVISIONER_KEY.value} The key of '{name}' is {describe_key(key)}.")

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
        key=_KEY_CLASSES[key["kty"]].from_jwk(key),
        headers={"kid": key["kid"]},
        algorithm=algorithm,
    )
