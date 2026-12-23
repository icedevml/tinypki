"""Storage of JWK provisioner keys in TinyPKI's database, encrypted at rest."""
import json
import time

from fastapi import HTTPException
from jwcrypto import jwt
from jwcrypto.common import JWException
from sqlalchemy import update
from sqlmodel import Session, select, func

from .atrest_key import create_atrest_jwk
from ..dbmodels.tinypki import TinyJWKProvisioner
from ..middleware import app_logger


def encrypt_provisioner(provisioner: dict) -> tuple[str, str]:
    """Returns (token, key id) for a provisioner record that includes its private key under "jwk"."""
    key = create_atrest_jwk()
    token_obj = jwt.JWT(
        header={"alg": "A256GCMKW", "enc": "A256GCM", "kid": key["kid"]},
        claims={"provisioner": provisioner, "iat": int(time.time()), "aud": "stored-jwk-provisioner"},
    )
    token_obj.make_encrypted_token(key=key)
    return token_obj.serialize(), key["kid"]


def decrypt_provisioner(token: str) -> dict:
    obj = jwt.JWT(algs=["A256GCMKW", "A256GCM"], check_claims={"aud": "stored-jwk-provisioner"})

    try:
        obj.deserialize(token, key=create_atrest_jwk())
    except JWException:
        app_logger.exception("Failed to decode stored provisioner.")
        raise HTTPException(401, "Invalid token.")

    return json.loads(obj.claims)["provisioner"]


def save_provisioner(session: Session, provisioner: dict, *, make_default: bool, replace: bool = False,
                     allows_sign_in: bool = False) -> None:
    """
    Store a provisioner. The first stored provisioner always becomes the default one.
    With replace=True an existing record with the same name is overwritten (blueprints keep pointing at it);
    whether its certificates can sign in to the panel stays as it was then.
    """
    token, kid = encrypt_provisioner(provisioner)
    name = provisioner["name"]
    count = session.exec(select(func.count()).select_from(TinyJWKProvisioner)).one()
    is_default = make_default or count == 0

    if is_default:
        session.exec(update(TinyJWKProvisioner).values(is_default=False))

    existing = session.get(TinyJWKProvisioner, name) if replace else None

    if existing:
        existing.provisioner_jwe = token
        existing.provisioner_jwe_kid = kid
        existing.is_default = existing.is_default or is_default
        session.add(existing)
    else:
        session.add(TinyJWKProvisioner(
            name=name,
            provisioner_jwe=token,
            provisioner_jwe_kid=kid,
            is_default=is_default,
            allows_sign_in=allows_sign_in,
        ))

    session.commit()


def load_provisioner(session: Session, name: str) -> dict | None:
    obj = session.get(TinyJWKProvisioner, name)
    return decrypt_provisioner(obj.provisioner_jwe) if obj else None
