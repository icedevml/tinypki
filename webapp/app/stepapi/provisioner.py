import json

import httpx
import jwcrypto.jwa
from fastapi import HTTPException
from jwcrypto import jwe
from jwcrypto.common import JWException
from jwcrypto.jwk import JWK

from .ca_fingerprint import get_step_ca_verify
from .token import signing_algorithm
from ..config import STEPCA_URL, PUBLIC_PROXY_CACHE_INTERVAL
from ..internal.duration import parse_go_duration
from ..internal.exc import ProvisionerNotFound
from ..internal.util import cached_for
from ..middleware import app_logger

# Step CA wrapped JWK tokens use 60k PBKDF2 iterations by default
jwcrypto.jwa.default_max_pbkdf2_iterations = 600000


def decrypt_jwk(token: str, password: str) -> dict:
    jwetoken = jwe.JWE()

    try:
        jwetoken.deserialize(token, key=JWK.from_password(password))
    except JWException:
        app_logger.warning("Failed to decrypt a provisioner key: wrong password?")
        raise HTTPException(401, "Invalid token.")

    return json.loads(jwetoken.payload)


async def list_public_provisioners() -> list[dict]:
    """All provisioners as Step CA publishes them, without their ids and secrets; needs no authentication."""
    provisioners, cursor = [], None

    async with httpx.AsyncClient(verify=await get_step_ca_verify()) as client:
        while True:
            res = await client.get(STEPCA_URL + "/provisioners", params={"cursor": cursor})
            await res.aread()
            res.raise_for_status()

            out = res.json()
            provisioners.extend(out["provisioners"] or [])
            cursor = out["nextCursor"]

            if not cursor:
                return provisioners


async def get_provisioner_record(provisioner_name: str) -> dict | None:
    for provisioner in await list_public_provisioners():
        if provisioner.get("type") == "JWK" and provisioner.get("name") == provisioner_name:
            return provisioner

    return None


def encrypt_jwk(key: JWK, password: str) -> str:
    """The provisioner's private key encrypted with a password, in the format Step CLI expects."""
    token = jwe.JWE(
        key.export_private().encode("utf-8"),
        recipient=JWK.from_password(password),
        protected={"alg": "PBES2-HS256+A128KW", "enc": "A256GCM", "cty": "jwk+json", "p2c": 600000},
    )
    return token.serialize(compact=True)


async def get_provisioner_jwk(provisioner_name: str, *, password: str | None = None,
                              pwd_file: str | None = None) -> dict:
    provisioner = await get_provisioner_record(provisioner_name)

    if not provisioner:
        raise ProvisionerNotFound("Provisioner not found.")

    if password and pwd_file:
        raise ValueError("Both password and pwd_file provided.")

    if pwd_file:
        with open(pwd_file, "r") as f:
            password = f.read().strip()

    # every use of the key is signing with it
    signing_algorithm(provisioner_name, provisioner["key"])
    provisioner["jwk"] = decrypt_jwk(provisioner["encryptedKey"], password)
    return provisioner


@cached_for(PUBLIC_PROXY_CACHE_INTERVAL)
async def get_provisioner_max_days(provisioner_name: str) -> int:
    provisioner = await get_provisioner_record(provisioner_name)

    if not provisioner:
        raise ValueError("Provisioner not found.")

    max_duration_str = provisioner.get("claims", {}).get("maxTLSCertDuration", "24h")
    max_duration_f = parse_go_duration(max_duration_str)
    return int(max_duration_f) // (60 * 60 * 24)
