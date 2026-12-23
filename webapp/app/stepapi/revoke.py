import uuid
from datetime import datetime, timezone, timedelta
from enum import Enum

import httpx
import jwt
from jwt.algorithms import ECAlgorithm

from .ca_fingerprint import get_step_ca_verify
from ..config import STEPCA_URL


class CertAlreadyRevokedError(RuntimeError):
    pass


class RevocationReason(Enum):
    """
    CRLReason codes of RFC 5280 (section 5.3.1), as they are written into the CRL. They aren't the bit positions of
    ReasonFlags: 7 is unused, and 8 is removeFromCRL, with which a certificate counts as not revoked.
    """
    unused = 0  # "unspecified" in RFC 5280
    keyCompromise = 1
    cACompromise = 2
    affiliationChanged = 3
    superseded = 4
    cessationOfOperation = 5
    certificateHold = 6
    privilegeWithdrawn = 9
    aACompromise = 10


async def revoke_cert(provisioner: dict, serial_no: str, reason: RevocationReason):
    jwt_body = {
        "aud": STEPCA_URL + "/1.0/revoke",
        "exp": datetime.now(tz=timezone.utc) + timedelta(minutes=5),
        "iat": datetime.now(tz=timezone.utc),
        "nbf": datetime.now(tz=timezone.utc),
        "jti": str(uuid.uuid4()),
        "iss": provisioner["name"],
        "sub": serial_no,
    }

    key = ECAlgorithm(ECAlgorithm.SHA256).from_jwk(provisioner["jwk"])
    ott = jwt.encode(
        jwt_body,
        key=key,
        headers={"kid": provisioner["jwk"]["kid"]},
        algorithm="ES256"
    )

    async with httpx.AsyncClient(verify=await get_step_ca_verify()) as client:
        res = await client.post(STEPCA_URL + "/1.0/revoke", json={
            "serial": serial_no,
            "reason": reason.name,
            "reasonCode": reason.value,
            "passive": True,
            "ott": ott
        })
        await res.aread()

        if res.status_code == 400:
            try:
                message = str(res.json().get("message", ""))
            except ValueError:
                message = ""

            if "already revoked" in message:
                raise CertAlreadyRevokedError("Certificate is already revoked.")

        res.raise_for_status()
        out = res.json()

    if out.get("status") != "ok":
        raise RuntimeError(f"Unexpected response to the revocation: {out}")
