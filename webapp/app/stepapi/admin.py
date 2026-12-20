"""
Client for Step CA's admin API (remote provisioner management).

Admin requests are authenticated with x5c tokens: a short-lived certificate whose CN matches an admin
subject registered in Step CA, issued by the provisioner that admin belongs to. issue_admin_identity()
obtains such a certificate through a JWK provisioner.
"""
import base64
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from typing import Optional

import httpx
import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .ca_fingerprint import get_step_ca_verify
from .sign import sign_csr
from ..config import TINYPKI_STEP_CA_URL

ADMIN_ISSUER = "step-admin-client/1.0"

ADMIN_TYPE_ADMIN = 1
ADMIN_TYPE_SUPER_ADMIN = 2


class StepAdminError(RuntimeError):
    def __init__(self, status_code: int, message: str):
        super().__init__(f"Step CA admin API error (HTTP {status_code}): {message}")
        self.status_code = status_code


@dataclass
class AdminIdentity:
    subject: str
    chain: list[x509.Certificate]
    private_key: ec.EllipticCurvePrivateKey


async def issue_admin_identity(provisioner: dict, subject: str, validity: str = "5m") -> AdminIdentity:
    """Issue a short-lived certificate for an admin subject through a JWK provisioner."""
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(subject)]), critical=False)
        .sign(key, hashes.SHA256())
    )

    res = await sign_csr(
        provisioner=provisioner,
        csr_pem=csr.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        subject=subject,
        sans=[subject],
        not_before="-1m",
        not_after=validity,
        template_data={},
    )
    return AdminIdentity(subject=subject, chain=res["chain"], private_key=key)


class StepAdminClient:
    def __init__(self, identity: AdminIdentity):
        self.identity = identity

    def _token(self, path: str) -> str:
        now = datetime.now(timezone.utc)
        x5c = [base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode("ascii")
               for c in self.identity.chain]

        return jwt.encode(
            {
                "jti": secrets.token_hex(32),
                "iss": ADMIN_ISSUER,
                # Step CA accepts the bare path as audience regardless of the hostname used to reach it
                "aud": path,
                "sub": self.identity.subject,
                "iat": now,
                "nbf": now,
                "exp": now + timedelta(minutes=5),
            },
            key=self.identity.private_key,
            algorithm="ES256",
            headers={"x5c": x5c},
        )

    async def _request(self, method: str, path: str, *, params: Optional[dict] = None,
                       json: Optional[dict] = None, allow_404: bool = False):
        async with httpx.AsyncClient(verify=await get_step_ca_verify(), timeout=15) as client:
            res = await client.request(method, TINYPKI_STEP_CA_URL + path, params=params, json=json,
                                       headers={"Authorization": self._token(path)})
            await res.aread()

        if allow_404 and res.status_code == 404:
            return None

        if res.status_code >= 400:
            try:
                message = res.json().get("message") or res.text
            except ValueError:
                message = res.text
            raise StepAdminError(res.status_code, message)

        return res.json() if res.content else None

    async def _paginate(self, path: str, field: str) -> list[dict]:
        out, cursor = [], ""

        while True:
            page = await self._request("GET", path, params={"cursor": cursor, "limit": 100})
            out.extend(page.get(field) or [])
            cursor = page.get("nextCursor")

            if not cursor:
                return out

    # --- provisioners ---

    async def get_provisioner(self, name: str) -> Optional[dict]:
        return await self._request("GET", f"/admin/provisioners/{name}", allow_404=True)

    async def list_provisioners(self) -> list[dict]:
        return await self._paginate("/admin/provisioners", "provisioners")

    async def create_provisioner(self, provisioner: dict) -> dict:
        return await self._request("POST", "/admin/provisioners", json=provisioner)

    async def update_provisioner(self, name: str, provisioner: dict) -> dict:
        return await self._request("PUT", f"/admin/provisioners/{name}", json=provisioner)

    async def delete_provisioner(self, name: str) -> None:
        await self._request("DELETE", f"/admin/provisioners/{name}")

    # --- admins ---

    async def list_admins(self) -> list[dict]:
        return await self._paginate("/admin/admins", "admins")

    async def create_admin(self, subject: str, provisioner_name: str, admin_type: int = ADMIN_TYPE_ADMIN) -> dict:
        return await self._request("POST", "/admin/admins", json={
            "subject": subject,
            "provisioner": provisioner_name,
            "type": admin_type,
        })
