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
from urllib.parse import quote, unquote

import httpx
import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .ca_fingerprint import get_step_ca_verify
from .sign import sign_csr
from ..config import STEPCA_URL

ADMIN_ISSUER = "step-admin-client/1.0"

ADMIN_TYPE_ADMIN = 1
ADMIN_TYPE_SUPER_ADMIN = 2


class StepAdminError(RuntimeError):
    def __init__(self, status_code: int, message: str):
        super().__init__(f"Step CA admin API error (HTTP {status_code}): {message}")
        self.status_code = status_code
        self.message = message


def _segment(name: str) -> str:
    """
    A path segment escaped the way Go escapes it. Step CA's router doesn't decode segments escaped in any other way.
    """
    return quote(name, safe="$&+,:;=@")


@dataclass
class AdminIdentity:
    subject: str
    chain: list[x509.Certificate]
    private_key: ec.EllipticCurvePrivateKey


async def issue_admin_identity(provisioner: dict, subject: str, validity: str = "5m") -> AdminIdentity:
    """Issue a short-lived certificate for an admin subject through a JWK provisioner."""
    key = ec.generate_private_key(ec.SECP384R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(subject)]), critical=False)
        .sign(key, hashes.SHA384())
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
            algorithm="ES384",
            headers={"x5c": x5c},
        )

    async def _request(self, method: str, path: str, *, params: Optional[dict] = None,
                       json: Optional[dict] = None, allow_404: bool = False):
        async with httpx.AsyncClient(verify=await get_step_ca_verify(), timeout=15) as client:
            res = await client.request(method, STEPCA_URL + path, params=params, json=json,
                                       headers={"Authorization": self._token(unquote(path))})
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
        return await self._request("GET", f"/admin/provisioners/{_segment(name)}", allow_404=True)

    async def list_provisioners(self) -> list[dict]:
        return await self._paginate("/admin/provisioners", "provisioners")

    async def create_provisioner(self, provisioner: dict) -> dict:
        return await self._request("POST", "/admin/provisioners", json=provisioner)

    async def update_provisioner(self, name: str, provisioner: dict) -> dict:
        return await self._request("PUT", f"/admin/provisioners/{_segment(name)}", json=provisioner)

    async def delete_provisioner(self, name: str) -> None:
        await self._request("DELETE", f"/admin/provisioners/{_segment(name)}")

    async def create_webhook(self, provisioner_name: str, webhook: dict) -> dict:
        """The response includes the generated signing secret."""
        return await self._request("POST", f"/admin/provisioners/{_segment(provisioner_name)}/webhooks", json=webhook)

    async def update_webhook(self, provisioner_name: str, webhook: dict) -> dict:
        path = f"/admin/provisioners/{_segment(provisioner_name)}/webhooks/{_segment(webhook['name'])}"
        return await self._request("PUT", path, json=webhook)

    async def delete_webhook(self, provisioner_name: str, webhook_name: str) -> None:
        await self._request("DELETE",
                            f"/admin/provisioners/{_segment(provisioner_name)}/webhooks/{_segment(webhook_name)}")

    # --- name policy of the whole CA ---

    async def get_policy(self) -> Optional[dict]:
        return await self._request("GET", "/admin/policy", allow_404=True)

    async def create_policy(self, policy: dict) -> dict:
        return await self._request("POST", "/admin/policy", json=policy)

    async def update_policy(self, policy: dict) -> dict:
        return await self._request("PUT", "/admin/policy", json=policy)

    # There's deliberately no delete_policy(): with PostgreSQL, Step CA 0.31.0 leaves a NULL behind that it can't read,
    # and doesn't start any more. An empty policy has the same effect.

    # --- admins ---

    async def list_admins(self) -> list[dict]:
        return await self._paginate("/admin/admins", "admins")

    async def create_admin(self, subject: str, provisioner_name: str, admin_type: int = ADMIN_TYPE_ADMIN) -> dict:
        return await self._request("POST", "/admin/admins", json={
            "subject": subject,
            "provisioner": provisioner_name,
            "type": admin_type,
        })

    # There's deliberately no update_admin(): Step CA 0.31.0 doesn't adjust its count of super administrators when the
    # type changes, and then refuses to remove any of them, or lets the last one be removed.

    async def delete_admin(self, admin_id: str) -> None:
        await self._request("DELETE", f"/admin/admins/{_segment(admin_id)}")
