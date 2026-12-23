import uuid
from datetime import timezone, datetime, timedelta
from typing import Optional

import httpx
import jwt
from cryptography import x509
from cryptography.hazmat._oid import NameOID
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives._serialization import Encoding
from cryptography.x509 import load_pem_x509_csr
from jwt.algorithms import ECAlgorithm

from .ca_fingerprint import get_step_ca_verify
from ..config import STEPCA_URL
from ..internal.exc import InvalidCSR
from ..internal.key_spec import KeySpec
from ..internal.san_utils import canonical_san, map_san, unmap_sans


class StepSignError(RuntimeError):
    pass


class CSR:
    def __init__(self, cn: Optional[str], sans: list):
        self.cn = cn
        self.sans = sans

        self.csr_pem_bytes = None
        self.private_key = None

    @staticmethod
    def from_pem(data: str, *, required_cn: Optional[str], required_sans: list[str], required_key_algorithm: str):
        """Raises InvalidCSR for anything that is wrong with the CSR itself."""
        try:
            obj = load_pem_x509_csr(data.encode("ascii"))

            # verify whether the CSR conforms with the key spec
            KeySpec.from_string(required_key_algorithm).verify_csr(obj)

            attributes = list(obj.subject)
            sans = unmap_sans(obj)
        except (ValueError, TypeError, AttributeError) as e:
            # not a CSR, a key of another type than its signature algorithm says, unsupported SAN types, ...
            raise InvalidCSR(f"The CSR can't be used: {e}")

        # The subject must be exactly what the invitation says, a Common Name or nothing: TinyPKI's own provisioner
        # copies the CSR's whole subject into the certificate, and whoever redeems an invitation must not get to
        # choose an organization, an organizational unit or anything else that others may base decisions on.
        if required_cn is not None:
            if len(attributes) != 1 or attributes[0].oid != NameOID.COMMON_NAME or not attributes[0].value:
                raise InvalidCSR("Expected a subject with a single attribute, the Common Name.")

            cn = attributes[0].value

            if required_cn != cn:
                raise InvalidCSR("The CSR doesn't contain the expected Common Name.")
        else:
            if attributes:
                raise InvalidCSR("Expected empty Subject (with no values at all).")

            cn = None

        if {canonical_san(san) for san in required_sans} != set(sans) or len(sans) != len(set(sans)):
            raise InvalidCSR("The CSR doesn't contain the expected set of Subject Alternative Names.")

        # create CSR
        out = CSR(cn=cn, sans=sans)
        # re-serialize to reduce the likehood for any quirks
        out.csr_pem_bytes = obj.public_bytes(Encoding.PEM)
        # not available/not needed for user-imported CSRs
        out.key = None
        return out

    def generate(self, key_spec: KeySpec):
        private_key = key_spec.generate_private_key()

        builder = x509.CertificateSigningRequestBuilder()

        if self.cn:
            builder = builder.subject_name(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, self.cn)])
            )
        else:
            builder = builder.subject_name(
                x509.Name([])
            )

        pyca_csr = builder.add_extension(
            x509.SubjectAlternativeName(
                [map_san(san) for san in self.sans]
            ),
            critical=False,
        ).sign(private_key, key_spec.create_hash_instance())

        key_spec.verify_csr(pyca_csr)

        self.csr_pem_bytes = pyca_csr.public_bytes(serialization.Encoding.PEM)
        self.private_key = private_key

    # Returns an encrypted PEM of the private key
    def key_pem(self, passphrase):
        return self.key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.BestAvailableEncryption(bytes(passphrase, 'UTF-8')),
        )


async def sign_cert(
        *,
        provisioner: dict,
        csr_pem: str,
        cn: Optional[str],
        sans: list[str],
        not_before: str,
        not_after: str,
        template_data: dict
) -> dict:
    """Sign a certificate for an end user; refuses reserved names (see app/internal/reserved_names.py)."""
    from ..internal.reserved_names import is_reserved

    sans_vals = [v.partition(":")[2] for v in sans]

    if await is_reserved(cn, *sans_vals):
        raise RuntimeError("Refusing to issue certificate. The subject or a SAN is a reserved name "
                           "(an administrator of Step CA or TinyPKI's own identity).")

    if not cn and not sans_vals:
        raise RuntimeError("Refusing to issue a certificate without a Common Name and without any SAN.")

    return await sign_csr(
        provisioner=provisioner,
        csr_pem=csr_pem,
        subject=cn if cn else sans_vals[0],
        sans=sans_vals,
        not_before=not_before,
        not_after=not_after,
        template_data=template_data,
    )


async def sign_csr(
        *,
        provisioner: dict,
        csr_pem: str,
        subject: str,
        sans: list[str],
        not_before: str,
        not_after: str,
        template_data: dict
) -> dict:
    """
    Sign a CSR through a JWK provisioner, without any checks of the requested names.
    `sans` are plain values (example.com, 127.0.0.1, ...), Step CA infers their types.
    """
    jwt_body = {
        "aud": STEPCA_URL + "/1.0/sign",
        "exp": datetime.now(tz=timezone.utc) + timedelta(minutes=5),
        "iat": datetime.now(tz=timezone.utc),
        "nbf": datetime.now(tz=timezone.utc),
        "jti": str(uuid.uuid4()),
        "iss": provisioner["name"],
        "sans": sans,
        "sub": subject,
    }

    key = ECAlgorithm(ECAlgorithm.SHA256).from_jwk(provisioner["jwk"])
    ott = jwt.encode(
        jwt_body,
        key=key,
        headers={"kid": provisioner["jwk"]["kid"]},
        algorithm="ES256"
    )

    async with httpx.AsyncClient(verify=await get_step_ca_verify()) as client:
        res = await client.post(STEPCA_URL + '/1.0/sign',
                                json={
                                    'csr': csr_pem,
                                    'ott': ott,
                                    'notBefore': not_before,
                                    'notAfter': not_after,
                                    'templateData': template_data
                                })
        await res.aread()

        if res.status_code in (400, 401, 403) and res.headers.get('Content-Type', '').startswith('application/json'):
            raise StepSignError(res.json().get('message', res.text))
        else:
            res.raise_for_status()

        obj = res.json()

    chain = [x509.load_pem_x509_certificate(str.encode(pem)) for pem in obj['certChain']]
    cert = x509.load_pem_x509_certificate(str.encode(obj['crt']))
    return {
        "chain": chain,
        "cert": cert
    }
