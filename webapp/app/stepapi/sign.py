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
from ..config import TINYPKI_STEP_CA_URL, TINYPKI_DISALLOWED_NAMES
from ..internal.exc import InvalidCSR
from ..internal.key_spec import KeySpec
from ..internal.san_utils import map_san, unmap_sans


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
        obj = load_pem_x509_csr(data.encode("ascii"))

        # verify whether the CSR conforms with the key spec
        key_spec = KeySpec.from_string(required_key_algorithm)
        key_spec.verify_csr(obj)

        # extract CN/SANS
        cn_arr = obj.subject.get_attributes_for_oid(NameOID.COMMON_NAME)

        if required_cn is not None:
            if not cn_arr or len(cn_arr) != 1 or not cn_arr[0].value:
                raise InvalidCSR("Expected a single Subject Common Name attribute with a non-empty value.")

            cn = cn_arr[0].value

            # verify CN/SANS match with what we expect
            if required_cn != cn:
                raise InvalidCSR("The CSR doesn't contain the expected Common Name.")
        else:
            if cn_arr:
                raise InvalidCSR("Expected empty Subject (with no values at all).")

            cn = None

        sans = unmap_sans(obj)

        if set(required_sans) != set(sans):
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
    """Sign a certificate for an end user; refuses names listed in TINYPKI_DISALLOWED_NAMES."""
    sans_vals = [v.partition(":")[2] for v in sans]

    if cn in TINYPKI_DISALLOWED_NAMES:
        raise RuntimeError("Refusing to issue certificate. Subject Common Name is on the "
                           "TINYPKI_DISALLOWED_NAMES list.")

    if any((san_val in TINYPKI_DISALLOWED_NAMES) for san_val in sans_vals):
        raise RuntimeError("Refusing to issue certificate. Some subject alternative names "
                           "are on the TINYPKI_DISALLOWED_NAMES list.")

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
        "aud": TINYPKI_STEP_CA_URL + "/1.0/sign",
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
        res = await client.post(TINYPKI_STEP_CA_URL + '/1.0/sign',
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
