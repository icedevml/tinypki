"""Everything a certificate contains, in readable form: the counterpart of `openssl x509 -text`."""
from typing import Iterable, Iterator, Optional

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import ExtensionOID
from pydantic import BaseModel, Field


class SignatureAlgorithm(BaseModel):
    name: str = Field(examples=["ecdsa-with-SHA256"])
    oid: str = Field(examples=["1.2.840.10045.4.3.2"])
    parameters: list[str] = Field(examples=[[]], description="For RSA-PSS: hash, mask and salt length")


class KeyParameter(BaseModel):
    name: str = Field(examples=["NIST curve"])
    value: str = Field(examples=["P-384"])


class PublicKeyDetails(BaseModel):
    algorithm: str = Field(examples=["id-ecPublicKey"])
    oid: str = Field(examples=["1.2.840.10045.2.1"])
    size: Optional[int] = Field(examples=[384], description="In bits; null if TinyPKI doesn't support the algorithm")
    parameters: list[KeyParameter] = Field(description="Curve and public point, modulus and exponent, or the raw key")


class ExtensionDetails(BaseModel):
    oid: str = Field(examples=["2.5.29.15"])
    name: str = Field(examples=["X509v3 Key Usage"])
    critical: bool = Field(examples=[True])
    value: list[str] = Field(examples=[["Digital Signature"]],
                             description="Lines of text; hex bytes of the DER value if the extension isn't known")


class CertificateDetails(BaseModel):
    version: int = Field(examples=[3])
    serial_hex: str = Field(description="The serial number in hex")
    signature_algorithm: SignatureAlgorithm
    public_key: PublicKeyDetails
    extensions: list[ExtensionDetails]
    signature: str = Field(description="Signature value in hex")


STEP_PROVISIONER_OID = "1.3.6.1.4.1.37476.9000.64.1"
_STEP_PROVISIONER_TYPES = ("noop", "JWK", "OIDC", "GCP", "AWS", "Azure", "ACME", "X5C", "K8sSA", "SSHPOP", "SCEP",
                           "Nebula", "Wire")

_KEY_ALGORITHMS = {
    "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.113549.1.1.10": "rsassaPss",
    "1.2.840.10045.2.1": "id-ecPublicKey",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "1.3.101.112": "ED25519",
    "1.3.101.113": "ED448",
}

# OpenSSL's names: ASN.1 OID, NIST name
_CURVES = {
    "secp192r1": ("prime192v1", "P-192"),
    "secp224r1": ("secp224r1", "P-224"),
    "secp256r1": ("prime256v1", "P-256"),
    "secp384r1": ("secp384r1", "P-384"),
    "secp521r1": ("secp521r1", "P-521"),
}

_EXTENSIONS = {
    ExtensionOID.BASIC_CONSTRAINTS.dotted_string: "X509v3 Basic Constraints",
    ExtensionOID.KEY_USAGE.dotted_string: "X509v3 Key Usage",
    ExtensionOID.EXTENDED_KEY_USAGE.dotted_string: "X509v3 Extended Key Usage",
    ExtensionOID.SUBJECT_KEY_IDENTIFIER.dotted_string: "X509v3 Subject Key Identifier",
    ExtensionOID.AUTHORITY_KEY_IDENTIFIER.dotted_string: "X509v3 Authority Key Identifier",
    ExtensionOID.SUBJECT_ALTERNATIVE_NAME.dotted_string: "X509v3 Subject Alternative Name",
    ExtensionOID.ISSUER_ALTERNATIVE_NAME.dotted_string: "X509v3 Issuer Alternative Name",
    ExtensionOID.CRL_DISTRIBUTION_POINTS.dotted_string: "X509v3 CRL Distribution Points",
    ExtensionOID.FRESHEST_CRL.dotted_string: "X509v3 Freshest CRL",
    ExtensionOID.CERTIFICATE_POLICIES.dotted_string: "X509v3 Certificate Policies",
    ExtensionOID.NAME_CONSTRAINTS.dotted_string: "X509v3 Name Constraints",
    ExtensionOID.POLICY_CONSTRAINTS.dotted_string: "X509v3 Policy Constraints",
    ExtensionOID.INHIBIT_ANY_POLICY.dotted_string: "X509v3 Inhibit Any Policy",
    ExtensionOID.AUTHORITY_INFORMATION_ACCESS.dotted_string: "Authority Information Access",
    ExtensionOID.SUBJECT_INFORMATION_ACCESS.dotted_string: "Subject Information Access",
    ExtensionOID.TLS_FEATURE.dotted_string: "TLS Feature",
    ExtensionOID.OCSP_NO_CHECK.dotted_string: "OCSP No Check",
    ExtensionOID.PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS.dotted_string: "CT Precertificate SCTs",
    ExtensionOID.PRECERT_POISON.dotted_string: "CT Precertificate Poison",
    STEP_PROVISIONER_OID: "Step CA Provisioner",
}

_KEY_USAGES = (
    ("digital_signature", "Digital Signature"),
    ("content_commitment", "Non Repudiation"),
    ("key_encipherment", "Key Encipherment"),
    ("data_encipherment", "Data Encipherment"),
    ("key_agreement", "Key Agreement"),
    ("key_cert_sign", "Certificate Sign"),
    ("crl_sign", "CRL Sign"),
)

_EXTENDED_KEY_USAGES = {
    "1.3.6.1.5.5.7.3.1": "TLS Web Server Authentication",
    "1.3.6.1.5.5.7.3.2": "TLS Web Client Authentication",
    "1.3.6.1.5.5.7.3.3": "Code Signing",
    "1.3.6.1.5.5.7.3.4": "E-mail Protection",
    "1.3.6.1.5.5.7.3.8": "Time Stamping",
    "1.3.6.1.5.5.7.3.9": "OCSP Signing",
    "1.3.6.1.4.1.311.20.2.2": "Microsoft Smartcard Login",
    "1.3.6.1.5.2.3.4": "PKINIT Client Auth",
    "1.3.6.1.5.2.3.5": "Signing KDC Response",
    "2.5.29.37.0": "Any Extended Key Usage",
}

_ACCESS_METHODS = {
    "1.3.6.1.5.5.7.48.1": "OCSP",
    "1.3.6.1.5.5.7.48.2": "CA Issuers",
    "1.3.6.1.5.5.7.48.3": "AD Time Stamping",
    "1.3.6.1.5.5.7.48.5": "CA Repository",
}


def _hex(data: bytes) -> str:
    return data.hex(":").upper()


def _int_hex(value: int) -> str:
    return _hex(value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big"))


# --- DER, for what cryptography doesn't decode ---

def _read_der(data: bytes) -> Iterator[tuple[int, bytes]]:
    """Tags and contents of consecutive DER values (low tag numbers only, which is all that certificates use)."""
    pos = 0

    while pos < len(data):
        if pos + 2 > len(data):
            raise ValueError("truncated DER")

        tag, length, pos = data[pos], data[pos + 1], pos + 2

        if length & 0x80:
            size = length & 0x7f
            length, pos = int.from_bytes(data[pos:pos + size], "big"), pos + size

        if pos + length > len(data):
            raise ValueError("truncated DER")

        yield tag, data[pos:pos + length]
        pos += length


def _decode_oid(data: bytes) -> str:
    numbers, value = [], 0

    for byte in data:
        value = value << 7 | byte & 0x7f

        if not byte & 0x80:
            numbers.append(value)
            value = 0

    first = min(numbers[0] // 40, 2)
    return ".".join(map(str, (first, numbers[0] - 40 * first, *numbers[1:])))


def _raw_extensions(cert: x509.Certificate) -> list[tuple[str, bool, bytes]]:
    """OID, critical and the DER value of every extension, also of malformed ones."""
    _, tbs = next(_read_der(cert.tbs_certificate_bytes))
    wrapped = next((content for tag, content in _read_der(tbs) if tag == 0xa3), None)

    if not wrapped:
        return []

    result = []

    for _, extension in _read_der(next(_read_der(wrapped))[1]):
        fields = list(_read_der(extension))
        critical = any(tag == 0x01 and content != b"\0" for tag, content in fields)
        result.append((_decode_oid(fields[0][1]), critical, fields[-1][1]))

    return result


def _step_provisioner(der: bytes) -> list[str]:
    """SEQUENCE {type INTEGER, name OCTET STRING, credentialID OCTET STRING, keyValuePairs SEQUENCE OF UTF8String}"""
    (_, type_), (_, name), (_, credential), *rest = _read_der(next(_read_der(der))[1])
    number = int.from_bytes(type_, "big")
    lines = [
        f"Type: {_STEP_PROVISIONER_TYPES[number] if number < len(_STEP_PROVISIONER_TYPES) else number}",
        f"Name: {name.decode('utf-8', errors='replace')}",
    ]

    if credential:
        lines.append(f"Credential ID: {credential.decode('utf-8', errors='replace')}")

    if rest:
        pairs = [content.decode("utf-8", errors="replace") for _, content in _read_der(rest[0][1])]
        lines += [f"{key}: {value}" for key, value in zip(pairs[::2], pairs[1::2])]

    return lines


# --- extensions ---

def _general_name(name: x509.GeneralName) -> str:
    match name:
        case x509.DNSName():
            return f"DNS:{name.value}"
        case x509.RFC822Name():
            return f"email:{name.value}"
        case x509.UniformResourceIdentifier():
            return f"URI:{name.value}"
        case x509.IPAddress():
            return f"IP Address:{name.value}"
        case x509.DirectoryName():
            return f"DirName:{name.value.rfc4514_string()}"
        case x509.RegisteredID():
            return f"Registered ID:{name.value.dotted_string}"
        case x509.OtherName():
            return f"othername:{name.type_id.dotted_string}:{_hex(name.value)}"

    return str(name)


def _names(names: Iterable[x509.GeneralName]) -> str:
    return ", ".join(map(_general_name, names))


def _distribution_points(points: Iterable[x509.DistributionPoint]) -> list[str]:
    lines = []

    for point in points:
        if point.full_name:
            lines.append(f"Full Name: {_names(point.full_name)}")

        if point.relative_name:
            lines.append(f"Relative Name: {point.relative_name.rfc4514_string()}")

        if point.reasons:
            lines.append(f"Reasons: {', '.join(sorted(r.value for r in point.reasons))}")

        if point.crl_issuer:
            lines.append(f"CRL Issuer: {_names(point.crl_issuer)}")

    return lines


def _policies(policies: Iterable[x509.PolicyInformation]) -> list[str]:
    lines = []

    for policy in policies:
        oid = policy.policy_identifier.dotted_string
        lines.append(f"Policy: {'X509v3 Any Policy' if oid == '2.5.29.32.0' else oid}")

        for qualifier in policy.policy_qualifiers or []:
            if isinstance(qualifier, str):
                lines.append(f"CPS: {qualifier}")
                continue

            if qualifier.notice_reference:
                numbers = ", ".join(map(str, qualifier.notice_reference.notice_numbers))
                lines.append(f"User Notice: {qualifier.notice_reference.organization}, numbers: {numbers}")

            if qualifier.explicit_text:
                lines.append(f"User Notice: {qualifier.explicit_text}")

    return lines


def _timestamps(timestamps: Iterable) -> list[str]:
    lines = []

    for sct in timestamps:
        lines += [
            f"Signed Certificate Timestamp: version {sct.version.name}",
            f"Log ID: {_hex(sct.log_id)}",
            f"Timestamp: {sct.timestamp.isoformat(sep=' ', timespec='milliseconds')} UTC",
            f"Extensions: {_hex(sct.extension_bytes) if sct.extension_bytes else 'none'}",
            f"Signature: {sct.signature_algorithm.name.lower()}-with-{sct.signature_hash_algorithm.name.upper()} "
            f"{_hex(sct.signature)}",
        ]

    return lines


def _extension_lines(value: x509.ExtensionType) -> Optional[list[str]]:
    """None if there's no better way to show it than its bytes."""
    match value:
        case x509.BasicConstraints():
            limit = "" if value.path_length is None else f", pathlen:{value.path_length}"
            return [f"CA:{str(value.ca).upper()}{limit}"]
        case x509.KeyUsage():
            usages = [label for name, label in _KEY_USAGES if getattr(value, name)]

            # these can only be read when there is a key agreement
            if value.key_agreement:
                usages += [label for name, label in (("encipher_only", "Encipher Only"), ("decipher_only", "Decipher Only"))
                           if getattr(value, name)]

            return [", ".join(usages)]
        case x509.ExtendedKeyUsage():
            return [", ".join(_EXTENDED_KEY_USAGES.get(u.dotted_string, u.dotted_string) for u in value)]
        case x509.SubjectKeyIdentifier():
            return [_hex(value.digest)]
        case x509.AuthorityKeyIdentifier():
            lines = [_hex(value.key_identifier)] if value.key_identifier else []

            if value.authority_cert_issuer:
                lines.append(_names(value.authority_cert_issuer))

            if value.authority_cert_serial_number is not None:
                lines.append(f"serial:{_int_hex(value.authority_cert_serial_number)}")

            return lines
        case x509.SubjectAlternativeName() | x509.IssuerAlternativeName():
            return [_general_name(name) for name in value]
        case x509.CRLDistributionPoints() | x509.FreshestCRL():
            return _distribution_points(value)
        case x509.AuthorityInformationAccess() | x509.SubjectInformationAccess():
            return [f"{_ACCESS_METHODS.get(d.access_method.dotted_string, d.access_method.dotted_string)} - "
                    f"{_general_name(d.access_location)}" for d in value]
        case x509.CertificatePolicies():
            return _policies(value)
        case x509.NameConstraints():
            return [f"{label}: {_general_name(name)}" for label, names in (("Permitted", value.permitted_subtrees),
                                                                           ("Excluded", value.excluded_subtrees))
                    for name in names or []]
        case x509.PolicyConstraints():
            return [f"{label}:{number}" for label, number in (
                ("Require Explicit Policy", value.require_explicit_policy),
                ("Inhibit Policy Mapping", value.inhibit_policy_mapping)) if number is not None]
        case x509.InhibitAnyPolicy():
            return [str(value.skip_certs)]
        case x509.TLSFeature():
            return [", ".join(feature.name for feature in value)]
        case x509.PrecertificateSignedCertificateTimestamps():
            return _timestamps(value)
        case x509.OCSPNoCheck() | x509.PrecertPoison():
            return ["NULL"]

    return None


def _describe_extensions(cert: x509.Certificate) -> list[ExtensionDetails]:
    try:
        known = {e.oid.dotted_string: e.value for e in cert.extensions}
    except (ValueError, x509.DuplicateExtension, UnsupportedAlgorithm):
        # one malformed extension makes all of them unreadable, but their bytes can still be shown
        known = {}

    result = []

    for oid, critical, der in _raw_extensions(cert):
        lines = None

        try:
            if oid == STEP_PROVISIONER_OID:
                lines = _step_provisioner(der)
            elif oid in known:
                lines = _extension_lines(known[oid])
        except (ValueError, StopIteration):
            pass

        result.append(ExtensionDetails(oid=oid, name=_EXTENSIONS.get(oid, oid), critical=critical,
                                       value=[_hex(der)] if lines is None else lines))

    return result


# --- key and signature ---

def _describe_public_key(cert: x509.Certificate) -> PublicKeyDetails:
    oid = cert.public_key_algorithm_oid.dotted_string
    size, parameters = None, []

    try:
        key = cert.public_key()
    except (ValueError, UnsupportedAlgorithm):
        key = None

    if isinstance(key, ec.EllipticCurvePublicKey):
        name, nist = _CURVES.get(key.curve.name, (key.curve.name, None))
        size = key.key_size
        parameters = [("Public point", _hex(key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))),
                      ("ASN1 OID", name), *([("NIST curve", nist)] if nist else [])]
    elif isinstance(key, rsa.RSAPublicKey):
        numbers = key.public_numbers()
        size = key.key_size
        parameters = [("Modulus", _int_hex(numbers.n)), ("Exponent", f"{numbers.e} (0x{numbers.e:x})")]
    elif key is not None:
        try:
            raw = key.public_bytes(Encoding.Raw, PublicFormat.Raw)
            size = {"1.3.101.112": 256, "1.3.101.113": 456}.get(oid, len(raw) * 8)
            parameters = [("Public key", _hex(raw))]
        except (ValueError, TypeError):
            pass

    return PublicKeyDetails(algorithm=_KEY_ALGORITHMS.get(oid, oid), oid=oid, size=size,
                            parameters=[KeyParameter(name=n, value=v) for n, v in parameters])


def _signature_parameters(cert: x509.Certificate) -> list[str]:
    try:
        parameters = cert.signature_algorithm_parameters
        hash_algorithm = cert.signature_hash_algorithm
    except (ValueError, UnsupportedAlgorithm):
        return []

    if not isinstance(parameters, padding.PSS):
        return []

    return [f"Hash Algorithm: {hash_algorithm.name}",
            f"Mask Algorithm: mgf1 with {parameters.mgf._algorithm.name}",  # noqa: it has no public attribute
            f"Salt Length: {parameters._salt_length}"]  # noqa


def describe_certificate(cert: x509.Certificate) -> CertificateDetails:
    oid = cert.signature_algorithm_oid

    return CertificateDetails(
        version=cert.version.value + 1,
        serial_hex=_int_hex(cert.serial_number),
        signature_algorithm=SignatureAlgorithm(
            name=oid.dotted_string if oid._name == "Unknown OID" else oid._name, oid=oid.dotted_string,  # noqa
            parameters=_signature_parameters(cert)),
        public_key=_describe_public_key(cert),
        extensions=_describe_extensions(cert),
        signature=_hex(cert.signature),
    )
