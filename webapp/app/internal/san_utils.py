import ipaddress

from cryptography import x509

SAN_PREFIXES = (
    ("email", x509.RFC822Name, lambda val: x509.RFC822Name(val)),
    ("dns", x509.DNSName, lambda val: x509.DNSName(val)),
    ("ip", x509.IPAddress, lambda val: x509.IPAddress(ipaddress.ip_address(val))),
    ("uri", x509.UniformResourceIdentifier, lambda val: x509.UniformResourceIdentifier(val))
)


def map_san(san: str) -> x509.GeneralName:
    their_prefix, value = san.split(":", 1)

    for prefix, _, factory in SAN_PREFIXES:
        if prefix == their_prefix:
            return factory(value)

    raise ValueError("No such Subject Alternative Name prefix is supported: " + their_prefix)


def canonical_san(san: str) -> str:
    """The form in which unmap_sans() gives the same SAN, e.g. ip:2001:DB8::1 -> ip:2001:db8::1."""
    prefix, _, value = san.partition(":")

    if prefix == "ip":
        try:
            return f"ip:{ipaddress.ip_address(value.strip())}"
        except ValueError:
            pass

    return san


def _describe_other(general_name: x509.GeneralName) -> str:
    if isinstance(general_name, x509.OtherName):
        return f"othername:{general_name.type_id.dotted_string}"

    if isinstance(general_name, x509.DirectoryName):
        return f"dirname:{general_name.value.rfc4514_string()}"

    if isinstance(general_name, x509.RegisteredID):
        return f"rid:{general_name.value.dotted_string}"

    return f"other:{type(general_name).__name__}"


def unmap_sans(cert: x509.Certificate | x509.CertificateSigningRequest, *, strict: bool = True) -> list[str]:
    """
    SANs in TinyPKI's type:value notation. Types that TinyPKI doesn't issue (otherName, directoryName, ...) are
    refused, or with strict=False only described (othername:<oid>, dirname:<name>, rid:<oid>).
    """
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return []

    out = []

    for general_name in san_ext.value:
        for prefix, cls, _ in SAN_PREFIXES:
            if isinstance(general_name, cls):
                out.append(f"{prefix}:{general_name.value}")
                break
        else:
            if strict:
                raise ValueError(f"Unsupported Subject Alternative Name type: "
                                 f"{type(general_name).__name__}: {general_name}")

            out.append(_describe_other(general_name))

    return out
