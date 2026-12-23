"""
The X.509 certificate templates that TinyPKI writes itself, for provisioners configured with a few simple settings.

Whether a provisioner still has such a template isn't stored anywhere. It's recognized by its exact text, so a template
changed by anyone else, with whatever tool, is noticed too.
"""
import json
import re
from typing import Optional, Sequence

from cryptography import x509

# where the subject comes from
STEP_SUBJECT = ".Subject"  # Step CA's default: a Common Name verified by the provisioner
CSR_SUBJECT = ".Insecure.CR.Subject"  # TinyPKI's own provisioner: as in the CSR, may be empty

USAGES = {"server": "serverAuth", "client": "clientAuth"}
NAME_FIELDS = {"organization": "organization", "organizational_unit": "organizationalUnit", "country": "country"}


def _json(value) -> str:
    # the frontend generates the same text with JSON.stringify
    return json.dumps(value, ensure_ascii=False)


def render(source: str, *, usages: Sequence[str] = tuple(USAGES), crl_url: Optional[str] = None,
           **name: Optional[str]) -> str:
    """Without any settings, and with STEP_SUBJECT, it's Step CA's own default template for JWK and ACME provisioners."""
    fixed = "".join(f', "{key}": {_json(name[field])}' for field, key in NAME_FIELDS.items() if name.get(field))
    # with fixed fields, only the Common Name is left of the original subject
    subject = f'{{"commonName": {{{{ toJson {source}.CommonName }}}}{fixed}}}' if fixed else f"{{{{ toJson {source} }}}}"
    usage = ", ".join(_json(value) for key, value in USAGES.items() if key in usages)
    crl = f',\n\t"crlDistributionPoints": [{_json(crl_url)}]' if crl_url else ""

    return (
        '{\n'
        f'\t"subject": {subject},\n'
        '\t"sans": {{ toJson .SANs }},\n'
        '{{- if typeIs "*rsa.PublicKey" .Insecure.CR.PublicKey }}\n'
        '\t"keyUsage": ["keyEncipherment", "digitalSignature"],\n'
        '{{- else }}\n'
        '\t"keyUsage": ["digitalSignature"],\n'
        '{{- end }}\n'
        f'\t"extKeyUsage": [{usage}]{crl}\n'
        '}'
    )


STEP_DEFAULT = render(STEP_SUBJECT)

_STRING = r'"(?:[^"\\\n]|\\.)*"'
_PATTERNS = {field: re.compile(rf'^\t"subject": .*, "{key}": ({_STRING})[,}}]', re.M) for field, key in NAME_FIELDS.items()}
_PATTERNS["crl_url"] = re.compile(rf'^\t"crlDistributionPoints": \[({_STRING})]$', re.M)
_USAGES = re.compile(r'^\t"extKeyUsage": \[(.*)]', re.M)


def recognize(template: str) -> Optional[tuple[str, dict]]:
    """(source of the subject, settings) of a template made by render(); None for any other."""
    try:
        settings = {field: json.loads(match[1]) if (match := pattern.search(template)) else None
                    for field, pattern in _PATTERNS.items()}
    except ValueError:
        return None

    match = _USAGES.search(template)
    settings["usages"] = [key for key, value in USAGES.items() if match and f'"{value}"' in match[1]]

    if not settings["usages"]:
        return None

    # whatever was misread above, or isn't covered by the settings, makes a difference here
    return next(((source, settings) for source in (STEP_SUBJECT, CSR_SUBJECT)
                 if render(source, **settings) == template), None)


def crl_idp_urls(crl_der: bytes) -> list[str]:
    """URLs a CRL names as its Issuing Distribution Point. Certificates have to use one of them, if there are any."""
    try:
        idp = x509.load_der_x509_crl(crl_der).extensions.get_extension_for_class(x509.IssuingDistributionPoint).value
    except x509.ExtensionNotFound:
        return []

    return [n.value for n in (idp.full_name or []) if isinstance(n, x509.UniformResourceIdentifier)]
