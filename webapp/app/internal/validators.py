"""Validation of values received by the API, as pydantic types."""
import ipaddress
import re
from typing import Annotated
from urllib.parse import urlparse

from pydantic import AfterValidator, StringConstraints

from .san_utils import map_san

_DNS_LABEL = r'[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?'
_DNS_RE = re.compile(rf'(\*\.)?{_DNS_LABEL}(\.{_DNS_LABEL})*')
_EMAIL_RE = re.compile(r'[^@\s]+@[^@\s]+\.[^@\s]+')
_DURATION_RE = re.compile(r'[+-]?((\d+\.?\d*|\d*\.\d+)(ns|us|µs|ms|s|m|h))+')


def validate_subject_alt_name(san: str) -> str:
    """A SAN in TinyPKI's type:value notation, e.g. dns:example.com."""
    prefix, sep, value = san.strip().partition(":")
    prefix = prefix.lower()

    if not sep:
        raise ValueError("missing prefix (expected dns:, ip:, email: or uri:)")

    if prefix == "dns":
        if not _DNS_RE.fullmatch(value):
            raise ValueError(f"invalid DNS name '{value}'")
    elif prefix == "ip":
        try:
            # the form certificates and CSRs are compared in
            value = str(ipaddress.ip_address(value))
        except ValueError:
            raise ValueError(f"invalid IP address '{value}'")
    elif prefix == "email":
        if not _EMAIL_RE.fullmatch(value):
            raise ValueError(f"invalid e-mail address '{value}'")
    elif prefix == "uri":
        parsed = urlparse(value)

        if not parsed.scheme or not (parsed.netloc or parsed.path):
            raise ValueError(f"invalid URI '{value}'")
    else:
        raise ValueError(f"unknown prefix '{prefix}' (expected dns:, ip:, email: or uri:)")

    try:
        # anything a certificate can't contain, e.g. letters outside of ASCII
        map_san(f"{prefix}:{value}")
    except ValueError as e:
        raise ValueError(f"'{value}' can't be put into a certificate: {e}")

    return f"{prefix}:{value}"


def validate_go_duration(value: str) -> str:
    if value not in ("0", "+0", "-0") and not _DURATION_RE.fullmatch(value):
        raise ValueError("invalid time duration (expected e.g. -1m or 1h30m)")

    return value


def _san_value(prefix: str):
    def validate(value: str) -> str:
        return validate_subject_alt_name(f"{prefix}:{value}").partition(":")[2]

    return validate


NonEmptyStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
SubjectAltName = Annotated[str, AfterValidator(validate_subject_alt_name)]
GoDuration = Annotated[str, StringConstraints(strip_whitespace=True), AfterValidator(validate_go_duration)]
# the value alone, for requests that name only one DNS name or e-mail address
DNSNameStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1), AfterValidator(_san_value("dns"))]
EmailStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1), AfterValidator(_san_value("email"))]
