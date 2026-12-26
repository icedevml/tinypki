"""Validation of values received by the API, as pydantic types."""
import ipaddress
import re
from typing import Annotated
from urllib.parse import urlparse

from pydantic import AfterValidator, StringConstraints

from .duration import parse_duration
from .san_utils import map_san

_DNS_LABEL = r'[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?'
MAX_DNS_NAME = 253
_DNS_RE = re.compile(rf'(\*\.)?{_DNS_LABEL}(\.{_DNS_LABEL})*')
# Stricter than the standard: only addresses that mean the same to every program. In others, an e-mail program can find another
# recipient, e.g. in a quoted name, a group ("a:b@example.com") or an encoded word ("=?utf-8?q?...?=", see is_email).
_ATOM = r"[a-zA-Z0-9!#$%&'*+/=?^_`{|}~\-]+"
_EMAIL_RE = re.compile(rf'{_ATOM}(\.{_ATOM})*@{_DNS_LABEL}(\.{_DNS_LABEL})+')
_DURATION_RE = re.compile(r'[+-]?((\d+\.?\d*|\d*\.\d+)(ns|us|µs|ms|s|m|h))+')


def is_email(value: str) -> bool:
    return bool(_EMAIL_RE.fullmatch(value)) and "=?" not in value


def validate_subject_alt_name(san: str) -> str:
    """A SAN in TinyPKI's type:value notation, e.g. dns:example.com."""
    prefix, sep, value = san.strip().partition(":")
    prefix = prefix.lower()

    if not sep:
        raise ValueError("missing prefix (expected dns:, ip:, email: or uri:)")

    if prefix == "dns":
        if not _DNS_RE.fullmatch(value):
            raise ValueError(f"invalid DNS name '{value}'")
        if len(value) > MAX_DNS_NAME:
            raise ValueError(f"the DNS name is longer than {MAX_DNS_NAME} characters")
    elif prefix == "ip":
        try:
            # the form certificates and CSRs are compared in
            value = str(ipaddress.ip_address(value))
        except ValueError:
            raise ValueError(f"invalid IP address '{value}'")
    elif prefix == "email":
        if not is_email(value):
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


MAX_DURATION = "100y"


def validate_duration(value: str) -> str:
    try:
        seconds = parse_duration(value)
    except ValueError:
        raise ValueError("invalid duration (expected a number and a unit: m, h, d or y, e.g. 12h or 90d)")

    if not 0 < seconds <= parse_duration(MAX_DURATION):
        raise ValueError(f"the duration must be greater than 0 and at most {MAX_DURATION}")

    return value


def _san_value(prefix: str):
    def validate(value: str) -> str:
        return validate_subject_alt_name(f"{prefix}:{value}").partition(":")[2]

    return validate


def validate_phone_number(value: str) -> str:
    number = re.sub(r"[\s().-]", "", value)

    if not re.fullmatch(r"\+[1-9]\d{7,14}", number):
        raise ValueError("invalid phone number (expected the international form, e.g. +48 123 456 789)")

    return number


NonEmptyStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
SubjectAltName = Annotated[str, AfterValidator(validate_subject_alt_name)]
GoDuration = Annotated[str, StringConstraints(strip_whitespace=True), AfterValidator(validate_go_duration)]
# TinyPKI's own durations: Go's notation with days and years added (internal/duration.py)
Duration = Annotated[str, StringConstraints(strip_whitespace=True), AfterValidator(validate_duration)]
# the value alone, for requests that name only one DNS name or e-mail address
DNSNameStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1), AfterValidator(_san_value("dns"))]
EmailStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1), AfterValidator(_san_value("email"))]
PhoneNumber = Annotated[str, AfterValidator(validate_phone_number)]
