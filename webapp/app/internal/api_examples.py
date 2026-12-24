"""
Examples for the API's documentation (/public/docs). They tell one story: janusz@example.com is invited with the
blueprint "employees" and gets the certificate below, which is later revoked. The certificates and the CSR are real, but
belong to a CA made up for this purpose; none of the private keys exist any more.
"""
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

from .exc import TinyPKIErrorReason

SERIAL_NO = "165186461108489596873612347029895562115"
FINGERPRINT = "ee1fd208bf8a34f328cc32d2abb4f6c60d8a2f960fed5c5f0452bf1dcaea1649"
PROVISIONER_ID = "3b1c64a1-4c28-4ea9-9934-a8183d3467d7"
ISSUED_AT = "2026-02-26T14:42:14"
EXPIRES_AT = "2027-02-26T14:43:14"
REVOKED_AT = "2026-06-01T08:15:42"

REDEEM_CODE = "WXFB-ADTM-E8LE-F3EE-Z73R"
# shortened: a complete one would be a secret, even if it's of no use
REDEEM_TOKEN = "eyJhbGciOiJBMjU2R0NNS1ciLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoi...Q.fK3v...9w.x8Zr...Lg.pT5n...2c.Yb1q...8A"
PKCS12 = "MIIJAQIBAzCCCMcGCSqGSIb3DQEHAaCCCLgEggi0MIIIsDCCA2cGCSqGSIb3DQEHBqCCA1gwggNUAgEAMIIDTQYJKoZIhvcNAQcB..."

ROOT_PEM = """\
-----BEGIN CERTIFICATE-----
MIIB2TCCAV6gAwIBAgIQTb4meac7IUMsmRGT9VLQzTAKBggqhkjOPQQDAzAsMRAw
DgYDVQQKDAdUaW55UEtJMRgwFgYDVQQDDA9UaW55UEtJIFJvb3QgQ0EwHhcNMjYw
MTA1MDkwMDAwWhcNMzYwMTAzMDkwMDAwWjAsMRAwDgYDVQQKDAdUaW55UEtJMRgw
FgYDVQQDDA9UaW55UEtJIFJvb3QgQ0EwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAQS
LROYfAaukazPM/2Adv4N4iRsgYyT2jfBVOLipXm8QGQdgrikSOraleAhzBVDFTQK
+mippiNnWELNGFdm+me6WhY/Alg3QFruQG83OQihhqs9X66gr/nPcTc/LUxHlTWj
RTBDMA4GA1UdDwEB/wQEAwIBBjASBgNVHRMBAf8ECDAGAQH/AgEBMB0GA1UdDgQW
BBQjmzq27cdkXdMIQNZtfbb3QJ9YRjAKBggqhkjOPQQDAwNpADBmAjEA2CTVn4l4
HAOoHhX2/+Ioc39wnvt/JtLapMXgpSWiWoSoDa3JHCXzHWt/kDBeBp9/AjEAwb2K
YCQzk2a35xaxXm6V+zcAKrN6YoWomrPT6hi6sr3pj9EDuu1J7oBm6S34rWNq
-----END CERTIFICATE-----
"""

INTERMEDIATE_PEM = """\
-----BEGIN CERTIFICATE-----
MIICAjCCAYegAwIBAgIQIsluGr77nQQ1pqoMdT8wwzAKBggqhkjOPQQDAzAsMRAw
DgYDVQQKDAdUaW55UEtJMRgwFgYDVQQDDA9UaW55UEtJIFJvb3QgQ0EwHhcNMjYw
MTA1MDkwMDAwWhcNMzYwMTAzMDkwMDAwWjA0MRAwDgYDVQQKDAdUaW55UEtJMSAw
HgYDVQQDDBdUaW55UEtJIEludGVybWVkaWF0ZSBDQTB2MBAGByqGSM49AgEGBSuB
BAAiA2IABArBUWvvvbdyJG+N2b981vqhyADKirYgjGNZex8nrlAHFDaVn62dorWg
M871ZO9v6QQbJqiaizs3+ft66KEfzZHBMdd2njjCjUi8mjTM1j7tYmqmxldc+2Zl
s2lBliuLyaNmMGQwDgYDVR0PAQH/BAQDAgEGMBIGA1UdEwEB/wQIMAYBAf8CAQAw
HQYDVR0OBBYEFBtOUC2loSlCSkYuRs38jZDU7e9BMB8GA1UdIwQYMBaAFCObOrbt
x2Rd0whA1m19tvdAn1hGMAoGCCqGSM49BAMDA2kAMGYCMQDQaDzUIpIq5upm9/wI
nGz0Su/9LcpEOSQdCpQZn1QajdLDz1ZdKYtLq+Ua7G3rmiMCMQCKsM5YnbVftmz2
sru/Kc/BbADbGteZHqF3bdctrAQ/y/3Mk7WJrc/Acv8fuiVY7pU=
-----END CERTIFICATE-----
"""

CERT_PEM = """\
-----BEGIN CERTIFICATE-----
MIICjDCCAhKgAwIBAgIQfEXBU9hDTsHMHL605bTDgzAKBggqhkjOPQQDAzA0MRAw
DgYDVQQKDAdUaW55UEtJMSAwHgYDVQQDDBdUaW55UEtJIEludGVybWVkaWF0ZSBD
QTAeFw0yNjAyMjYxNDQyMTRaFw0yNzAyMjYxNDQzMTRaMAAwdjAQBgcqhkjOPQIB
BgUrgQQAIgNiAATnP4oE+na/uGlWyEnAbJo4S3bVRSinl7l5wyjy4zY6Av8A2xL2
IaLwMInyGn81gQC/2r0K3+17jB/ITi72EgqxDssmwX4SdbSHI7bwaMTfJf3Py0lL
YeX9i/zBN1nV6gejggEbMIIBFzAOBgNVHQ8BAf8EBAMCB4AwHQYDVR0lBBYwFAYI
KwYBBQUHAwEGCCsGAQUFBwMCMB0GA1UdDgQWBBRfe2qvuf4MFEnx9OxYG5M/iaTL
qjAfBgNVHSMEGDAWgBQbTlAtpaEpQkpGLkbN/I2Q1O3vQTAgBgNVHREBAf8EFjAU
gRJqYW51c3pAZXhhbXBsZS5jb20wNwYDVR0fBDAwLjAsoCqgKIYmaHR0cHM6Ly9w
a2kuZXhhbXBsZS5jb20vcHVibGljL2FwaS9jcmwwSwYMKwYBBAGCpGTGKEABBDsw
OQIBAQQHdGlueXBraQQrc2hGYnpXamF3cHl5Y29NWWVUSWhnUTdnb0FhYkw2ZEwz
TU5KX29zeUVVczAKBggqhkjOPQQDAwNoADBlAjEAtYyCa/2jxSHEy32ugwZhYQQZ
J7kviAa+XVeSZlFU2/U/tH4jmanKnW1lliiNc9NFAjBkh+79FKz2xfhPY9ujwdkl
WEocvPz4UidwVrpIRNM0CIr1W8A+WQKWr2PLwJw50Fk=
-----END CERTIFICATE-----
"""

CSR_PEM = """\
-----BEGIN CERTIFICATE REQUEST-----
MIIBKDCBrwIBADAAMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE5z+KBPp2v7hpVshJ
wGyaOEt21UUop5e5ecMo8uM2OgL/ANsS9iGi8DCJ8hp/NYEAv9q9Ct/te4wfyE4u
9hIKsQ7LJsF+EnW0hyO28GjE3yX9z8tJS2Hl/Yv8wTdZ1eoHoDAwLgYJKoZIhvcN
AQkOMSEwHzAdBgNVHREEFjAUgRJqYW51c3pAZXhhbXBsZS5jb20wCgYIKoZIzj0E
AwMDaAAwZQIxAMXlPm+EXgYpjIEpI0N/uQKsWGkWPjuxjugtlVOXQNLdmc/cVy4t
/6G+8Wf1Gp8BFgIwUEA7U+3NaMZ5t5FaGzJM5H/Qa5xDN02m7MjQDEnnF5eWeY5Z
0OkElIL/npf0rqs6
-----END CERTIFICATE REQUEST-----
"""

PROVISIONER_JWK = """{
    "kty": "EC",
    "use": "sig",
    "alg": "ES384",
    "kid": "shFbzWjawpyycoMYeTIhgQ7goAabL6dL3MNJ_osyEUs",
    "crv": "P-384",
    "x": "TV1sYwPRVxD3UTf1k7watjrOZLkrTyADomDsyaxk7RfrUbwq7s1n5HfmNY550bXR",
    "y": "Wrf9WM2n9lw0nyZgB1FeGBDNDudmt77jkdK1Jc-kUCKdyXPClG6o_S0WWMCJMtN2"
}"""
# shortened, so that nobody creates a provisioner with a key from the documentation
ENCRYPTED_KEY = "eyJhbGciOiJQQkVTMi1IUzI1NitBMTI4S1ciLCJjdHkiOiJqd2sranNvbiIsImVuYyI6IkEyNTZHQ00iLCJwMmMiOjYwMDAwMC...m4RR5Mllj"

X509_TEMPLATE = """{
	"subject": {{ toJson .Subject }},
	"sans": {{ toJson .SANs }},
	"keyUsage": ["digitalSignature"],
	"extKeyUsage": ["serverAuth", "clientAuth"]
}"""


# --- errors ---

class ErrorInfo(BaseModel):
    code: str = Field(description="Stable identifier of the reason", examples=["OBJECT_NOT_FOUND"])
    message: str = Field(description="Explanation for people", examples=["Object not found."])


class ErrorResponse(BaseModel):
    error: ErrorInfo


class DetailResponse(BaseModel):
    detail: str = Field(examples=["Blueprint not found"])


type ErrorReason = TinyPKIErrorReason | tuple[TinyPKIErrorReason, str]


def _add(responses: dict, status: int, model: type[BaseModel], name: str, message: str, value: Any) -> None:
    response = responses.setdefault(status, {
        "model": model, "description": message, "content": {"application/json": {"examples": {}}}})
    examples = response["content"]["application/json"]["examples"]

    if examples and name not in examples:
        response["description"] = "One of the errors in the examples"

    examples[name] = {"summary": message, "value": value}


def errors(*reasons: tuple[int, ErrorReason]) -> dict[int, dict]:
    """`responses` of an endpoint: HTTP status and reason, or reason and a more specific message."""
    responses: dict[int, dict] = {}

    for status, item in reasons:
        reason, message = (item, item.value) if isinstance(item, Enum) else item
        _add(responses, status, ErrorResponse, reason.name, message,
             {"error": {"code": reason.name, "message": message}})

    return responses


def detail_errors(*messages: tuple[int, str]) -> dict[int, dict]:
    """The same for endpoints that answer with FastAPI's HTTPException."""
    responses: dict[int, dict] = {}

    for number, (status, message) in enumerate(messages):
        _add(responses, status, DetailResponse, f"error{number + 1}", message, {"detail": message})

    return responses


# what every endpoint that needs a client certificate can answer with
AUTH_ERRORS = errors(
    (401, TinyPKIErrorReason.AUTH_NO_CLIENT_CERT),
    (401, TinyPKIErrorReason.CLIENT_CERT_EXPIRED),
    (401, TinyPKIErrorReason.CLIENT_CERT_REVOKED),
    (403, TinyPKIErrorReason.AUTH_NOT_ADMIN),
    (403, TinyPKIErrorReason.CROSS_SITE_REQUEST),
    (503, TinyPKIErrorReason.INDEX_STALE),
)

VALIDATION_ERROR = {"detail": [{
    "type": "value_error",
    "loc": ["body", "not_after"],
    "msg": "Value error, invalid duration (expected a number and a unit: m, h, d or y, e.g. 12h or 90d)",
    "input": "a week",
    "ctx": {"error": {}},
}]}


def examples(**values: tuple[str, dict]) -> dict:
    """`openapi_examples` of a request body: name=(summary, value)."""
    return {name: {"summary": summary, "value": value} for name, (summary, value) in values.items()}
