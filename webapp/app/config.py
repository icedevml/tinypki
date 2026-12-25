"""
TinyPKI configuration, read from environment variables.

Every variable can instead be read from a file by setting <NAME>_FILE (e.g. TINYPKI_SECRET_FILE), which is how
secrets are passed in the bundled docker compose setup. For local development, variables may also be placed in
webapp/.env.

Required:
    TINYPKI_SECRET           master secret (>= 32 characters); every other key TinyPKI uses is derived from it
    TINYPKI_DATABASE_URL     TinyPKI's own PostgreSQL database, e.g. postgresql://tinypki@db:5432/tinypki
    STEPCA_URL               Step CA, e.g. https://ca:9000
    STEPCA_DATABASE_URL      Step CA's PostgreSQL database; SELECT on x509_certs, x509_certs_data and
                             revoked_x509_certs is enough

Optional: see the definitions below.
"""
import json
import os
import re
from typing import Optional

from dotenv import load_dotenv
from pydantic import TypeAdapter
from sqlalchemy.engine import URL, make_url

from . import secrets_util

load_dotenv(dotenv_path=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".env"))


class ConfigError(RuntimeError):
    pass


def get_env_var(key: str, default: Optional[str] = None, *, required: bool = False) -> Optional[str]:
    """Value of KEY, or the contents of the file named by KEY_FILE. An empty value is the same as none."""
    if os.environ.get(key):
        return os.environ[key]

    path = os.environ.get(key + "_FILE")

    if path:
        try:
            with open(path, "r") as f:
                return f.read().strip()
        except OSError as e:
            raise ConfigError(f"Unable to read {key}_FILE ({path}): {e}")

    if required:
        raise ConfigError(f"Environment variable {key} (or {key}_FILE) is required")

    return default


def strtobool(val: str) -> bool:
    return TypeAdapter(bool).validate_python(val)


def get_env_bool(key: str) -> bool:
    """false unless set. Anything unclear stops TinyPKI from starting instead of being taken for one or the other."""
    value = get_env_var(key, "false")

    try:
        return strtobool(value.strip())
    except ValueError:
        raise ConfigError(f"Incorrect value in {key}: expected true or false, got {value!r}.")


def parse_fingerprint(key: str) -> str:
    data = (get_env_var(key) or "").strip().replace(":", "")

    if not data:
        return ""

    if re.match(r"^[0-9a-fA-F]{64}$", data):
        return data.lower()

    raise ConfigError(f"Incorrect value in {key}: expected empty or a SHA-256 fingerprint (64 hex characters).")


def database_url(key: str) -> URL:
    """
    A database URL from KEY; the password may come separately from KEY_PASSWORD (or KEY_PASSWORD_FILE),
    so that it doesn't have to be part of an environment variable.
    """
    url = make_url(get_env_var(key, required=True))

    if url.drivername == "postgres":
        url = url.set(drivername="postgresql")

    password = get_env_var(key + "_PASSWORD")

    if password:
        url = url.set(password=password)

    return url


# --- logging ---

LOG_LEVEL = get_env_var("LOG_LEVEL", "INFO")
LOG_JSON_FORMAT = strtobool(get_env_var("LOG_JSON_FORMAT", "false"))
LOG_NAME = "tinypki.app_logs"
LOG_NAME_INDEXER = "tinypki.indexer_logs"
LOG_ACCESS_NAME = "tinypki.access_logs"
LOG_INCLUDE_STACK = True

# --- secrets ---

TINYPKI_SECRET = get_env_var("TINYPKI_SECRET", required=True)

if len(TINYPKI_SECRET) < 32:
    raise ConfigError("TINYPKI_SECRET must be at least 32 characters long; generate it with "
                      "`python -m app.cli gen-secrets`.")


def derive_key(purpose: str, length: int = 32) -> bytes:
    """Key for one purpose, derived from the master secret (HKDF-SHA256)."""
    return secrets_util.derive_key(TINYPKI_SECRET, purpose, length)


def derive_token(purpose: str) -> str:
    return secrets_util.derive_token(TINYPKI_SECRET, purpose)


# Shared secret the reverse proxy sends in X-TinyPKI-Proxy, followed by the client certificate (internal/proxy.py);
# derived from the master secret unless set explicitly (print it with `python -m app.cli proxy-token`)
PROXY_AUTH_TOKEN = get_env_var("PROXY_AUTH_TOKEN") or derive_token(secrets_util.PROXY_AUTH_PURPOSE)

if len(PROXY_AUTH_TOKEN) < 16 or any(c.isspace() for c in PROXY_AUTH_TOKEN):
    raise ConfigError("PROXY_AUTH_TOKEN must be at least 16 characters long and can't contain whitespace.")

# --- databases ---

TINYPKI_DATABASE_URL = database_url("TINYPKI_DATABASE_URL")
STEPCA_DATABASE_URL = database_url("STEPCA_DATABASE_URL")
SQLALCHEMY_ECHO = strtobool(get_env_var("SQLALCHEMY_ECHO", "false"))

# --- Step CA ---

STEPCA_URL = get_env_var("STEPCA_URL", required=True).rstrip("/")
# when empty, the fingerprint of Step CA's root is pinned on first contact and stored in the database
STEPCA_FINGERPRINT = parse_fingerprint("STEPCA_FINGERPRINT")

# Subject of the Step CA admin that TinyPKI creates for itself during bootstrap (see app/bootstrap.py)
TINYPKI_STEP_ADMIN_SUBJECT = "tinypki-admin"
# JWK provisioner that bootstrap creates for TinyPKI (its key is held only by TinyPKI)
TINYPKI_MANAGED_PROVISIONER = "tinypki"

# --- TinyPKI ---

# Public URL of TinyPKI, e.g. https://pki.example.lan; used in printed invitation links and as the
# CRL distribution point in certificates issued through TinyPKI's managed provisioner
TINYPKI_PUBLIC_URL = (get_env_var("TINYPKI_PUBLIC_URL") or "").rstrip("/") or None

if TINYPKI_PUBLIC_URL and TINYPKI_PUBLIC_URL.startswith("https://"):
    # as browsers write it; identity providers compare redirect URLs literally
    TINYPKI_PUBLIC_URL = TINYPKI_PUBLIC_URL.removesuffix(":443")

# Where people are sent whose certificate is valid, but doesn't give access to the panel, e.g. an intranet's home page
TINYPKI_LANDING_URL = get_env_var("TINYPKI_LANDING_URL")

if TINYPKI_LANDING_URL and not re.match(r"^https?://", TINYPKI_LANDING_URL):
    raise ConfigError("TINYPKI_LANDING_URL must start with https:// or http://")

# CRL distribution point for certificates issued through TinyPKI's managed provisioner; must equal the Issuing
# Distribution Point in Step CA's CRL (crl.idpURL). Defaults to TINYPKI_PUBLIC_URL + /public/api/crl
TINYPKI_CRL_URL = get_env_var("TINYPKI_CRL_URL") or (TINYPKI_PUBLIC_URL + "/public/api/crl" if TINYPKI_PUBLIC_URL else None)

# Where ACME clients reach Step CA's provisioners (<this>/<name>/directory), when the reverse proxy publishes them, as the
# bundled one does for all but its own provisioner "acme". Otherwise clients connect to STEPCA_URL
TINYPKI_ACME_URL = (get_env_var("TINYPKI_ACME_URL") or "").rstrip("/") or None

if TINYPKI_ACME_URL:
    if not TINYPKI_ACME_URL.startswith("https://"):
        raise ConfigError("TINYPKI_ACME_URL must start with https://")

    TINYPKI_ACME_URL = re.sub(r"^(https://[^/]+):443(?=/|$)", r"\1", TINYPKI_ACME_URL)

# Directory where TinyPKI writes Step CA's root.pem, roots.pem and intermediates.pem on start (verified against
# the pinned root), for the reverse proxy's client certificate verification and ACME. When TINYPKI_PUBLIC_URL's
# hostname is localhost or *.localhost, also server.pem: the proxy's own certificate and key (internal/server_cert.py)
TINYPKI_CA_BUNDLE_DIR = get_env_var("TINYPKI_CA_BUNDLE_DIR")

# Whether the bundled reverse proxy obtains its certificates from a public CA. Otherwise TinyPKI issues the ones for
# services behind it (internal/gateway_config.py)
PUBLIC_ACME = bool(get_env_var("TINYPKI_PUBLIC_ACME"))

# How many certificates per page the API returns
CERTS_PER_PAGE = int(get_env_var("CERTS_PER_PAGE", "100"))

# How long (in seconds) responses of Step CA's public endpoints (CRL, roots, provisioners) are cached; 0 disables the
# cache (failures are still remembered for a few seconds, see internal/cached_upstream.py)
PUBLIC_PROXY_CACHE_INTERVAL = int(get_env_var("PUBLIC_PROXY_CACHE_INTERVAL", "10"))

# How many requests per minute one address may send to the invitation redeeming endpoints (/public/api/redeem/*);
# 0 disables the limit
TINYPKI_REDEEM_RATE_LIMIT = int(get_env_var("TINYPKI_REDEEM_RATE_LIMIT", "30"))

# --- kill switches (internal/features.py) ---

# Turn features off for the whole installation: every request that would use them is refused, whoever sends it
# identity providers with OpenID Connect
DISABLE_OIDC = get_env_bool("TINYPKI_DISABLE_OIDC")
# identity providers with plain OAuth 2.0, e.g. GitHub
DISABLE_OAUTH = get_env_bool("TINYPKI_DISABLE_OAUTH")
# creating and redeeming invitations, also the ones for administrators
DISABLE_INVITATIONS = get_env_bool("TINYPKI_DISABLE_INVITATIONS")
# certificates for signing in alone, without an invitation; invitations can still require signing in
DISABLE_SELF_SERVICE = get_env_bool("TINYPKI_DISABLE_SELF_SERVICE")
# services behind the bundled reverse proxy (internal/gateway.py)
DISABLE_GATEWAY = get_env_bool("TINYPKI_DISABLE_GATEWAY")
# No certificate without a one-time code sent by e-mail or SMS, whatever the invitation or the blueprint says. An
# identity provider vouching for the address doesn't replace the code
REQUIRE_CODE = get_env_bool("TINYPKI_REQUIRE_CODE")

# --- one-time codes that verify an e-mail address or a phone number ---

# E-mail: without TINYPKI_SMTP_HOST, addresses can't be verified
SMTP_HOST = get_env_var("TINYPKI_SMTP_HOST")
# starttls, tls (from the start of the connection) or none
SMTP_SECURITY = get_env_var("TINYPKI_SMTP_SECURITY", "starttls").lower()
SMTP_PORT = int(get_env_var("TINYPKI_SMTP_PORT", {"tls": "465", "none": "25"}.get(SMTP_SECURITY, "587")))
SMTP_USERNAME = get_env_var("TINYPKI_SMTP_USERNAME")
SMTP_PASSWORD = get_env_var("TINYPKI_SMTP_PASSWORD")
# the sender's address, optionally with a name: TinyPKI <pki@example.com>
SMTP_FROM = get_env_var("TINYPKI_SMTP_FROM")

if SMTP_SECURITY not in ("starttls", "tls", "none"):
    raise ConfigError("TINYPKI_SMTP_SECURITY must be starttls, tls or none")

if SMTP_HOST and not SMTP_FROM:
    raise ConfigError("TINYPKI_SMTP_HOST needs TINYPKI_SMTP_FROM, the sender's address")

# SMS through Twilio: without these, phone numbers can't be verified
TWILIO_ACCOUNT_SID = get_env_var("TINYPKI_TWILIO_ACCOUNT_SID")
TWILIO_AUTH_TOKEN = get_env_var("TINYPKI_TWILIO_AUTH_TOKEN")
# a phone number (+48...), a sender name, or the SID of a messaging service (MG...)
TWILIO_FROM = get_env_var("TINYPKI_TWILIO_FROM")
# only for tests
TWILIO_API_URL = get_env_var("TINYPKI_TWILIO_API_URL", "https://api.twilio.com").rstrip("/")

if any((TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM)) \
        and not all((TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM)):
    raise ConfigError("SMS need all of TINYPKI_TWILIO_ACCOUNT_SID, TINYPKI_TWILIO_AUTH_TOKEN and TINYPKI_TWILIO_FROM")

# How often (in seconds) the indexer checks Step CA's database for new rows
TINYPKI_INDEX_INTERVAL = float(get_env_var("TINYPKI_INDEX_INTERVAL", "2"))
# How often (in seconds) the indexer compares all keys, regardless of row counts
TINYPKI_INDEX_RECONCILE_INTERVAL = float(get_env_var("TINYPKI_INDEX_RECONCILE_INTERVAL", "600"))

# Only for development, DON'T ENABLE ON PRODUCTION: assume every request is authenticated as this subject,
# e.g. {"Common Name": "tinyadmin"}
UNSAFE_OVERRIDE_CLIENT_CN = None

if get_env_var("UNSAFE_OVERRIDE_CLIENT_CN"):
    UNSAFE_OVERRIDE_CLIENT_CN = json.loads(get_env_var("UNSAFE_OVERRIDE_CLIENT_CN"))
