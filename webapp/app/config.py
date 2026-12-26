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


# Shared secrets in X-TinyPKI-Proxy, followed by the client certificate (internal/proxy.py): the one of the panel's reverse
# proxy, and the one of the DMZ, which can't use the panel's API with it. Derived from the master secret unless set explicitly
PROXY_AUTH_TOKEN = get_env_var("PROXY_AUTH_TOKEN") or derive_token(secrets_util.PROXY_AUTH_PURPOSE)
DMZ_AUTH_TOKEN = get_env_var("DMZ_AUTH_TOKEN") or derive_token(secrets_util.DMZ_AUTH_PURPOSE)

for _name, _token in (("PROXY_AUTH_TOKEN", PROXY_AUTH_TOKEN), ("DMZ_AUTH_TOKEN", DMZ_AUTH_TOKEN)):
    if len(_token) < 16 or any(c.isspace() for c in _token):
        raise ConfigError(f"{_name} must be at least 16 characters long and can't contain whitespace.")

if PROXY_AUTH_TOKEN == DMZ_AUTH_TOKEN:
    raise ConfigError("PROXY_AUTH_TOKEN and DMZ_AUTH_TOKEN must be different: the extranet must not get the panel's.")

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

def get_env_url(name: str) -> str | None:
    url = (get_env_var(name) or "").rstrip("/")
    # as browsers write it; identity providers compare redirect URLs literally
    return (url.removesuffix(":443") if url.startswith("https://") else url) or None


# The extranet: the portal, where collaborators get their certificates, e.g. https://pki.example.com. Used in invitation links, as
# the address that identity providers send users back to, and as the CRL distribution point in certificates issued through
# TinyPKI's managed provisioner
TINYPKI_PUBLIC_URL = get_env_url("TINYPKI_PUBLIC_URL")
# The panel and the API, which only administrators and operators need to reach
TINYPKI_ADMIN_URL = get_env_url("TINYPKI_ADMIN_URL") or TINYPKI_PUBLIC_URL

# Where collaborators are sent whose certificate is valid, but doesn't give access to the panel, e.g. an intranet's home page
TINYPKI_LANDING_URL = get_env_var("TINYPKI_LANDING_URL")

if TINYPKI_LANDING_URL and not re.match(r"^https?://", TINYPKI_LANDING_URL):
    raise ConfigError("TINYPKI_LANDING_URL must start with https:// or http://")

# CRL distribution point for certificates issued through TinyPKI's managed provisioner; must equal the Issuing
# Distribution Point in Step CA's CRL (crl.idpURL). Defaults to TINYPKI_PUBLIC_URL + /public/api/crl
TINYPKI_CRL_URL = get_env_var("TINYPKI_CRL_URL") or (TINYPKI_PUBLIC_URL + "/public/api/crl" if TINYPKI_PUBLIC_URL else None)

# Where ACME clients reach Step CA's provisioners (<this>/<name>/directory), when a reverse proxy publishes them, as the
# panel's does in the bundle. Otherwise clients connect to STEPCA_URL
TINYPKI_ACME_URL = (get_env_var("TINYPKI_ACME_URL") or "").rstrip("/") or None

if TINYPKI_ACME_URL:
    if not TINYPKI_ACME_URL.startswith("https://"):
        raise ConfigError("TINYPKI_ACME_URL must start with https://")

    TINYPKI_ACME_URL = re.sub(r"^(https://[^/]+):443(?=/|$)", r"\1", TINYPKI_ACME_URL)

# Directories shared with the three bundled reverse proxies, separate so that none can read another's keys. TinyPKI
# writes there Step CA's root.pem, roots.pem and intermediates.pem on start (verified against the pinned root), for the
# verification of client certificates, and server.pem: the proxy's own certificate and key (internal/server_cert.py)
# the panel's
TINYPKI_ADMIN_DIR = get_env_var("TINYPKI_ADMIN_DIR")
# the portal's
TINYPKI_PORTAL_DIR = get_env_var("TINYPKI_PORTAL_DIR")
# the services'; it has no certificate of its own, but the configuration of published services (internal/gateway_config.py)
TINYPKI_GATEWAY_DIR = get_env_var("TINYPKI_GATEWAY_DIR")
# not a reverse proxy: the service between the panel's one and Step CA's ACME server (dmz/acme.go), only for Step CA's root
TINYPKI_ACME_DIR = get_env_var("TINYPKI_ACME_DIR")
# the port that services are published on, which is a part of their addresses
TINYPKI_SERVICES_PORT = int(get_env_var("TINYPKI_SERVICES_PORT", "443"))

# Whether certificates of the extranet's hostnames are from a public CA, instead of from TinyPKI
PUBLIC_ACME = bool(get_env_var("TINYPKI_PUBLIC_ACME"))
# How the public CA checks hostnames: http-01, for each of them on its own, or dns-01, for a wildcard
PUBLIC_ACME_CHALLENGE = get_env_var("TINYPKI_PUBLIC_ACME_CHALLENGE", "http-01")

if PUBLIC_ACME_CHALLENGE not in ("http-01", "dns-01"):
    raise ConfigError("TINYPKI_PUBLIC_ACME_CHALLENGE must be http-01 or dns-01")

if get_env_var("TINYPKI_PUBLIC_ACME_CHALLENGE") and not PUBLIC_ACME:
    raise ConfigError("TINYPKI_PUBLIC_ACME_CHALLENGE needs TINYPKI_PUBLIC_ACME")

# example.com for the certificate *.example.com, which every service's hostname then has to fit; only with dns-01
WILDCARD_DOMAIN = get_env_var("TINYPKI_WILDCARD_DOMAIN") if PUBLIC_ACME and PUBLIC_ACME_CHALLENGE == "dns-01" else None

if PUBLIC_ACME and PUBLIC_ACME_CHALLENGE == "dns-01" and not WILDCARD_DOMAIN:
    raise ConfigError("dns-01 needs TINYPKI_WILDCARD_DOMAIN, e.g. example.com for *.example.com")

# Whether the gateway sends Strict-Transport-Security for the services. Off, since browsers then don't let anybody past a
# certificate error. The portal has a switch of its own, in its reverse proxy (see compose.yml); the panel never sends it
SERVICES_HSTS = get_env_bool("TINYPKI_SERVICES_HSTS")

# How many certificates per page the API returns
CERTS_PER_PAGE = int(get_env_var("CERTS_PER_PAGE", "100"))

# How long (in seconds) responses of Step CA's public endpoints (CRL, roots, provisioners) are cached; 0 disables the
# cache (failures are still remembered for a few seconds, see internal/cached_upstream.py)
PUBLIC_PROXY_CACHE_INTERVAL = int(get_env_var("PUBLIC_PROXY_CACHE_INTERVAL", "10"))

# How many requests per minute one address may send to the invitation redeeming endpoints (/public/api/redeem/*);
# 0 disables the limit
TINYPKI_REDEEM_RATE_LIMIT = int(get_env_var("TINYPKI_REDEEM_RATE_LIMIT", "30"))

# --- feature switches (internal/features.py) ---

# For the whole installation: every request that would use a feature that is off is refused, whoever sends it

# Off unless turned on, because most installations don't need them, and they add public endpoints that connect to other hosts
# identity providers with OpenID Connect
ENABLE_OIDC = get_env_bool("TINYPKI_ENABLE_OIDC")
# identity providers with plain OAuth 2.0, e.g. GitHub
ENABLE_OAUTH = get_env_bool("TINYPKI_ENABLE_OAUTH")

# On unless turned off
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
