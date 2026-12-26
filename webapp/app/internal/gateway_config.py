"""
The part of the gateway's configuration that publishes services (see gateway.py for who can use them). The gateway is a Caddy
of its own, which nobody gets a word out of without a certificate of the CA, whatever hostname they ask for. The portal and
the panel have other ones, whose configuration never changes.

TinyPKI writes it to TINYPKI_GATEWAY_DIR, next to Step CA's certificates, and Caddy imports it and reloads it when it
changes (see compose.yml). Everything that comes from an administrator is validated so strictly that it can't be anything
but a value in this file. Every request first goes to TinyPKI, through the DMZ; if it doesn't answer, nobody gets through.

The certificates for the services' hostnames are from the public CA that Caddy is configured with, or there is a wildcard one
for all of them. Without a public CA, TinyPKI issues them itself (server_cert.py).
"""
import asyncio
import base64
import hashlib
import ipaddress
import os
import re
from contextlib import suppress
from typing import Annotated, Optional
from urllib.parse import urlsplit

import structlog
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from pydantic import AfterValidator, StringConstraints
from sqlmodel import Session, select

from .access import GATEWAY_PATH
from .exc import NoDefaultProvisioner
from .features import DISABLED, Feature
from .gateway import forget_decisions
from .server_cert import ensure_server_cert, is_issued_here
from ..config import LOG_NAME, SERVICES_HSTS, STEPCA_URL, TINYPKI_ADMIN_URL, TINYPKI_GATEWAY_DIR, TINYPKI_PUBLIC_URL, \
    WILDCARD_DOMAIN
from ..dbmodels.tinypki import Service
from ..dependencies import engine

logger = structlog.stdlib.get_logger(LOG_NAME)

FILE_NAME = "gateway.caddy"
CHECK_SECONDS = 3600
RETRY_SECONDS = 30
# an open WebSocket isn't asked about any more, so it has to be opened again after this time
STREAM_TIMEOUT = "1h"
# the wildcard certificate and its key, in the reverse proxy's container (see compose.yml); TinyPKI can't read them
WILDCARD_FILE = "/run/tinypki/wildcard/server.pem"

# what a service is told about whoever uses it, and only by the reverse proxy
IDENTITY_HEADERS = ("Remote-User", "Remote-Name", "Remote-Email", "Remote-Groups")

# What only a reverse proxy tells a service, so none of it may come from the client. Services may trust some of these because they
# are behind a proxy. Caddy itself replaces only X-Forwarded-For, -Host and -Proto, and removes names with "_", which some programs
# can't tell from "-". "*" stands for any ending, so "Remote*" also covers "Remote.User".
CLIENT_HEADERS = (
    # who the user is: ours, and those of other proxies
    "Remote*", "X-Remote*", "Http-Remote*", "X-TinyPKI*", "X-WebAuth*", "X-Auth-Request*", "X-Auth-User*", "X-Authentik*", "X-User*",
    "X-Email*", "X-Goog-Authenticated-User*", "Cf-Access-*", "Tailscale-*",
    # the client's certificate
    "Client-Cert*", "X-Client-Cert*", "X-SSL*", "SSL-Client*", "X-ARR-ClientCert",
    # the address the request came from
    "Forwarded", "X-Forwarded*", "X-Real-IP", "X-Client-IP", "Client-IP", "X-Cluster-Client-IP", "True-Client-IP", "CF-Connecting-IP*",
    # the original address of the page, which some frameworks use instead of the one in the request
    "X-Original*", "X-Rewrite-URL", "X-Scheme", "X-Url-Scheme", "Front-End-Https",
    # CGI programs would take it for the setting HTTP_PROXY ("httpoxy")
    "Proxy",
)

# A browser sends the client certificate with requests that other websites make, too, and SameSite cookies don't matter to a
# service that relies on the certificate. Any page that somebody with access opens could act as them. The browser says where a
# request comes from in Sec-Fetch-Site, and older ones only in Origin, which is "null" for some forms of the service itself.
# Programs send neither. WebSocket over HTTP/2 has the method CONNECT
FOREIGN_REQUESTS = """
		@foreign expression `(!({method} in ["GET", "HEAD", "OPTIONS"]) || {header.Upgrade} == "websocket") &&
			({header.Sec-Fetch-Site} != "" ? !({header.Sec-Fetch-Site} in ["same-origin", "none"]) :
			{header.Origin} != "" && {header.Origin} != "https://" + {hostport})`
		respond @foreign "This request comes from another website, so it was refused." 403"""

_LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
_HOSTNAME = re.compile(rf"{_LABEL}(\.{_LABEL})+")
# names of containers may have underscores
_UPSTREAM_HOST = re.compile(r"[a-z0-9]([a-z0-9_.-]{0,251}[a-z0-9])?")
# services of the bundle itself. The reverse proxy is trusted by some of them
_OWN_HOSTS = {"webapp", "frontend", "ca", "db", "caddy-admin", "caddy-portal", "caddy-http", "wildcard", "dmz",
              "gateway", "secrets", "bootstrap", "acme"}


# --- validation ---

def _own_hostnames() -> set[str]:
    return {(urlsplit(url or "").hostname or "").lower() for url in (TINYPKI_PUBLIC_URL, TINYPKI_ADMIN_URL)}


def _fits_wildcard(hostname: str) -> bool:
    """A wildcard is for one label: *.example.com is for a.example.com, but not for a.b.example.com or example.com."""
    return not WILDCARD_DOMAIN or is_issued_here(hostname) or hostname.partition(".")[2] == WILDCARD_DOMAIN.lower()


def _hostname(value: str) -> str:
    value = value.lower().removesuffix(".")

    if len(value) > 253 or not _HOSTNAME.fullmatch(value) or value.rpartition(".")[2].isdigit():
        raise ValueError("expected a complete hostname, e.g. grafana.example.com")
    if value in _own_hostnames():
        raise ValueError("this is TinyPKI's own hostname")
    if not _fits_wildcard(value):
        raise ValueError(f"the wildcard certificate is only for names directly under {WILDCARD_DOMAIN}")

    return value


def _check_host(host: str) -> None:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if not _UPSTREAM_HOST.fullmatch(host) or ".." in host:
            raise ValueError(f"\"{host}\" isn't a hostname or an IP address")
        # other ways to write IPv4 addresses, e.g. 127.1
        if re.fullmatch(r"(0x[0-9a-f]*|\d+)", host.rpartition(".")[2]):
            raise ValueError(f"\"{host}\" isn't a complete IP address")
        if host == "localhost" or host.endswith(".localhost"):
            raise ValueError("localhost is the reverse proxy's own container; use the host's address or the container's name")
    else:
        address = getattr(address, "ipv4_mapped", None) or address

        if address.is_loopback or address.is_unspecified or address.is_link_local or address.is_multicast:
            raise ValueError(f"{host} can't be the address of a service")

    if host in _OWN_HOSTS | _own_hostnames() or host == (urlsplit(STEPCA_URL).hostname or "").lower():
        raise ValueError(f"\"{host}\" is a part of TinyPKI, which must not be published")


def _upstream(value: str) -> str:
    match = re.fullmatch(r"(https?)://(\[[0-9a-f:.]+]|[^/:\[\]]+)(:(\d{1,5}))?/?", value.lower())

    if not match:
        raise ValueError("expected http:// or https://, a host and optionally a port, without a path")

    scheme, host, _, port = match.groups()
    _check_host(host.strip("[]"))

    if port and not 0 < int(port) < 65536:
        raise ValueError("incorrect port")

    return f"{scheme}://{host}" + (f":{int(port)}" if port else "")


def _host_header(value: str) -> str:
    host, _, port = value.lower().partition(":")

    if not _UPSTREAM_HOST.fullmatch(host) or not re.fullmatch(r"\d{0,5}", port):
        raise ValueError("expected a hostname, optionally with a port")

    return host + (f":{port}" if port else "")


def _certificates(value: str) -> str:
    try:
        certificates = x509.load_pem_x509_certificates(value.encode("ascii"))
    except ValueError:
        raise ValueError("expected certificates in the PEM format")

    return "".join(c.public_bytes(Encoding.PEM).decode("ascii") for c in certificates)


_STRIP = StringConstraints(strip_whitespace=True, min_length=1)
ServiceHostname = Annotated[str, _STRIP, AfterValidator(_hostname)]
Upstream = Annotated[str, _STRIP, AfterValidator(_upstream)]
HostHeader = Annotated[str, _STRIP, AfterValidator(_host_header)]
Certificates = Annotated[str, _STRIP, AfterValidator(_certificates)]


# --- Caddy's configuration ---

def certificate_file(hostname: str) -> str:
    return f"service-{hashlib.sha256(hostname.encode('ascii')).hexdigest()[:16]}.pem"


def _transport(service: Service) -> str:
    if not service.upstream.startswith("https://") or not service.upstream_ca:
        return ""

    trusted = " ".join(base64.b64encode(c.public_bytes(Encoding.DER)).decode("ascii")
                       for c in x509.load_pem_x509_certificates(service.upstream_ca.encode("ascii")))

    return f"""
			transport http {{
				tls_trust_pool inline {{
					trust_der {trusted}
				}}
			}}"""


def render_service(service: Service, directory: str) -> str:
    host = service.hostname
    pem = os.path.join(directory, certificate_file(host)) if is_issued_here(host) else WILDCARD_FILE if WILDCARD_DOMAIN else None
    files = f" {pem} {pem}" if pem else ""
    # otherwise the service's own header, if it sends one, stays as it is
    hsts = '\n\theader >Strict-Transport-Security "max-age=31536000"' if SERVICES_HSTS else ""
    foreign = "" if service.foreign_requests else FOREIGN_REQUESTS
    removed = "\n".join(f"\t\trequest_header -{name}" for name in CLIENT_HEADERS)

    return f"""\
{host} {{
	tls{files} {{
		import certificate_required
	}}{hsts}
	route {{
		# "Connection: Remote-User" would make reverse_proxy remove that header, after TinyPKI has said who it is. Only
		# WebSocket may turn a connection into another one, of which later requests wouldn't be checked
		@websocket header_regexp Upgrade (?i)^websocket$
		@other not header_regexp Upgrade (?i)^websocket$
		request_header @other -Upgrade
		request_header @other -Connection
		request_header @websocket Upgrade websocket
		request_header @websocket Connection Upgrade{foreign}
{removed}
		forward_auth dmz:8080 {{
			uri {GATEWAY_PATH}?hostname={host}
			header_up X-TinyPKI-Proxy "{{$PROXY_AUTH_TOKEN}} {{tls_client_certificate_der_base64}}"
			header_up -Connection
			header_up -Upgrade
			copy_headers {" ".join(IDENTITY_HEADERS)}
		}}
		reverse_proxy {service.upstream} {{
			header_up Host {service.upstream_host or "{hostport}"}
			stream_timeout {STREAM_TIMEOUT}
			stream_close_delay 5m{_transport(service)}
		}}
	}}
}}
"""


def _write(directory: str, content: str) -> bool:
    path = os.path.join(directory, FILE_NAME)

    try:
        with open(path) as f:
            if f.read() == content:
                return False
    except FileNotFoundError:
        pass

    tmp = os.path.join(directory, f".{FILE_NAME}.tmp")

    with open(tmp, "w") as f:
        f.write(content)

    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    return True


def _enabled_services() -> list[Service]:
    if Feature.GATEWAY in DISABLED:
        return []

    with Session(engine) as session:
        return list(session.exec(select(Service).where(Service.enabled).order_by(Service.hostname)).all())


def issued_hostnames() -> list[str]:
    """Hostnames of services for which TinyPKI issues the certificates."""
    return [s.hostname for s in _enabled_services() if is_issued_here(s.hostname)] if TINYPKI_GATEWAY_DIR else []


_lock = asyncio.Lock()
# hostname -> why it isn't published
problems: dict[str, str] = {}


async def publish_services() -> None:
    """Write the configuration, after issuing the certificates it needs. Services without one are left out."""
    forget_decisions()

    if not TINYPKI_GATEWAY_DIR:
        return

    async with _lock:
        services = await asyncio.to_thread(_enabled_services)
        found, published = {}, []

        for service in services:
            if not _fits_wildcard(service.hostname):
                found[service.hostname] = f"The wildcard certificate is only for names directly under {WILDCARD_DOMAIN}."
                continue

            try:
                if is_issued_here(service.hostname):
                    await ensure_server_cert(TINYPKI_GATEWAY_DIR, service.hostname, certificate_file(service.hostname))

                published.append(render_service(service, TINYPKI_GATEWAY_DIR))
            except NoDefaultProvisioner:
                found[service.hostname] = "TinyPKI has no provisioner to issue the certificate for this hostname with."
            except Exception as e:  # noqa: a service mustn't stop the others from being published
                logger.warning("Unable to publish a service, retrying", service=service.name,
                               error=f"{e.__class__.__name__}: {e}")
                found[service.hostname] = f"Unable to issue the certificate for this hostname: {e}"

        problems.clear()
        problems.update(found)

        if await asyncio.to_thread(_write, TINYPKI_GATEWAY_DIR, "\n".join(published)):
            logger.info("Wrote the reverse proxy's configuration of services", services=len(published))

        needed = {certificate_file(s.hostname) for s in services}

        # the portal's key was here when both had the same reverse proxy
        with suppress(FileNotFoundError):
            os.remove(os.path.join(TINYPKI_GATEWAY_DIR, "server.pem"))

        for name in os.listdir(TINYPKI_GATEWAY_DIR):
            if re.fullmatch(r"service-[0-9a-f]{16}\.pem", name) and name not in needed:
                os.remove(os.path.join(TINYPKI_GATEWAY_DIR, name))


async def keep_services_published() -> None:
    """Renews certificates before they expire, and retries what failed."""
    while True:
        try:
            await publish_services()
            failed = bool(problems)
        except Exception as e:  # noqa
            logger.exception("Unable to write the reverse proxy's configuration of services", exc_info=e)
            failed = True

        await asyncio.sleep(RETRY_SECONDS if failed else CHECK_SECONDS)


def problem_of(service: Service) -> Optional[str]:
    if Feature.GATEWAY in DISABLED or not service.enabled:
        return None

    if not TINYPKI_GATEWAY_DIR:
        return "TINYPKI_GATEWAY_DIR isn't set: only the bundled reverse proxy can publish services."

    return problems.get(service.hostname)


def unpublished() -> tuple[int, list[str]]:
    """How many services are enabled, and names of those missing from the written configuration; also in another process."""
    services = _enabled_services()

    try:
        with open(os.path.join(TINYPKI_GATEWAY_DIR or "", FILE_NAME)) as f:
            lines = set(f.read().splitlines())
    except FileNotFoundError:
        lines = set()

    return len(services), [s.name for s in services if f"{s.hostname} {{" not in lines]
