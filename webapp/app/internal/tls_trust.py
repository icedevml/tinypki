import ssl

import certifi
import structlog

from ..config import LOG_NAME
from ..stepapi.ca_fingerprint import get_step_ca_root_pem

logger = structlog.stdlib.get_logger(LOG_NAME)


async def outbound_tls_context() -> ssl.SSLContext:
    """
    For identity providers and mail servers: trusts public CAs and also this Step CA, because services in the same
    network often have certificates from it.
    """
    context = ssl.create_default_context(cafile=certifi.where())

    try:
        context.load_verify_locations(cadata=await get_step_ca_root_pem())
    except Exception as e:  # noqa: a public service can still be reached
        logger.warning("Unable to read Step CA's root certificate", error=f"{e.__class__.__name__}: {e}")

    return context
