import httpx
from sqlalchemy.exc import NoResultFound
from sqlmodel import Session, select

from .default_jwk import get_default_jwk_provisioner
from ..dbmodels.index import Certificate, Revocation
from ..indexer import indexer
from ..internal.exc import NoCertificateToRevoke, RevokeReqStalledError, TinyPKIError, TinyPKIErrorReason
from ..middleware import app_logger
from ..stepapi.revoke import RevocationReason, revoke_cert


async def common_revoke(session: Session, serial_no: str, reason: RevocationReason):
    try:
        session.exec(select(Certificate).where(Certificate.serial_no == serial_no)).one()
    except NoResultFound:
        raise NoCertificateToRevoke()

    provisioner = get_default_jwk_provisioner(session)

    try:
        await revoke_cert(provisioner, serial_no, reason=reason)
    except httpx.HTTPError as e:
        app_logger.warning("Revocation failed", serial_no=serial_no, error=f"{e.__class__.__name__}: {e}")

        if isinstance(e, httpx.HTTPStatusError):
            problem = f"Step CA refused to revoke the certificate (HTTP {e.response.status_code})."
        elif isinstance(e, httpx.ConnectError | httpx.ConnectTimeout):
            problem = "The certificate was not revoked: unable to reach Step CA. Try again later."
        else:
            # the request may have been carried out
            problem = (f"The connection to Step CA failed ({e.__class__.__name__}). Check whether the certificate is "
                       f"revoked, and try again if it isn't.")

        raise TinyPKIError(502, TinyPKIErrorReason.STEPCA_ERROR, problem)

    await indexer.index_serials_async([serial_no])

    if not session.get(Revocation, serial_no):
        raise RevokeReqStalledError()
