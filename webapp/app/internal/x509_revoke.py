from sqlalchemy.exc import NoResultFound
from sqlmodel import Session, select

from .default_jwk import get_default_jwk_provisioner
from ..dbmodels.index import Certificate, Revocation
from ..indexer import indexer
from ..internal.exc import NoCertificateToRevoke, RevokeReqStalledError
from ..stepapi.revoke import RevocationReason, revoke_cert


async def common_revoke(session: Session, serial_no: str, reason: RevocationReason):
    try:
        session.exec(select(Certificate).where(Certificate.serial_no == serial_no)).one()
    except NoResultFound:
        raise NoCertificateToRevoke()

    provisioner = get_default_jwk_provisioner(session)
    await revoke_cert(provisioner, serial_no, reason=reason)

    await indexer.index_serials_async([serial_no])

    if not session.get(Revocation, serial_no):
        raise RevokeReqStalledError()
