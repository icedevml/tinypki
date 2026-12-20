from sqlalchemy.exc import NoResultFound
from sqlmodel import Session, select

from ..dbmodels.tinypki import TinyJWKProvisioner
from ..internal.exc import NoDefaultProvisioner
from ..internal.provisioner_store import decrypt_provisioner


def get_default_jwk_provisioner(session: Session):
    try:
        jwk_provisioner = session.exec(select(TinyJWKProvisioner).where(TinyJWKProvisioner.is_default == True)).one()
    except NoResultFound:
        raise NoDefaultProvisioner()

    return decrypt_provisioner(jwk_provisioner.provisioner_jwe)
