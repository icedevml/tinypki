import re
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import func
from sqlalchemy.orm import selectinload
from sqlmodel import Session, select, or_, and_

from .exc import TinyPKIError, TinyPKIErrorReason
from ..config import CERTS_PER_PAGE
from ..dbmodels.index import Certificate as X509Certificate


def common_list_x509_certificates(
        session: Session,
        search: Optional[str],
        page_no: Optional[int],
        cutoff: Optional[str]
):
    if not search:
        search = ""

    if page_no == 1:
        cutoff = None

    count_certificates = session.scalar(build_list_certificates_query(
        page_no=page_no,
        search=search,
        cutoff=cutoff,
        count=True
    ))
    certificates = session.exec(build_list_certificates_query(
        page_no=page_no,
        search=search,
        cutoff=cutoff,
        count=False
    )).all()

    if page_no == 1:
        if len(certificates) > 0:
            cutoff = certificates[0].time_not_before.isoformat()
        else:
            cutoff = None

    return cutoff, count_certificates, certificates


def build_list_certificates_query(*, page_no: Optional[int], search: Optional[str], cutoff: Optional[str],
                                  count: bool):
    if count:
        query = select(func.count()).select_from(X509Certificate)
    else:
        query = select(X509Certificate).options(selectinload(X509Certificate.revocation))

    if cutoff:
        try:
            cutoff_time = datetime.fromisoformat(cutoff)
        except ValueError:
            raise TinyPKIError(422, TinyPKIErrorReason.INVALID_REQUEST, "cursor: expected an ISO date and time.")

        if cutoff_time.tzinfo:
            cutoff_time = cutoff_time.astimezone(timezone.utc).replace(tzinfo=None)

        cond_start_id = X509Certificate.time_not_before <= cutoff_time
    else:
        cond_start_id = True

    cond_search = True

    if search.strip() != "":
        alt_q = False

        if re.match(r'^([0-9a-fA-F]+)$', search):
            try:
                alt_q = (X509Certificate.serial_no == str(int(search, 16)))
            except TypeError:
                pass

        search_term = f"%{search}%"
        cond_search = or_(
            X509Certificate.subject_name.ilike(search_term),
            func.array_to_string(X509Certificate.subject_alt_names, ' ').ilike(search_term),
            X509Certificate.serial_no == search,
            alt_q,
            X509Certificate.fingerprint_sha256 == search
        )

    query = query.where(
        and_(
            cond_start_id,
            cond_search
        )
    )

    if not count:
        if not page_no:
            page_no = 1

        # serial numbers are stored as decimal strings without leading zeros: comparing the length first
        # gives numeric order
        query = query.order_by(
            X509Certificate.time_not_before.desc(),
            func.length(X509Certificate.serial_no).desc(),
            X509Certificate.serial_no.desc(),
        )
        query = query.offset((page_no - 1) * CERTS_PER_PAGE).limit(CERTS_PER_PAGE)

    return query
