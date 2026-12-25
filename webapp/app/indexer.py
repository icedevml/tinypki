"""
Indexer mirroring X.509 objects from Step CA's database into TinyPKI's own tables.

Step CA stores everything in key/value tables (nkey, nvalue). The three tables we care about are
only ever inserted into, so the indexer just compares row counts on every tick and, when they
differ from what it has indexed, diffs the keys: fetches the missing rows and drops the ones that
no longer exist in Step CA. Every now and then it compares all keys regardless of the counts and
retries rows that previously failed to index. The same code path performs the first indexing of an existing CA, so there's no separate
migration or reindex step, and the index can be dropped and rebuilt at any time.

Nothing is installed into Step CA's database: only SELECT on the three tables is required.
"""
import asyncio
import binascii
import json
import threading
import time
import traceback
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Callable, Iterable, Optional

import structlog
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509 import KeyUsage, ExtendedKeyUsage
from sqlalchemy import Engine, Connection, text, delete, update, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlmodel import Session

from .config import LOG_NAME_INDEXER, TINYPKI_INDEX_INTERVAL, TINYPKI_INDEX_RECONCILE_INTERVAL
from .dbmodels.index import Certificate, Revocation, IndexErrorEntry
from .internal.san_utils import unmap_sans

logger = structlog.stdlib.get_logger(LOG_NAME_INDEXER)

SRC_CERTS = "x509_certs"
SRC_CERTS_DATA = "x509_certs_data"
SRC_REVOKED = "revoked_x509_certs"
# order matters: certificate data is merged into rows created from x509_certs
SOURCE_TABLES = (SRC_CERTS, SRC_CERTS_DATA, SRC_REVOKED)

BATCH_SIZE = 500

_CERT_COLUMNS = (
    "subject_name", "subject_alt_names", "key_usage", "ext_key_usage", "issuer_name",
    "fingerprint_sha256", "time_not_before", "time_not_after", "cert_pem",
)


class RowError(Exception):
    """A single source row that can't be indexed. It is recorded and skipped."""


# ---------------------------------------------------------------------------
# Parsing Step CA rows
# ---------------------------------------------------------------------------

def _utc_naive(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc).replace(tzinfo=None)


def _parse_go_time(value: str) -> datetime:
    # Go emits RFC 3339 with up to 9 fractional digits, Python accepts at most 6
    if "." in value:
        head, _, rest = value.partition(".")
        digits = len(rest) - len(rest.lstrip("0123456789"))
        value = head + "." + rest[:min(digits, 6)] + rest[digits:]
    return datetime.fromisoformat(value)


def _key_usage(cert: x509.Certificate) -> list[str]:
    attrs = [
        ("digital_signature", "digitalSignature"),
        ("content_commitment", "nonRepudiation"),
        ("key_encipherment", "keyEncipherment"),
        ("data_encipherment", "dataEncipherment"),
        ("key_agreement", "keyAgreement"),
        ("key_cert_sign", "keyCertSign"),
        ("crl_sign", "cRLSign"),
    ]

    try:
        ku = cert.extensions.get_extension_for_class(KeyUsage).value
    except x509.ExtensionNotFound:
        return []

    out = [name for attr, name in attrs if getattr(ku, attr)]

    # encipher_only/decipher_only are only defined when key_agreement is set
    if ku.key_agreement:
        if ku.encipher_only:
            out.append("encipherOnly")
        if ku.decipher_only:
            out.append("decipherOnly")

    return out


def _ext_key_usage(cert: x509.Certificate) -> list[str]:
    try:
        eku = cert.extensions.get_extension_for_class(ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return []

    return [oid._name if oid._name and oid._name != "Unknown OID" else oid.dotted_string for oid in eku]


def parse_certificate(serial: str, value: bytes) -> dict:
    try:
        cert = x509.load_der_x509_certificate(value)
    except ValueError as e:
        raise RowError(f"Unable to parse DER certificate: {e}")

    if str(cert.serial_number) != serial:
        raise RowError(f"Mismatched serial number: row key {serial}, certificate {cert.serial_number}")

    try:
        return {
            "serial_no": serial,
            "subject_name": cert.subject.rfc4514_string(),
            # any certificate of the CA is indexed, also with names that TinyPKI itself wouldn't issue
            "subject_alt_names": unmap_sans(cert, strict=False),
            "key_usage": _key_usage(cert),
            "ext_key_usage": _ext_key_usage(cert),
            "issuer_name": cert.issuer.rfc4514_string(),
            "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
            "time_not_before": _utc_naive(cert.not_valid_before_utc),
            "time_not_after": _utc_naive(cert.not_valid_after_utc),
            "cert_pem": cert.public_bytes(Encoding.PEM).decode("ascii"),
        }
    except Exception as e:  # noqa
        # e.g. extensions that can't be decoded
        raise RowError(f"Unable to read the certificate: {e.__class__.__name__}: {e}")


def parse_certificate_data(serial: str, value: bytes) -> dict:
    try:
        data = json.loads(value)
    except ValueError as e:
        raise RowError(f"Unable to parse certificate data JSON: {e}")

    if not isinstance(data, dict):
        raise RowError("Certificate data is not a JSON object")

    provisioner = data.get("provisioner") or {}

    return {
        "serial_no": serial,
        "provisioner_id": provisioner.get("id"),
        "provisioner_name": provisioner.get("name"),
        "provisioner_type": provisioner.get("type"),
        "issuance_data": data,
    }


def parse_revocation(serial: str, value: bytes) -> dict:
    try:
        data = json.loads(value)

        if data["Serial"] != serial:
            raise RowError(f"Mismatched serial number: row key {serial}, revocation {data['Serial']}")

        return {
            "serial_no": serial,
            "provisioner_id": data["ProvisionerID"],
            "reason_code": data["ReasonCode"],
            "reason": data["Reason"],
            "revoked_at": _utc_naive(_parse_go_time(data["RevokedAt"])),
            "expires_at": _utc_naive(_parse_go_time(data["ExpiresAt"])),
            "token_id": data["TokenID"],
            "mtls": data["MTLS"],
            "acme": data["ACME"],
        }
    except (ValueError, KeyError, TypeError) as e:
        raise RowError(f"Unable to parse revocation: {e.__class__.__name__}: {e}")


def unreadable_revocation(serial: str) -> dict:
    """
    What is indexed instead of a revocation that can't be read. For Step CA the certificate is revoked as soon as there is
    a row with its serial number, whatever is in it, so it must not count as valid here either.
    """
    now = datetime.now(timezone.utc).replace(tzinfo=None)

    return {
        "serial_no": serial, "provisioner_id": "", "reason_code": 0,
        "reason": "unknown: TinyPKI can't read the revocation in Step CA's database",
        "revoked_at": now, "expires_at": now, "token_id": "", "mtls": False, "acme": False,
    }


# ---------------------------------------------------------------------------
# Indexer
# ---------------------------------------------------------------------------

@dataclass
class IndexStatus:
    # starting | waiting_for_stepca | indexing | healthy | error
    state: str = "starting"
    last_success_at: Optional[datetime] = None
    last_error: Optional[str] = None
    source_counts: dict = field(default_factory=dict)
    indexed_counts: dict = field(default_factory=dict)
    failed_rows: int = 0


def _chunks(items: list, size: int):
    for i in range(0, len(items), size):
        yield items[i:i + size]


def _decode_key(raw) -> str:
    return bytes(raw).decode("utf-8")


class StepCAIndexer:
    def __init__(self, engine: Engine, stepca_engine: Engine, *,
                 interval: float = TINYPKI_INDEX_INTERVAL,
                 reconcile_interval: float = TINYPKI_INDEX_RECONCILE_INTERVAL):
        self._engine = engine
        self._stepca_engine = stepca_engine
        self.interval = interval
        self.reconcile_interval = reconcile_interval

        # serializes sync cycles; targeted indexing (index_serials) doesn't need it, upserts are idempotent
        self._lock = threading.Lock()
        # keys of source rows that are reflected in the index (or failed and are recorded in index_error)
        self._known: dict[str, set[str]] = {t: set() for t in SOURCE_TABLES}
        self._failed: dict[str, set[str]] = {t: set() for t in SOURCE_TABLES}

        self.status = IndexStatus()
        # changes whenever the index does
        self.generation = 0

    # --- public API ---

    def sync(self, *, full: bool = False) -> int:
        """
        Run one indexing cycle, returns the number of indexed rows.

        full=True compares all keys regardless of row counts and retries rows that failed before.
        """
        with self._lock:
            try:
                indexed = self._sync(full=full)
            except Exception as e:
                self.status.state = "error"
                self.status.last_error = f"{e.__class__.__name__}: {e}"
                raise

            if self.status.state != "waiting_for_stepca":
                self.status.state = "healthy"
                self.status.last_success_at = datetime.now(timezone.utc)
                self.status.last_error = None

            return indexed

    def index_serials(self, serials: Iterable[str]) -> None:
        """
        Index specific certificates right away (e.g. just after TinyPKI issued or revoked them),
        without waiting for the next cycle.
        """
        keys = [s.encode("utf-8") for s in serials]

        with self._stepca_engine.connect() as src:
            existing = self._existing_tables(src)

            for table in SOURCE_TABLES:
                if table not in existing:
                    continue

                rows = src.execute(
                    text(f"SELECT nkey, nvalue FROM {table} WHERE nkey = ANY(:keys)"),
                    {"keys": keys}
                ).all()

                if rows:
                    self._index_rows(src, table, rows)

    async def index_serials_async(self, serials: Iterable[str]) -> None:
        await asyncio.to_thread(self.index_serials, list(serials))

    async def index_issued(self, serial: str) -> None:
        """Index a certificate TinyPKI has just issued. Failures are only logged: the next cycle catches up."""
        try:
            await self.index_serials_async([serial])
        except Exception as e:  # noqa
            logger.exception("Unable to index issued certificate", serial_no=serial, exc_info=e)

    async def run_forever(self) -> None:
        logger.info("Starting indexer", interval=self.interval, reconcile_interval=self.reconcile_interval)
        last_full = None

        while True:
            full = last_full is None or time.monotonic() - last_full >= self.reconcile_interval

            try:
                indexed = await asyncio.to_thread(self.sync, full=full)

                if full and self.status.state == "healthy":
                    last_full = time.monotonic()

                if indexed:
                    logger.info("Index updated", indexed_rows=indexed,
                                indexed_counts=self.status.indexed_counts, failed_rows=self.status.failed_rows)
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa
                logger.exception("Indexing cycle failed", exception_class=e.__class__.__name__, exc_info=e)

            await asyncio.sleep(self.interval)

    def is_stale(self) -> bool:
        """Whether the last successful cycle is too long ago (or there was none yet) to rely on the index."""
        last = self.status.last_success_at
        return last is None or datetime.now(timezone.utc) - last > timedelta(seconds=max(30.0, self.interval * 10))

    def status_view(self) -> dict:
        st = self.status

        return {
            "state": st.state,
            "stale": self.is_stale(),
            "last_success_at": st.last_success_at.isoformat() if st.last_success_at else None,
            "last_error": st.last_error,
            "source_counts": dict(st.source_counts),
            "indexed_counts": dict(st.indexed_counts),
            "failed_rows": st.failed_rows,
        }

    # --- cycle ---

    def _sync(self, *, full: bool) -> int:
        if full or self.status.state in ("starting", "error"):
            self._load_known(retry_failed=full)

        indexed = 0

        with self._stepca_engine.connect() as src:
            existing = self._existing_tables(src)

            if SRC_CERTS not in existing:
                # Step CA creates its tables on the first start
                self.status.state = "waiting_for_stepca"
                return 0

            if self.status.state == "waiting_for_stepca":
                self.status.state = "indexing"

            for table in SOURCE_TABLES:
                if table in existing:
                    indexed += self._sync_table(src, table, full=full)
                else:
                    self.status.source_counts[table] = 0

        self._update_counts()
        return indexed

    def _sync_table(self, src: Connection, table: str, *, full: bool) -> int:
        known = self._known[table]
        count = src.execute(text(f"SELECT count(*) FROM {table}")).scalar_one()
        self.status.source_counts[table] = count

        if not full and count == len(known):
            return 0

        # snapshot before reading the keys: index_serials() may add keys concurrently, those must not be
        # mistaken for rows that disappeared from Step CA
        known_before = known | self._failed[table]
        src_keys = {_decode_key(k) for k in src.execute(text(f"SELECT nkey FROM {table}")).scalars()}
        missing = sorted(src_keys - known)
        gone = known_before - src_keys

        if gone:
            logger.warning("Removing index entries that no longer exist in Step CA", table=table, count=len(gone))
            self._remove(table, gone)

        if missing:
            self.status.state = "indexing"

        for batch in _chunks(missing, BATCH_SIZE):
            rows = src.execute(
                text(f"SELECT nkey, nvalue FROM {table} WHERE nkey = ANY(:keys)"),
                {"keys": [k.encode("utf-8") for k in batch]}
            ).all()
            self._index_rows(src, table, rows)
            self._update_counts()

        return len(missing)

    # --- writing to the index ---

    def _index_rows(self, src: Connection, table: str, rows: list) -> None:
        parser: Callable[[str, bytes], dict] = {
            SRC_CERTS: parse_certificate,
            SRC_CERTS_DATA: parse_certificate_data,
            SRC_REVOKED: parse_revocation,
        }[table]

        parsed = []
        failed = {}

        for row in rows:
            key = _decode_key(row[0])

            try:
                parsed.append(parser(key, bytes(row[1]) if row[1] is not None else b""))
            except RowError as e:
                failed[key] = str(e)
            except Exception as e:  # noqa
                # one row that can't be read must never stop the others (revocations among them) from being indexed
                failed[key] = f"{e.__class__.__name__}: {e}"

        with Session(self._engine) as session:
            if table == SRC_CERTS_DATA and parsed:
                # Step CA writes both rows in one transaction, but we may have read x509_certs just before
                # it committed; index the parent certificates now so the data has somewhere to go
                present = set(session.exec(
                    select(Certificate.serial_no).where(Certificate.serial_no.in_([p["serial_no"] for p in parsed]))
                ).scalars().all())
                orphans = [p["serial_no"] for p in parsed if p["serial_no"] not in present]

                if orphans:
                    cert_rows = src.execute(
                        text(f"SELECT nkey, nvalue FROM {SRC_CERTS} WHERE nkey = ANY(:keys)"),
                        {"keys": [k.encode("utf-8") for k in orphans]}
                    ).all()
                    self._index_rows(src, SRC_CERTS, cert_rows)
                    present |= {_decode_key(r[0]) for r in cert_rows}

                    for p in list(parsed):
                        if p["serial_no"] not in present:
                            parsed.remove(p)
                            failed[p["serial_no"]] = "Certificate data without a matching row in x509_certs"

            try:
                self._write(session, table, parsed)
                session.commit()
            except Exception:  # noqa
                # find out which rows are at fault and record them
                session.rollback()

                for item in list(parsed):
                    try:
                        self._write(session, table, [item])
                        session.commit()
                    except Exception as e:  # noqa
                        session.rollback()
                        parsed.remove(item)
                        failed[item["serial_no"]] = f"{e.__class__.__name__}: {e}"

            if table == SRC_REVOKED and failed:
                # replaced once the row can be read. If even this fails, so does the whole cycle: the index becomes stale,
                # and nobody gets in
                session.exec(pg_insert(Revocation).values([unreadable_revocation(key) for key in failed])
                             .on_conflict_do_nothing(index_elements=["serial_no"]))

            ok_keys = [p["serial_no"] for p in parsed]

            if ok_keys:
                session.exec(delete(IndexErrorEntry).where(
                    IndexErrorEntry.source_table == table,
                    IndexErrorEntry.source_key.in_(ok_keys)
                ))

            for key, error in failed.items():
                logger.warning("Unable to index row", table=table, key=key, error=error)
                now = datetime.now(timezone.utc).replace(tzinfo=None)
                session.exec(
                    pg_insert(IndexErrorEntry)
                    .values(source_table=table, source_key=key, error=error, first_seen_at=now, last_seen_at=now)
                    .on_conflict_do_update(
                        index_elements=["source_table", "source_key"],
                        set_={"error": error, "last_seen_at": now}
                    )
                )

            session.commit()

        self.generation += 1
        self._known[table].update(ok_keys)
        self._known[table].update(failed.keys())
        self._failed[table].difference_update(ok_keys)
        self._failed[table].update(failed.keys())

    @staticmethod
    def _write(session: Session, table: str, items: list[dict]) -> None:
        if not items:
            return

        if table == SRC_CERTS:
            stmt = pg_insert(Certificate).values(items)
            session.exec(stmt.on_conflict_do_update(
                index_elements=["serial_no"],
                set_={c: stmt.excluded[c] for c in _CERT_COLUMNS}
            ))
        elif table == SRC_CERTS_DATA:
            session.exec(update(Certificate), params=items)
        elif table == SRC_REVOKED:
            stmt = pg_insert(Revocation).values(items)
            session.exec(stmt.on_conflict_do_update(
                index_elements=["serial_no"],
                set_={c: stmt.excluded[c] for c in items[0].keys() if c != "serial_no"}
            ))

    def _remove(self, table: str, keys: set[str]) -> None:
        with Session(self._engine) as session:
            for batch in _chunks(sorted(keys), BATCH_SIZE):
                if table == SRC_CERTS:
                    session.exec(delete(Certificate).where(Certificate.serial_no.in_(batch)))
                elif table == SRC_CERTS_DATA:
                    session.exec(update(Certificate).where(Certificate.serial_no.in_(batch)).values(
                        provisioner_id=None, provisioner_name=None, provisioner_type=None, issuance_data=None))
                elif table == SRC_REVOKED:
                    session.exec(delete(Revocation).where(Revocation.serial_no.in_(batch)))

                session.exec(delete(IndexErrorEntry).where(
                    IndexErrorEntry.source_table == table,
                    IndexErrorEntry.source_key.in_(batch)
                ))

            session.commit()

        self.generation += 1
        self._known[table] -= keys
        self._failed[table] -= keys

    # --- bookkeeping ---

    def _load_known(self, *, retry_failed: bool) -> None:
        with Session(self._engine) as session:
            certs = set(session.exec(select(Certificate.serial_no)).scalars().all())
            certs_data = set(session.exec(
                select(Certificate.serial_no).where(Certificate.issuance_data.is_not(None))
            ).scalars().all())
            revoked = set(session.exec(select(Revocation.serial_no)).scalars().all())
            failed_rows = session.exec(select(IndexErrorEntry.source_table, IndexErrorEntry.source_key)).all()

        self._known = {SRC_CERTS: certs, SRC_CERTS_DATA: certs_data, SRC_REVOKED: revoked}
        self._failed = {t: set() for t in SOURCE_TABLES}

        for table, key in failed_rows:
            if table in self._failed:
                self._failed[table].add(key)

        for table in SOURCE_TABLES:
            if retry_failed:
                # revocations that can't be read are in the index too
                self._known[table] -= self._failed[table]
            else:
                # failed rows count as known until the next full sync retries them
                self._known[table] |= self._failed[table]

    def _update_counts(self) -> None:
        self.status.indexed_counts = {t: len(self._known[t] - self._failed[t]) for t in SOURCE_TABLES}
        self.status.failed_rows = sum(len(v) for v in self._failed.values())

    @staticmethod
    def _existing_tables(src: Connection) -> set[str]:
        return set(src.execute(
            text("SELECT c.relname FROM pg_catalog.pg_class c "
                 "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                 "WHERE n.nspname = current_schema() AND c.relkind = 'r' AND c.relname = ANY(:tables)"),
            {"tables": list(SOURCE_TABLES)}
        ).scalars().all())


def _make_indexer() -> StepCAIndexer:
    from .dependencies import engine, stepca_engine
    return StepCAIndexer(engine, stepca_engine)


indexer = _make_indexer()
