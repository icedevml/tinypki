from concurrent.futures import ThreadPoolExecutor
from typing import Annotated

from fastapi import Depends
from sqlalchemy import create_engine, event
from sqlmodel import Session

from .config import TINYPKI_DATABASE_URL, STEPCA_DATABASE_URL, SQLALCHEMY_ECHO


def get_session():
    with Session(engine) as session:
        yield session


SessionDep = Annotated[Session, Depends(get_session)]

# requests to the portal that are handled at the same time (internal/portal.py)
PORTAL_CONNECTIONS = 10
# checks of client certificates at the same time; more than the portal alone could ask for
AUTH_CONNECTIONS = 16

# of the panel and everything in the background
engine = create_engine(TINYPKI_DATABASE_URL, echo=SQLALCHEMY_ECHO)
# Apart, so that nobody else's requests can take all connections. The portal is open to anybody, and everything stops if the
# checks of certificates do: signing in to the panel, and all services behind the gateway.
portal_engine = create_engine(TINYPKI_DATABASE_URL, echo=SQLALCHEMY_ECHO, pool_size=PORTAL_CONNECTIONS, max_overflow=0)
auth_engine = create_engine(TINYPKI_DATABASE_URL, echo=SQLALCHEMY_ECHO, pool_size=AUTH_CONNECTIONS, max_overflow=0)
# as many as connections, so that none of them waits for one
auth_threads = ThreadPoolExecutor(AUTH_CONNECTIONS, thread_name_prefix="auth")


@event.listens_for(engine, "connect")
@event.listens_for(portal_engine, "connect")
@event.listens_for(auth_engine, "connect")
def _use_utc(dbapi_connection, _record):
    # Times are stored without a time zone. PostgreSQL converts the ones sent with a zone using the session's, so
    # it has to be the same everywhere, whatever the database server's default is.
    with dbapi_connection.cursor() as cursor:
        cursor.execute("SET TIME ZONE 'UTC'")

    # SET is transactional, and the pool rolls back when it takes the connection
    dbapi_connection.commit()


# Step CA's database, only ever read from
stepca_engine = create_engine(STEPCA_DATABASE_URL, execution_options={"postgresql_readonly": True})
