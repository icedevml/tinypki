from typing import Annotated

from fastapi import Depends
from sqlalchemy import create_engine, event
from sqlmodel import Session

from .config import TINYPKI_DATABASE_URL, STEPCA_DATABASE_URL, SQLALCHEMY_ECHO


def get_session():
    with Session(engine) as session:
        yield session


SessionDep = Annotated[Session, Depends(get_session)]

engine = create_engine(TINYPKI_DATABASE_URL, echo=SQLALCHEMY_ECHO)


@event.listens_for(engine, "connect")
def _use_utc(dbapi_connection, _record):
    # Times are stored without a time zone. PostgreSQL converts the ones sent with a zone using the session's, so
    # it has to be the same everywhere, whatever the database server's default is.
    with dbapi_connection.cursor() as cursor:
        cursor.execute("SET TIME ZONE 'UTC'")

    # SET is transactional, and the pool rolls back when it takes the connection
    dbapi_connection.commit()


# Step CA's database, only ever read from
stepca_engine = create_engine(STEPCA_DATABASE_URL, execution_options={"postgresql_readonly": True})
