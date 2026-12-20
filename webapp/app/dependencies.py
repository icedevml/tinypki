from typing import Annotated

from fastapi import Depends
from sqlalchemy import create_engine
from sqlmodel import Session
from starlette.templating import Jinja2Templates

from .config import TINYPKI_DATABASE_URL, STEPCA_DATABASE_URL, SQLALCHEMY_ECHO


def get_session():
    with Session(engine) as session:
        yield session


templates = Jinja2Templates(directory="app/templates")

SessionDep = Annotated[Session, Depends(get_session)]

engine = create_engine(TINYPKI_DATABASE_URL, echo=SQLALCHEMY_ECHO)

# Step CA's database, only ever read from
stepca_engine = create_engine(STEPCA_DATABASE_URL, execution_options={"postgresql_readonly": True})
