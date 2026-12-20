from typing import Annotated

from fastapi import Depends
from sqlalchemy import URL, create_engine
from sqlmodel import Session
from starlette.templating import Jinja2Templates

from .config import POSTGRES_USER, POSTGRES_PASSWORD, PG_HOST, PG_PORT, STEPCA_DATABASE_URL


def get_session():
    with Session(engine) as session:
        yield session


templates = Jinja2Templates(directory="app/templates")

SessionDep = Annotated[Session, Depends(get_session)]

url_object = URL.create(
    "postgresql",
    username=POSTGRES_USER,
    password=POSTGRES_PASSWORD,
    host=PG_HOST,
    port=PG_PORT,
    database="tinypki")

engine = create_engine(url_object)

# Step CA's database, only ever read from
stepca_engine = create_engine(
    STEPCA_DATABASE_URL or URL.create(
        "postgresql",
        username=POSTGRES_USER,
        password=POSTGRES_PASSWORD,
        host=PG_HOST,
        port=PG_PORT,
        database="stepca"),
    execution_options={"postgresql_readonly": True},
)
