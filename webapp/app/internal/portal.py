"""
Keeps the portal, which anybody can send requests to, from taking what the rest of TinyPKI needs to answer.

Everything runs in one process, and the gateway asks it about every request to a service: if it stopped answering, all
services would stop with it. That's why the public endpoints
  - never wait for the database in the event loop, which every other request needs (off_the_loop),
  - have database connections of their own (dependencies.portal_engine),
  - are only handled a few at a time (Admission); the others are refused at once instead of piling up.
"""
import asyncio
import functools
import inspect
from contextlib import contextmanager
from typing import Callable

from fastapi import Request
from sqlmodel import Session

from .access import ME_PATH
from .exc import TinyPKIError, TinyPKIErrorReason
from .proxy import Proxy, sending_proxy
from ..dependencies import PORTAL_CONNECTIONS, portal_engine


def off_the_loop(endpoint: Callable) -> Callable:
    """
    Decorator, below the router's one, for endpoints with a parameter `session`: runs all of the endpoint in another thread.
    A coroutine gets an event loop of its own there, so the database can be waited for between its awaits too.

    The session is opened and closed in that thread, not by a dependency. FastAPI closes those from the application's event
    loop, and until then they would keep their connection and their locks, which the loop might be waiting for itself.
    """
    signature = inspect.signature(endpoint)

    @functools.wraps(endpoint)
    def run(*args, **kwargs):
        with Session(portal_engine) as session:
            result = endpoint(*args, session=session, **kwargs)
            return asyncio.run(result) if inspect.iscoroutine(result) else result

    # FastAPI would find the coroutine function behind it, and wait for something that isn't a coroutine
    del run.__wrapped__
    # what FastAPI reads the request's parameters from
    run.__signature__ = signature.replace(parameters=[p for p in signature.parameters.values() if p.name != "session"])
    return run


class Admission:
    """
    How many requests are handled at the same time. Only used in the event loop, so it needs no lock. The DMZ passes a request
    on when it has all of it, so nobody can hold a place by sending one slowly.
    """

    def __init__(self, limit: int):
        self.limit, self.current = limit, 0

    @contextmanager
    def place(self):
        if self.current >= self.limit:
            raise TinyPKIError(503, TinyPKIErrorReason.PORTAL_BUSY, headers={"Retry-After": "2"})

        self.current += 1

        try:
            yield
        finally:
            self.current -= 1


# each request has one connection, so none of them waits for another one's
admission = Admission(PORTAL_CONNECTIONS)


def needs_admission(request: Request) -> bool:
    """The other public endpoints answer from memory."""
    path = request.scope["path"]
    return path.startswith("/public/api/redeem/") or (path == ME_PATH and sending_proxy(request) is Proxy.EXTRANET)
