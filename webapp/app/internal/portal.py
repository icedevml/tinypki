"""
Keeps the portal, which anybody can send requests to, from taking what the rest of TinyPKI needs to answer.

Everything runs in one process, and the gateway asks it about every request to a service: if it stopped answering, all
services would stop with it. That's why the public endpoints
  - never wait for the database in the event loop, which every other request needs (off_the_loop),
  - have database connections of their own (dependencies.portal_engine),
  - are only handled a few at a time (Admission), and fewer from one address; the others are refused at once instead of piling up.
"""
import asyncio
import functools
import inspect
from collections import Counter
from contextlib import contextmanager
from typing import Callable

from fastapi import Request
from sqlmodel import Session

from .access import ME_PATH
from .exc import TinyPKIError, TinyPKIErrorReason
from .proxy import Proxy, sending_proxy
from .rate_limit import RateLimit, client_bucket
from ..config import TINYPKI_REDEEM_RATE_LIMIT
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


# of the places below, how many one address can have at the same time, so that its slow requests leave some for others
PLACES_PER_ADDRESS = PORTAL_CONNECTIONS // 2


class Admission:
    """
    How many requests are handled at the same time, altogether and from one address. Only used in the event loop, so it needs no
    lock. The DMZ passes a request on when it has all of it, so nobody can hold a place by sending one slowly.

    An address that sends too many is refused before it gets a place. The endpoints have lower limits of their own, but those
    are checked by requests that already have one: a flood from a single address would take all places just to be refused.
    """

    def __init__(self, limit: int, per_address: int, rate_limit: RateLimit):
        self.limit, self.per_address, self.rate_limit = limit, per_address, rate_limit
        self.current: Counter[str] = Counter()

    @contextmanager
    def place(self, address: str):
        self.rate_limit.check(address)
        bucket = client_bucket(address)

        if self.current.total() >= self.limit or self.current[bucket] >= self.per_address:
            raise TinyPKIError(503, TinyPKIErrorReason.PORTAL_BUSY, headers={"Retry-After": "2"})

        self.current[bucket] += 1

        try:
            yield
        finally:
            self.current[bucket] -= 1

            if not self.current[bucket]:
                del self.current[bucket]


# Each request has one connection, so none of them waits for another one's. The rate is what the endpoints' own limits allow
# together (routers/public_api_redeem.py), and as many again as for redeeming for ME_PATH, which has none
admission = Admission(PORTAL_CONNECTIONS, PLACES_PER_ADDRESS, RateLimit(TINYPKI_REDEEM_RATE_LIMIT * (1 + 4 + 1)))


def needs_admission(request: Request) -> bool:
    """The other public endpoints answer from memory."""
    path = request.scope["path"]
    return path.startswith("/public/api/redeem/") or (path == ME_PATH and sending_proxy(request) is Proxy.EXTRANET)
