"""Limit of requests per client address, kept in memory (TinyPKI runs as one process)."""
import ipaddress
import threading
import time
from collections import deque

from fastapi import Request

from .exc import TinyPKIError, TinyPKIErrorReason
from .proxy import client_address

MAX_TRACKED = 20000


def client_bucket(address: str) -> str:
    """One client: an IPv4 address, or an IPv6 /64 (which a single host usually has to itself)."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return address

    if ip.version == 6:
        if ip.ipv4_mapped:
            return str(ip.ipv4_mapped)

        return str(ipaddress.ip_network((ip, 64), strict=False).network_address)

    return str(ip)


class RateLimit:
    """A FastAPI dependency: at most `limit` requests per `window` seconds from one address; 0 disables it."""

    def __init__(self, limit: int, window: float = 60.0):
        self.limit, self.window = limit, window
        self._hits: dict[str, deque[float]] = {}
        # requests are counted in several threads
        self._lock = threading.Lock()

    def _prune(self, now: float) -> None:
        for key in [k for k, hits in self._hits.items() if not hits or now - hits[-1] >= self.window]:
            del self._hits[key]

        if len(self._hits) > MAX_TRACKED:
            # under a flood from many addresses, forgetting is better than growing without bounds
            self._hits.clear()

    def allow(self, address: str, now: float | None = None) -> bool:
        if self.limit <= 0:
            return True

        now = time.monotonic() if now is None else now
        bucket = client_bucket(address)

        with self._lock:
            if len(self._hits) > MAX_TRACKED:
                self._prune(now)

            hits = self._hits.setdefault(bucket, deque())

            while hits and now - hits[0] >= self.window:
                hits.popleft()

            if len(hits) >= self.limit:
                return False

            hits.append(now)
            return True

    def check(self, address: str) -> None:
        if not self.allow(address):
            raise TinyPKIError(429, TinyPKIErrorReason.RATE_LIMITED, headers={"Retry-After": str(int(self.window))})

    def __call__(self, request: Request) -> None:
        self.check(client_address(request))
