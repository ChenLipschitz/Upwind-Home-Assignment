import time
from collections import deque
from threading import Lock


class LoginRateLimiter:
    """Sliding-window counter of failed logins per account and per client IP.

    The per-account limit stops guessing one user's password from many IPs; the (looser) per-IP
    limit stops one client from spraying many accounts. In-memory, so it is per process; a
    multi-instance deployment would back this with Redis.
    """

    IP_MULTIPLIER = 4
    SWEEP_THRESHOLD = 10_000

    def __init__(self, max_attempts: int, window_seconds: int, clock=time.monotonic):
        self._limits = {"email": max_attempts, "ip": max_attempts * self.IP_MULTIPLIER}
        self._window = window_seconds
        self._clock = clock
        self._failures: dict[tuple[str, str], deque[float]] = {}
        self._lock = Lock()

    def is_blocked(self, email: str, ip: str) -> bool:
        with self._lock:
            return any(self._count(key) >= self._limits[key[0]] for key in self._keys(email, ip))

    def record_failure(self, email: str, ip: str) -> None:
        with self._lock:
            now = self._clock()
            if len(self._failures) > self.SWEEP_THRESHOLD:
                for key in list(self._failures):
                    self._count(key)
            for key in self._keys(email, ip):
                self._count(key)
                self._failures.setdefault(key, deque()).append(now)

    def reset(self, email: str) -> None:
        with self._lock:
            self._failures.pop(("email", email), None)

    @staticmethod
    def _keys(email: str, ip: str) -> tuple[tuple[str, str], ...]:
        return ("email", email), ("ip", ip)

    def _count(self, key: tuple[str, str]) -> int:
        """Drops attempts older than the window (and empty keys, so memory stays bounded)."""
        attempts = self._failures.get(key)
        if attempts is None:
            return 0
        cutoff = self._clock() - self._window
        while attempts and attempts[0] <= cutoff:
            attempts.popleft()
        if not attempts:
            del self._failures[key]
        return len(attempts)
