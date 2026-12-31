import time
from collections import deque
from threading import Lock


class LoginRateLimiter:
    """Sliding-window limit on login attempts, checked and counted in one atomic step.

    Three counters, each over the same window:
    - per (account, IP): the tight limit. Stops one client guessing one password.
    - per account: looser, stops guessing one password from many IPs. Looser so a stranger can't
      lock a real user (or the last admin) out with a handful of bad attempts.
    - per IP: looser, stops one client spraying many accounts.

    An attempt is counted *before* the password is checked, so parallel requests can't all slip
    past the check while argon2 runs. A successful login takes its attempt back. In-memory, so it
    is per process; several instances would share it through Redis.
    """

    SPREAD_MULTIPLIER = 4
    SWEEP_THRESHOLD = 10_000

    def __init__(self, max_attempts: int, window_seconds: int, clock=time.monotonic):
        self._limits = {
            "pair": max_attempts,
            "email": max_attempts * self.SPREAD_MULTIPLIER,
            "ip": max_attempts * self.SPREAD_MULTIPLIER,
        }
        self._window = window_seconds
        self._clock = clock
        self._attempts: dict[tuple[str, str], deque[float]] = {}
        self._lock = Lock()

    def try_acquire(self, email: str, ip: str) -> bool:
        """Counts an attempt and returns True, or returns False (counting nothing) if over a limit."""
        with self._lock:
            if len(self._attempts) > self.SWEEP_THRESHOLD:
                for key in list(self._attempts):
                    self._count(key)
            keys = self._keys(email, ip)
            if any(self._count(key) >= self._limits[key[0]] for key in keys):
                return False
            now = self._clock()
            for key in keys:
                self._attempts.setdefault(key, deque()).append(now)
            return True

    def record_success(self, email: str, ip: str) -> None:
        """Correct password: forget the account's failures and give back this attempt's IP slot."""
        with self._lock:
            pair, account, ip_key = self._keys(email, ip)
            self._attempts.pop(pair, None)
            self._attempts.pop(account, None)
            if self._attempts.get(ip_key):
                self._attempts[ip_key].pop()

    @staticmethod
    def _keys(email: str, ip: str) -> tuple[tuple[str, str], ...]:
        return ("pair", f"{email}|{ip}"), ("email", email), ("ip", ip)

    def _count(self, key: tuple[str, str]) -> int:
        """Drops attempts older than the window (and empty keys, so memory stays bounded)."""
        attempts = self._attempts.get(key)
        if attempts is None:
            return 0
        cutoff = self._clock() - self._window
        while attempts and attempts[0] <= cutoff:
            attempts.popleft()
        if not attempts:
            del self._attempts[key]
        return len(attempts)
