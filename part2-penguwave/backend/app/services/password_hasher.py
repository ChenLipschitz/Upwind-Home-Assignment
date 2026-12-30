from argon2 import PasswordHasher as Argon2Hasher
from argon2.exceptions import InvalidHashError, VerificationError


class PasswordHasher:
    """argon2id with the library's RFC 9106 low-memory defaults (salted, memory-hard)."""

    def __init__(self):
        self._argon2 = Argon2Hasher()
        # Verified against when the email is unknown, so both paths cost the same time.
        self._dummy_hash = self._argon2.hash("timing-equaliser")

    def hash(self, password: str) -> str:
        return self._argon2.hash(password)

    def verify(self, password_hash: str | None, password: str) -> bool:
        try:
            self._argon2.verify(password_hash or self._dummy_hash, password)
        except (VerificationError, InvalidHashError):
            return False
        return password_hash is not None

    def needs_rehash(self, password_hash: str) -> bool:
        return self._argon2.check_needs_rehash(password_hash)
