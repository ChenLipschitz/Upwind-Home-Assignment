import hashlib
import hmac
import secrets


class DeviceCookies:
    """OWASP "device cookie": proof that this browser has logged in to an account before.

    A login that presents a valid device cookie for the account it targets is limited per device
    only, never by the per-account limit. Strangers can still exhaust the per-account limit, but
    that only locks out browsers that never logged in to the account, not its owner.

    The cookie is `nonce.mac`, where mac = HMAC(secret, email|nonce): it names no account, can't
    be forged without the secret, and is valid only for the account it was issued for.
    """

    def __init__(self, secret: bytes):
        self._secret = secret

    def issue(self, email: str) -> str:
        nonce = secrets.token_urlsafe(16)
        return f"{nonce}.{self._mac(email, nonce)}"

    def device_for(self, cookie: str | None, email: str) -> str | None:
        """The device id (nonce) if the cookie is valid for this email, else None."""
        nonce, _, mac = (cookie or "").partition(".")
        # Bytes: compare_digest rejects non-ASCII str with a TypeError, and the cookie is client input.
        if not nonce or not mac or not hmac.compare_digest(mac.encode(), self._mac(email, nonce).encode()):
            return None
        return nonce

    def _mac(self, email: str, nonce: str) -> str:
        return hmac.new(self._secret, f"{email.lower()}|{nonce}".encode(), hashlib.sha256).hexdigest()
