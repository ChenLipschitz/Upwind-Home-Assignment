import json
import logging
import re
from dataclasses import dataclass, field

logger = logging.getLogger("penguwave.audit")

# Values made only of these characters are logged as-is; anything else is JSON-quoted, which escapes
# newlines, control characters, Unicode line separators and quotes. So a user-chosen email, ID or
# path can never forge an extra log line or a fake field such as "result=success".
_PLAIN = re.compile(r"[A-Za-z0-9@._:/+-]*")


def _safe(value: object) -> str:
    text = str(value)
    return text if _PLAIN.fullmatch(text) else json.dumps(text, ensure_ascii=True)


@dataclass
class AuditEntry:
    action: str
    actor: str
    target: str | None = None
    details: dict[str, object] = field(default_factory=dict)

    def format(self, result: str) -> str:
        parts = [self.action, f"actor={_safe(self.actor)}"]
        if self.target is not None:
            parts.append(f"target={_safe(self.target)}")
        parts += [f"{key}={_safe(value)}" for key, value in self.details.items()]
        return " ".join([*parts, f"result={result}"])


class AuditLog:
    """Request-scoped audit trail: who did what to which account, and whether it succeeded.

    Services `record` an entry when they *start* an action. It is written once the outcome is known:
    after the transaction commits ("success"), or with the reason it was refused or failed (see
    `get_db`). So "success" is only ever written for a change that is really in the database.
    Refused access that changes nothing is written at once with `denied`. Passwords, hashes and
    tokens are never passed in.
    """

    def __init__(self) -> None:
        self._pending: list[AuditEntry] = []

    def record(self, action: str, actor: str, target: str | None = None, **details: object) -> None:
        self._pending.append(AuditEntry(action, actor, target, details))

    def denied(self, action: str, actor: str, target: str | None = None, **details: object) -> None:
        logger.warning(AuditEntry(action, actor, target, details).format("denied"))

    def flush(self, result: str) -> None:
        level = logging.INFO if result == "success" else logging.WARNING
        for entry in self._pending:
            logger.log(level, entry.format(result))
        self._pending.clear()

    def flush_rejected(self, status: int, reason: str) -> None:
        self.flush(f"rejected status={status} reason={_safe(reason)}")
