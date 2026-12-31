from app.domain.enums import Severity
from app.domain.errors import NotFoundError
from app.domain.models import User
from app.domain.schemas import Event
from app.repositories.event_repository import EventFilter, EventRepository
from app.security.access_policy import AccessPolicy
from app.services.audit_log import AuditLog


class EventService:
    def __init__(self, events: EventRepository, policy: AccessPolicy, audit: AuditLog):
        self._events = events
        self._policy = policy
        self._audit = audit

    def list_for(
        self, user: User, severity: Severity | None, search: str | None, limit: int, offset: int
    ) -> tuple[list[Event], int]:
        """One page of the matching events this user may see, plus how many match in total. The
        owner restriction is part of the repository query, so search and paging never see others'."""
        where = EventFilter(owner_id=self._policy.event_owner_filter(user), severity=severity, search=search or None)
        return self._events.find(where, limit, offset)

    def get_for(self, user: User, event_id: str) -> Event:
        event = self._events.get(event_id)
        # Someone else's event answers exactly like a missing one, so IDs can't be probed.
        if event is None or not self._policy.can_view_event(user, event):
            if event is not None:
                self._audit.denied("event.read", user.id, event_id)
            raise NotFoundError("Event not found")
        return event
