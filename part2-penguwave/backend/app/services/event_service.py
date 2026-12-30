from app.domain.enums import Severity
from app.domain.errors import NotFoundError
from app.domain.models import User
from app.domain.schemas import Event
from app.repositories.event_repository import EventRepository
from app.security.access_policy import AccessPolicy


class EventService:
    def __init__(self, events: EventRepository, policy: AccessPolicy):
        self._events = events
        self._policy = policy

    def list_for(self, user: User, severity: Severity | None = None) -> list[Event]:
        return [
            event
            for event in self._events.list()
            if self._policy.can_view_event(user, event) and (severity is None or event.severity == severity)
        ]

    def get_for(self, user: User, event_id: str) -> Event:
        event = self._events.get(event_id)
        # Someone else's event answers exactly like a missing one, so IDs can't be probed.
        if event is None or not self._policy.can_view_event(user, event):
            raise NotFoundError("Event not found")
        return event
