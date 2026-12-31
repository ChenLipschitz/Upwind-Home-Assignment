import json
from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from pydantic import TypeAdapter

from app.domain.enums import Severity
from app.domain.schemas import Event

SEARCH_FIELDS = ("title", "description", "assetHostname")


@dataclass(frozen=True)
class EventFilter:
    """What one list request may and wants to see. `owner_id` comes from AccessPolicy, never from
    the client: None means every owner (admins), otherwise only that user's events."""

    owner_id: str | None
    severity: Severity | None = None
    search: str | None = None  # case-insensitive substring of title, description or asset hostname


class EventRepository(ABC):
    """Read-only source of security events. Swap the implementation for a DB or SIEM client: the
    owner filter is part of the query (e.g. WHERE user_id = :owner), so authorization, filtering
    and pagination happen in one place and a page never holds someone else's event."""

    @abstractmethod
    def find(self, where: EventFilter, limit: int, offset: int) -> tuple[list[Event], int]:
        """One page of matching events, newest first, and how many match in total."""

    @abstractmethod
    def get(self, event_id: str) -> Event | None: ...


class InMemoryEventRepository(EventRepository):
    def __init__(self, events: Iterable[Event]):
        self._events = tuple(sorted(events, key=lambda e: e.timestamp, reverse=True))
        self._by_id = {event.id: event for event in self._events}

    def find(self, where: EventFilter, limit: int, offset: int) -> tuple[list[Event], int]:
        term = where.search.casefold() if where.search else None
        matches = [
            event
            for event in self._events
            if (where.owner_id is None or event.userId == where.owner_id)
            and (where.severity is None or event.severity == where.severity)
            and (term is None or any(term in getattr(event, f).casefold() for f in SEARCH_FIELDS))
        ]
        return matches[offset : offset + limit], len(matches)

    def get(self, event_id: str) -> Event | None:
        return self._by_id.get(event_id)


class JsonEventRepository(InMemoryEventRepository):
    """Loads and validates the JSON file once at startup; lookups are then in-memory."""

    def __init__(self, path: Path):
        raw = json.loads(path.read_text(encoding="utf-8"))
        super().__init__(TypeAdapter(list[Event]).validate_python(raw))
