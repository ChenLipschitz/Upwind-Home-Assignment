import json
from abc import ABC, abstractmethod
from pathlib import Path

from pydantic import TypeAdapter

from app.domain.schemas import Event


class EventRepository(ABC):
    """Read-only source of security events. Swap the implementation for a DB or SIEM client."""

    @abstractmethod
    def list(self) -> list[Event]: ...

    @abstractmethod
    def get(self, event_id: str) -> Event | None: ...


class JsonEventRepository(EventRepository):
    """Loads and validates the JSON file once at startup; lookups are then in-memory."""

    def __init__(self, path: Path):
        raw = json.loads(path.read_text(encoding="utf-8"))
        events = TypeAdapter(list[Event]).validate_python(raw)
        events.sort(key=lambda e: e.timestamp, reverse=True)
        self._events = tuple(events)
        self._by_id = {event.id: event for event in events}

    def list(self) -> list[Event]:
        return list(self._events)

    def get(self, event_id: str) -> Event | None:
        return self._by_id.get(event_id)
