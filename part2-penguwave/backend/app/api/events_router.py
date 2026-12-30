from fastapi import APIRouter

from app.api.dependencies import CurrentUser, EventServiceDep
from app.domain.enums import Severity
from app.domain.schemas import Event

router = APIRouter(prefix="/api/events", tags=["events"])


@router.get("")
def list_events(user: CurrentUser, events: EventServiceDep, severity: Severity | None = None) -> list[Event]:
    return events.list_for(user, severity)


@router.get("/{event_id}")
def get_event(event_id: str, user: CurrentUser, events: EventServiceDep) -> Event:
    return events.get_for(user, event_id)
