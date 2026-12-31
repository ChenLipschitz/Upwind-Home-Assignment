from typing import Annotated

from fastapi import APIRouter, Query, Response

from app.api.dependencies import CurrentUser, EventServiceDep
from app.domain.schemas import Event, EventQuery

router = APIRouter(prefix="/api/events", tags=["events"])


@router.get("")
def list_events(
    user: CurrentUser, events: EventServiceDep, query: Annotated[EventQuery, Query()], response: Response
) -> list[Event]:
    page, total = events.list_for(user, query.severity, query.q, query.limit, query.offset)
    response.headers["X-Total-Count"] = str(total)
    return page


@router.get("/{event_id}")
def get_event(event_id: str, user: CurrentUser, events: EventServiceDep) -> Event:
    return events.get_for(user, event_id)
