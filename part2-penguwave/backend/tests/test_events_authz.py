import json

from app.config import Settings

ALL_EVENTS = json.loads(Settings(_env_file=None).events_file.read_text())
ANALYST_EVENTS = {e["id"] for e in ALL_EVENTS if e["userId"] == "usr-002"}
OTHERS_EVENT = next(e["id"] for e in ALL_EVENTS if e["userId"] != "usr-002")


def test_admin_sees_every_event_newest_first(admin):
    events = admin.get("/api/events").json()
    assert len(events) == len(ALL_EVENTS) == 50
    timestamps = [e["timestamp"] for e in events]
    assert timestamps == sorted(timestamps, reverse=True)


def test_event_shape_matches_the_contract(admin):
    event = admin.get("/api/events/evt-001").json()
    assert event == next(e for e in ALL_EVENTS if e["id"] == "evt-001")


def test_analyst_lists_only_their_own_events(analyst):
    events = analyst.get("/api/events").json()
    assert {e["id"] for e in events} == ANALYST_EVENTS
    assert ANALYST_EVENTS  # sanity: the fixture data really assigns events to usr-002


def test_analyst_cannot_read_someone_elses_event_by_id(analyst):
    response = analyst.get(f"/api/events/{OTHERS_EVENT}")
    # Same answer as a missing event: the analyst can't tell the ID exists.
    assert (response.status_code, response.json()) == (404, {"error": "Event not found"})
    assert analyst.get("/api/events/evt-999").json() == {"error": "Event not found"}


def test_severity_filter_still_respects_ownership(analyst):
    events = analyst.get("/api/events", params={"severity": "HIGH"}).json()
    assert events and all(e["severity"] == "HIGH" and e["id"] in ANALYST_EVENTS for e in events)
