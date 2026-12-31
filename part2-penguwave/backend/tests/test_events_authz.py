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


def expected_matches(term: str, owner: str | None = None) -> list[dict]:
    term = term.casefold()
    return [
        e for e in sorted(ALL_EVENTS, key=lambda e: e["timestamp"], reverse=True)
        if (owner is None or e["userId"] == owner)
        and any(term in e[f].casefold() for f in ("title", "description", "assetHostname"))
    ]


def test_search_runs_on_the_server_over_only_the_events_a_user_may_see(admin, analyst):
    # A term that matches events of the analyst *and* of other users.
    term = next(
        word for e in ALL_EVENTS for word in e["title"].split()
        if len(word) > 3 and {m["userId"] for m in expected_matches(word)} - {"usr-002"}
        and any(m["userId"] == "usr-002" for m in expected_matches(word))
    )
    mine = analyst.get("/api/events", params={"q": term.upper()})  # case-insensitive
    assert [e["id"] for e in mine.json()] == [e["id"] for e in expected_matches(term, "usr-002")]
    assert mine.headers["x-total-count"] == str(len(expected_matches(term, "usr-002")))  # counts only own
    assert {e["id"] for e in mine.json()} <= ANALYST_EVENTS

    everyone = admin.get("/api/events", params={"q": term})
    assert [e["id"] for e in everyone.json()] == [e["id"] for e in expected_matches(term)]
    assert len(everyone.json()) > len(mine.json())


def test_search_severity_and_paging_combine(analyst):
    own = [e for e in expected_matches("", "usr-002")]
    severity = own[0]["severity"]
    wanted = [e["id"] for e in own if e["severity"] == severity]
    pages = [analyst.get("/api/events", params={"severity": severity, "limit": 2, "offset": o}) for o in range(0, len(wanted), 2)]
    assert [e["id"] for p in pages for e in p.json()] == wanted
    assert {p.headers["x-total-count"] for p in pages} == {str(len(wanted))}
    assert analyst.get("/api/events", params={"q": "no-such-text-anywhere"}).json() == []


def test_search_term_is_bounded(analyst):
    assert analyst.get("/api/events", params={"q": "x" * 201}).status_code == 400
    assert analyst.get("/api/events", params={"q": "x" * 200}).status_code == 200
