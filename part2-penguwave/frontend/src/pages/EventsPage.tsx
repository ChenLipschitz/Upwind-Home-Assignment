import { useEffect, useMemo, useState } from "react";
import { api, ApiError } from "../api";
import type { SecurityEvent } from "../types";

const severityColor = (s: string) => {
  if (s === "HIGH") return "red";
  if (s === "MEDIUM") return "orange";
  return "green";
};

export default function EventsPage() {
  const [events, setEvents] = useState<SecurityEvent[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("ALL");
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);

  useEffect(() => {
    // The server returns only the events this user may see (all for admins, own for others).
    api.getEvents().then(setEvents, (err) =>
      setError(err instanceof ApiError ? err.message : "Failed to load events")
    );
  }, []);

  const filtered = useMemo(() => {
    const term = search.toLowerCase();
    return (events ?? []).filter((e) => {
      const matchesSearch =
        e.title.toLowerCase().includes(term) ||
        e.description.toLowerCase().includes(term) ||
        e.assetHostname.toLowerCase().includes(term);
      const matchesSeverity = severityFilter === "ALL" || e.severity === severityFilter;
      return matchesSearch && matchesSeverity;
    });
  }, [events, search, severityFilter]);

  return (
    <div className="page-container">
      <h1>Security Events</h1>

      <div style={{ marginBottom: 16, display: "flex", gap: 12, alignItems: "center" }}>
        <input
          type="text"
          placeholder="Search events..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          style={{ width: "100%", maxWidth: 400 }}
        />
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          style={{ width: 140 }}
        >
          <option value="ALL">All Severities</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>
      </div>

      {/* Plain JSX: React escapes the search term (the starter injected it as HTML). */}
      {search && (
        <p>
          Showing results for: <strong>{search}</strong> ({filtered.length} events)
        </p>
      )}

      {error && <p className="form-error" role="alert">{error}</p>}
      {!events && !error && <p className="muted">Loading events…</p>}

      {events && (
        <table>
          <thead>
            <tr>
              <th>Severity</th>
              <th>Title</th>
              <th>Asset</th>
              <th>Source IP</th>
              <th>Timestamp</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((event) => (
              <tr
                key={event.id}
                onClick={() => setSelectedEvent(event)}
                style={{ cursor: "pointer" }}
              >
                <td style={{ color: severityColor(event.severity), fontWeight: 600 }}>
                  {event.severity}
                </td>
                <td>{event.title}</td>
                <td style={{ fontFamily: "monospace", fontSize: 13 }}>
                  {event.assetHostname}
                </td>
                <td style={{ fontFamily: "monospace", fontSize: 13 }}>
                  {event.sourceIp}
                </td>
                <td style={{ fontSize: 13 }}>
                  {new Date(event.timestamp).toLocaleString()}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {events && filtered.length === 0 && <p className="muted">No events found.</p>}

      {events && (
        <div style={{ marginTop: 12 }}>
          <button
            onClick={() => {
              const blob = new Blob([JSON.stringify(filtered, null, 2)], { type: "application/json" });
              const url = URL.createObjectURL(blob);
              const a = document.createElement("a");
              a.href = url;
              a.download = "penguwave_events_export.json";
              a.click();
              URL.revokeObjectURL(url);
            }}
            style={{ fontSize: 13 }}
          >
            Export Events (JSON)
          </button>
        </div>
      )}

      {/* Inline event detail */}
      {selectedEvent && (
        <div className="event-detail">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <h2>{selectedEvent.title}</h2>
            <button onClick={() => setSelectedEvent(null)} style={{ cursor: "pointer" }}>
              Close
            </button>
          </div>
          <p>
            <strong>Severity:</strong>{" "}
            <span style={{ color: severityColor(selectedEvent.severity) }}>
              {selectedEvent.severity}
            </span>
          </p>
          <p>
            <strong>Description:</strong>
          </p>
          {/* Event text comes from monitored systems, i.e. potentially from an attacker:
              render it as text, never as HTML (the starter used innerHTML here). */}
          <p className="event-description">{selectedEvent.description}</p>
          <p>
            <strong>Asset:</strong> {selectedEvent.assetHostname} ({selectedEvent.assetIp})
          </p>
          <p>
            <strong>Source IP:</strong> {selectedEvent.sourceIp}
          </p>
          <p>
            <strong>Tags:</strong> {selectedEvent.tags.join(", ")}
          </p>
          <p>
            <strong>Timestamp:</strong> {new Date(selectedEvent.timestamp).toLocaleString()}
          </p>
          <h3>Raw Event Data</h3>
          <pre>{JSON.stringify(selectedEvent, null, 2)}</pre>
        </div>
      )}
    </div>
  );
}
