import { useEffect, useMemo, useRef, useState } from "react";
import { useLocation } from "react-router-dom";
import { api, ApiError } from "../api";
import type { SecurityEvent } from "../types";

const severityColor = (s: string) => {
  if (s === "HIGH") return "red";
  if (s === "MEDIUM") return "orange";
  return "green";
};

export default function EventsPage() {
  const [events, setEvents] = useState<SecurityEvent[] | null>(null);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("ALL");
  const [selected, setSelected] = useState<SecurityEvent | null>(null);
  const detailRef = useRef<HTMLDivElement>(null);
  // Set when another page sent us here, e.g. a non-admin who opened /users.
  const redirectNotice = (useLocation().state as { notice?: string } | null)?.notice;

  useEffect(() => {
    // The server returns only the events this user may see (all for admins, own for others).
    api.getEvents().then(
      (page) => {
        setEvents(page.items);
        setTotal(page.total);
      },
      (err) => setError(err instanceof ApiError ? err.message : "Failed to load events")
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

  // A selection hidden by the current search or filter closes the detail panel.
  const selectedEvent = selected && filtered.includes(selected) ? selected : null;

  useEffect(() => {
    // The panel renders below the table: bring it into view and move keyboard focus to it.
    detailRef.current?.scrollIntoView?.({ behavior: "smooth", block: "start" });
    detailRef.current?.focus();
  }, [selectedEvent]);

  return (
    <div className="page-container">
      <h1>Security Events</h1>
      {redirectNotice && (
        <p className="form-notice" role="status">
          {redirectNotice}
        </p>
      )}

      <div style={{ marginBottom: 16, display: "flex", gap: 12, alignItems: "center" }}>
        <input
          type="text"
          aria-label="Search events"
          placeholder="Search events..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          style={{ width: "100%", maxWidth: 400 }}
        />
        <select
          aria-label="Filter by severity"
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
      {events && total > events.length && (
        <p className="muted">
          Showing the newest {events.length} of {total} events. Search, filter and export cover
          these {events.length}.
        </p>
      )}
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
              <tr key={event.id} onClick={() => setSelected(event)} style={{ cursor: "pointer" }}>
                <td style={{ color: severityColor(event.severity), fontWeight: 600 }}>
                  {event.severity}
                </td>
                <td>
                  {/* A real button, so the row can be opened from the keyboard too. */}
                  <button type="button" className="btn-link row-title" onClick={() => setSelected(event)}>
                    {event.title}
                  </button>
                </td>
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
              // Revoking right away can cancel the download in some browsers.
              setTimeout(() => URL.revokeObjectURL(url), 1000);
            }}
            style={{ fontSize: 13 }}
          >
            Export Events (JSON)
          </button>
        </div>
      )}

      {/* Inline event detail */}
      {selectedEvent && (
        <div className="event-detail" ref={detailRef} tabIndex={-1} aria-label="Event details">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <h2>{selectedEvent.title}</h2>
            <button onClick={() => setSelected(null)} style={{ cursor: "pointer" }}>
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
