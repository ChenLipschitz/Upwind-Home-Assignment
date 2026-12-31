import { useEffect, useRef, useState } from "react";
import { useLocation } from "react-router-dom";
import { api, ApiError, EVENTS_PAGE_SIZE, type Page } from "../api";
import type { SecurityEvent, Severity } from "../types";

const severityColor = (s: string) => {
  if (s === "HIGH") return "red";
  if (s === "MEDIUM") return "orange";
  return "green";
};

// Wait this long after the last keystroke before searching, so typing doesn't send a request per key.
const SEARCH_DEBOUNCE_MS = 300;

export default function EventsPage() {
  const [page, setPage] = useState<Page<SecurityEvent> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState(""); // the search term actually sent (debounced)
  const [severityFilter, setSeverityFilter] = useState("ALL");
  const [offset, setOffset] = useState(0);
  const [exporting, setExporting] = useState(false);
  const [selected, setSelected] = useState<SecurityEvent | null>(null);
  const detailRef = useRef<HTMLDivElement>(null);
  const latestLoad = useRef(0);
  // Set when another page sent us here, e.g. a non-admin who opened /users.
  const redirectNotice = (useLocation().state as { notice?: string } | null)?.notice;

  const severity = severityFilter === "ALL" ? undefined : (severityFilter as Severity);

  useEffect(() => {
    const timer = setTimeout(() => {
      setQuery(search.trim());
      setOffset(0);
    }, SEARCH_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [search]);

  useEffect(() => {
    // Search, severity and paging run on the server, which only ever returns the events this
    // user may see (all for admins, their own for others), so results cover every visible event.
    const thisLoad = ++latestLoad.current;
    api.getEvents({ q: query || undefined, severity, offset }).then(
      (result) => {
        if (thisLoad !== latestLoad.current) return; // a newer search is on its way
        setPage(result);
        setError(null);
      },
      (err) => {
        if (thisLoad === latestLoad.current) setError(err instanceof ApiError ? err.message : "Failed to load events");
      }
    );
  }, [query, severity, offset]);

  const events = page?.items ?? null;
  const total = page?.total ?? 0;

  // A selection that isn't on the current page of results closes the detail panel.
  const selectedEvent = selected && events?.some((e) => e.id === selected.id) ? selected : null;

  useEffect(() => {
    // The panel renders below the table: bring it into view and move keyboard focus to it.
    detailRef.current?.scrollIntoView?.({ behavior: "smooth", block: "start" });
    detailRef.current?.focus();
  }, [selectedEvent]);

  const exportEvents = async () => {
    setExporting(true);
    try {
      const all = await api.getAllEvents({ q: query || undefined, severity });
      const blob = new Blob([JSON.stringify(all, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "penguwave_events_export.json";
      a.click();
      // Revoking right away can cancel the download in some browsers.
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Export failed");
    } finally {
      setExporting(false);
    }
  };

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
          onChange={(e) => {
            setSeverityFilter(e.target.value);
            setOffset(0);
          }}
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
          Showing results for: <strong>{search}</strong>
          {query === search.trim() && page ? ` (${total} events)` : ""}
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
            {events.map((event) => (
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

      {events && events.length === 0 && <p className="muted">No events found.</p>}

      {events && total > 0 && (
        <div style={{ marginTop: 12, display: "flex", gap: 12, alignItems: "center" }}>
          <span className="muted">
            {offset + 1}–{offset + events.length} of {total}
          </span>
          <button
            type="button"
            disabled={offset === 0}
            onClick={() => setOffset(Math.max(0, offset - EVENTS_PAGE_SIZE))}
          >
            Previous
          </button>
          <button
            type="button"
            disabled={offset + events.length >= total}
            onClick={() => setOffset(offset + EVENTS_PAGE_SIZE)}
          >
            Next
          </button>
        </div>
      )}

      {events && (
        <div style={{ marginTop: 12 }}>
          {/* Every matching event, not just this page. */}
          <button onClick={() => void exportEvents()} disabled={exporting || total === 0} style={{ fontSize: 13 }}>
            {exporting ? "Exporting…" : "Export Events (JSON)"}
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
