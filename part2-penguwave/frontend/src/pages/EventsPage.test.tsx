import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import EventsPage from "./EventsPage";
import type { SecurityEvent } from "../types";

// Event text comes from monitored machines, so an attacker may have written it.
const hostile: SecurityEvent = {
  id: "evt-x",
  timestamp: "2025-02-18T10:00:00Z",
  severity: "HIGH",
  title: '<img src=x onerror="window.__pwned = 1">',
  description: '<script>window.__pwned = 2</script><b id="injected">bold</b>',
  assetHostname: "<i>host</i>",
  assetIp: "10.0.0.1",
  sourceIp: "10.0.0.2",
  tags: ["<u>tag</u>"],
  userId: "usr-002",
};

const getEvents = vi.fn((query?: unknown) => Promise.resolve({ items: [hostile], total: 1, query }));

vi.mock("../api", () => ({
  api: { getEvents: (query: unknown) => getEvents(query) },
  ApiError: class extends Error {},
  EVENTS_PAGE_SIZE: 50,
}));

afterEach(() => {
  cleanup();
  getEvents.mockClear();
  vi.useRealTimers();
});

describe("EventsPage renders untrusted text as text", () => {
  it("never turns event fields or the search term into HTML", async () => {
    const { container } = render(
      <MemoryRouter>
        <EventsPage />
      </MemoryRouter>
    );

    // Open the detail panel for the hostile event.
    fireEvent.click(await screen.findByText(hostile.title));
    expect(screen.getByText(hostile.description)).toBeTruthy();

    // Search with markup in the term.
    const term = '<svg onload="window.__pwned = 3"><b>x</b>';
    fireEvent.change(screen.getByPlaceholderText("Search events..."), { target: { value: term } });
    expect(screen.getByText(term)).toBeTruthy();

    // Every payload is visible as literal text, and none became an element or ran.
    expect(container.querySelector("img, script, svg, b, i, u, #injected")).toBeNull();
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
  });
});

describe("EventsPage searches on the server", () => {
  it("sends the search (debounced) and the severity to the API, starting again at the first page", async () => {
    vi.useFakeTimers();
    render(
      <MemoryRouter>
        <EventsPage />
      </MemoryRouter>
    );
    await act(async () => {});
    expect(getEvents).toHaveBeenLastCalledWith({ q: undefined, severity: undefined, offset: 0 });

    fireEvent.change(screen.getByPlaceholderText("Search events..."), { target: { value: "s" } });
    fireEvent.change(screen.getByPlaceholderText("Search events..."), { target: { value: "ssh " } });
    expect(getEvents).toHaveBeenCalledTimes(1); // nothing sent while typing
    await act(async () => {
      vi.advanceTimersByTime(300);
    });
    expect(getEvents).toHaveBeenCalledTimes(2);
    expect(getEvents).toHaveBeenLastCalledWith({ q: "ssh", severity: undefined, offset: 0 });

    fireEvent.change(screen.getByLabelText("Filter by severity"), { target: { value: "HIGH" } });
    await act(async () => {});
    expect(getEvents).toHaveBeenLastCalledWith({ q: "ssh", severity: "HIGH", offset: 0 });
  });
});
