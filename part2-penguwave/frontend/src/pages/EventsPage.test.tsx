import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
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

vi.mock("../api", () => ({
  api: { getEvents: () => Promise.resolve({ items: [hostile], total: 1 }) },
  ApiError: class extends Error {},
}));

afterEach(cleanup);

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
