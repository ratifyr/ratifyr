import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { RequirementsLedger } from "./RequirementsLedger";
import type { LedgerEntry } from "@/app/api/repos/ledger/route";

const ENTRIES: LedgerEntry[] = [
  { id: "US-1", kind: "user_story", status: "active", title: "Sign in", source_ticket_id: "t-1111111111" },
  { id: "AC-1.1", kind: "acceptance_criterion", status: "active", description: "Valid password signs in", parent_us_id: "US-1", resolved_at: "2026-12-01" },
  { id: "AC-1.2", kind: "acceptance_criterion", status: "retired", description: "Remember me", parent_us_id: "US-1" },
  { id: "US-2", kind: "user_story", status: "retired", title: "Legacy export", source_ticket_id: "abcdef0123456789", resolved_at: "2026-11-01" },
  { id: "AC-x", kind: "acceptance_criterion", status: "active", description: "Orphan criterion" },
];

function stubFetch(ledger: Response | Error, sessions: Response | Error = new Response(JSON.stringify({ sessions: [] }))) {
  const fetchMock = vi.fn((url: string) => {
    const answer = url.startsWith("/api/repos/ledger") ? ledger : sessions;
    return answer instanceof Error ? Promise.reject(answer) : Promise.resolve(answer);
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("RequirementsLedger", () => {
  it("asks for this repository's ledger and sessions, escaping owner and repo", () => {
    const fetchMock = stubFetch(new Response(JSON.stringify({ entries: [] })));
    render(<RequirementsLedger owner="acme co" repo="web&app" />);
    expect(fetchMock).toHaveBeenCalledWith("/api/repos/ledger?owner=acme%20co&repo=web%26app");
    expect(fetchMock).toHaveBeenCalledWith("/api/sessions/list?owner=acme%20co&repo=web%26app");
  });

  it("shows loading, then the empty state", async () => {
    stubFetch(new Response(JSON.stringify({ entries: [] })));
    render(<RequirementsLedger owner="acme" repo="web" />);
    expect(screen.getByText("Loading requirements…")).toBeTruthy();
    expect(await screen.findByText("No approved requirements recorded for this repository yet.")).toBeTruthy();
  });

  it("shows the error when the ledger request fails", async () => {
    stubFetch(new Response("nope", { status: 503 }));
    render(<RequirementsLedger owner="acme" repo="web" />);
    expect(await screen.findByText("Failed to load requirements (503)")).toBeTruthy();
  });

  it("groups criteria under their story and names the ticket each came from", async () => {
    stubFetch(
      new Response(JSON.stringify({ entries: ENTRIES })),
      new Response(JSON.stringify({ sessions: [{ session_id: "t-1111111111", title: "Add login" }] })),
    );
    render(<RequirementsLedger owner="acme" repo="web" />);
    const signIn = (await screen.findByText("Sign in")).closest("li")!;
    expect(await screen.findByText("from Add login")).toBeTruthy();
    expect(signIn.textContent).toContain("Valid password signs in");
    expect(signIn.textContent).toContain("Remember me");
    // Each criterion carries its status chip, plus Resolved once resolved; the orphan criterion has
    // no story to sit under.
    expect(screen.getByText("Remember me").parentElement?.textContent).toBe("Remember meretired");
    expect(screen.getByText("Valid password signs in").parentElement?.textContent).toBe("Valid password signs inactiveResolved");
    expect(screen.queryByText("Orphan criterion")).toBeNull();
  });

  it("falls back to a short ticket id when the sessions list is unavailable", async () => {
    stubFetch(new Response(JSON.stringify({ entries: ENTRIES })), new Response("", { status: 500 }));
    render(<RequirementsLedger owner="acme" repo="web" />);
    expect(await screen.findByText("from ticket abcdef01")).toBeTruthy();
    expect(screen.getByText("Legacy export").parentElement?.textContent).toBe("Legacy exportretiredResolved");
  });

  it("survives a network failure on the sessions list", async () => {
    stubFetch(new Response(JSON.stringify({ entries: ENTRIES })), new Error("offline"));
    render(<RequirementsLedger owner="acme" repo="web" />);
    expect(await screen.findByText("from ticket t-111111")).toBeTruthy();
  });
});
