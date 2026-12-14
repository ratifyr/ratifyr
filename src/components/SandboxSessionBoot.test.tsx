import { afterEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { useEffect, type ComponentProps } from "react";
import { RunActivityProvider, useRunActivity, type RunActivityInfo } from "@/lib/run-activity-context";
import { SandboxStatusProvider, useSandboxStatus, type SandboxStatus } from "@/lib/sandbox-status-context";
import { SandboxSessionBoot } from "./SandboxSessionBoot";

const NOTICE: RunActivityInfo["workspaceNotice"] = {
  tone: "info",
  text: "This workspace was paused while idle.",
  action: { id: "reconnect", label: "Reconnect" },
};

function activity(workspaceNotice: RunActivityInfo["workspaceNotice"]): RunActivityInfo {
  return {
    runActive: false, interrupted: false, awaitingGate: false, currentStage: null, status: "in_progress",
    finishedWithVerdict: false, containerAlive: false, failureStage: null, failureType: null, failureMessage: null,
    mergeReady: null, reviewId: null, failureGate: null, workspaceNotice,
  };
}

let setStatus: (s: SandboxStatus) => void = () => {};

/** Shows the shared sandbox status and hands the test its setter (AppShell writes it in the app). */
function StatusProbe() {
  const [status, set] = useSandboxStatus();
  useEffect(() => {
    setStatus = set;
  }, [set]);
  return <span data-testid="status">{status}</span>;
}

function SeedActivity({ value }: { value: RunActivityInfo | null }) {
  const [, set] = useRunActivity();
  useEffect(() => set(value), [set, value]);
  return null;
}

const BASE = { sessionId: "sess-1", owner: "acme", repo: "shop", branch: "main" };

function tree(props: Partial<ComponentProps<typeof SandboxSessionBoot>>, seed: RunActivityInfo | null) {
  return (
    <SandboxStatusProvider>
      <RunActivityProvider>
        <SeedActivity value={seed} />
        <StatusProbe />
        <SandboxSessionBoot {...BASE} {...props} />
      </RunActivityProvider>
    </SandboxStatusProvider>
  );
}

function renderBoot(props: Partial<ComponentProps<typeof SandboxSessionBoot>> = {}, seed: RunActivityInfo | null = null) {
  return render(tree(props, seed));
}

function stubFetch(...responses: Array<Response | Error>) {
  const fn = vi.fn(async () => {
    const next = responses.length > 1 ? responses.shift()! : responses[0];
    if (next instanceof Error) throw next;
    return next;
  });
  vi.stubGlobal("fetch", fn);
  return fn;
}

const status = () => screen.getByTestId("status").textContent;

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("SandboxSessionBoot", () => {
  it("shows the preparing bar, posts the provision request, then hides once ready", async () => {
    const fetchMock = stubFetch(new Response(null, { status: 200 }));
    renderBoot({ resume: true, codeGenMode: "draft_verify" });
    expect(screen.getByText("Preparing dev-tool sandbox…")).toBeTruthy();
    await waitFor(() => expect(status()).toBe("ready"));
    expect(screen.queryByText("Preparing dev-tool sandbox…")).toBeNull();

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/sessions/provision");
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({
      sessionId: "sess-1", owner: "acme", repo: "shop", branch: "main", resume: true, codeGenMode: "draft_verify",
    });
  });

  it("skips provisioning for a terminal session and marks the sandbox terminated", async () => {
    const fetchMock = stubFetch(new Response(null, { status: 200 }));
    const { container } = renderBoot({ skip: true });
    await waitFor(() => expect(status()).toBe("terminated"));
    expect(fetchMock).not.toHaveBeenCalled();
    expect(container.textContent).toBe("terminated");
  });

  it("decides once per session: a later skip flip does not provision again", async () => {
    const fetchMock = stubFetch(new Response(null, { status: 200 }));
    const view = renderBoot({ skip: true });
    await waitFor(() => expect(status()).toBe("terminated"));
    view.rerender(tree({ skip: false }, null));
    await act(async () => {});
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("shows the agent's reason for a failed provision and retries on Try again", async () => {
    const fetchMock = stubFetch(
      Response.json({ detail: "resume refused: branch is gone" }, { status: 409 }),
      new Response(null, { status: 200 }),
    );
    renderBoot({ resume: true });
    expect(await screen.findByText(/The workspace couldn't start: resume refused: branch is gone/)).toBeTruthy();
    expect(status()).toBe("error");

    fireEvent.click(screen.getByText("Try again"));
    await waitFor(() => expect(status()).toBe("ready"));
    expect(screen.queryByText(/couldn't start/)).toBeNull();
    // The retry never re-sends the one-shot resume flag.
    const retryBody = JSON.parse(String((fetchMock.mock.calls[1] as unknown as [string, RequestInit])[1].body));
    expect(retryBody.resume).toBe(false);
  });

  it("falls back to the proxy's error, then to the HTTP status, then to a network error message", async () => {
    stubFetch(Response.json({ error: "not signed in" }, { status: 401 }));
    renderBoot();
    expect(await screen.findByText(/couldn't start: not signed in/)).toBeTruthy();

    stubFetch(new Response("<html>", { status: 502 }), new TypeError("Failed to fetch"));
    fireEvent.click(screen.getByText("Try again"));
    expect(await screen.findByText(/couldn't start: HTTP 502/)).toBeTruthy();

    fireEvent.click(screen.getByText("Try again"));
    expect(await screen.findByText(/couldn't start: Failed to fetch/)).toBeTruthy();
  });

  it("offers the server's Reconnect for an idle-paused workspace", async () => {
    const fetchMock = stubFetch(new Response(null, { status: 200 }));
    renderBoot({}, activity(NOTICE));
    await waitFor(() => expect(status()).toBe("ready"));

    act(() => setStatus("paused"));
    expect(screen.getByText("This workspace was paused while idle.")).toBeTruthy();
    fireEvent.click(screen.getByText("Reconnect"));
    await waitFor(() => expect(status()).toBe("ready"));
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(screen.queryByText("This workspace was paused while idle.")).toBeNull();
  });

  it("shows nothing for a paused workspace with no server notice", async () => {
    stubFetch(new Response(null, { status: 200 }));
    const { container } = renderBoot({}, activity(null));
    await waitFor(() => expect(status()).toBe("ready"));
    act(() => setStatus("paused"));
    expect(container.textContent).toBe("paused");
  });
});
