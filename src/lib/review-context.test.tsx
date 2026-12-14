import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, renderHook, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { ReviewProvider, useReview, useReviewModel, type ReviewState } from "./review-context";
import { WorkflowThreadProvider } from "./workflow-thread-context";

const m = vi.hoisted(() => ({
  agent: { id: "agent" },
  runAgent: vi.fn(async () => {}),
  review: null as unknown,
  gateUrl: vi.fn(),
}));
vi.mock("@copilotkit/react-core/v2", () => ({
  useAgent: () => ({ agent: m.agent }),
  useCopilotKit: () => ({ copilotkit: { runAgent: m.runAgent } }),
}));
vi.mock("@/components/GateButton", () => ({
  useGateFetch: (url: string) => {
    m.gateUrl(url);
    return m.review;
  },
}));

const OPEN = {
  open: true,
  id: "review-1",
  stage: "stage-a",
  kind: "approval",
  card: true,
  title: "Approve the draft?",
  actions: [{ id: "approve", label: "Approve", style: "primary", needs_text: false, hint: null, enabled: true }],
  requirements: null,
};

const wrapper = ({ children }: { children: ReactNode }) => <WorkflowThreadProvider threadId="t/1">{children}</WorkflowThreadProvider>;
const reply = (status: number, body?: unknown) =>
  ({ status, json: async () => (body === undefined ? Promise.reject(new Error("no body")) : body) }) as Response;

describe("useReviewModel", () => {
  beforeEach(() => {
    m.review = OPEN;
    m.runAgent.mockClear();
    m.gateUrl.mockClear();
  });
  afterEach(() => vi.unstubAllGlobals());

  it("reads this thread's review and reports a closed one before the first response", () => {
    m.review = null;
    const { result } = renderHook(() => useReviewModel(), { wrapper });
    expect(m.gateUrl).toHaveBeenCalledWith("/api/sessions/t%2F1/review");
    expect(result.current.review).toEqual({ open: false, id: null, stage: null, kind: null, requirements: null });
    expect(result.current.submitting).toBe(false);
    expect(result.current.error).toBeNull();
  });

  it("does not post when no review is open", async () => {
    m.review = { ...OPEN, open: false };
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const { result } = renderHook(() => useReviewModel(), { wrapper });
    await act(async () => expect(await result.current.submit("approve")).toBe(false));
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("posts the action bound to the shown review, then watches the resumed run", async () => {
    const fetchMock = vi.fn(async () => reply(202));
    vi.stubGlobal("fetch", fetchMock);
    const { result, rerender } = renderHook(() => useReviewModel(), { wrapper });

    let accepted = false;
    await act(async () => {
      accepted = await result.current.submit("reject", "Needs more detail", { posture: "public" });
    });
    expect(accepted).toBe(true);
    expect(fetchMock).toHaveBeenCalledWith("/api/sessions/t%2F1/review", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ stage: "stage-a", review_id: "review-1", action_id: "reject", text: "Needs more detail", posture: "public" }),
    });
    expect(m.runAgent).toHaveBeenCalledWith({ agent: m.agent, forwardedProps: { attachOnly: true } });
    // Stays "submitting" until the server's review moves on...
    expect(result.current.submitting).toBe(true);
    m.review = { ...OPEN, id: "review-2" };
    rerender();
    expect(result.current.submitting).toBe(false);
  });

  it("shows the server's refusal detail verbatim, only for the review it was about", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => reply(409, { detail: "The draft changed since you opened it." })));
    const { result, rerender } = renderHook(() => useReviewModel(), { wrapper });
    await act(async () => expect(await result.current.submit("approve")).toBe(false));
    expect(result.current.error).toBe("The draft changed since you opened it.");
    expect(result.current.submitting).toBe(false);
    expect(m.runAgent).not.toHaveBeenCalled();

    m.review = { ...OPEN, id: "review-2" };
    rerender();
    expect(result.current.error).toBeNull();
  });

  it("falls back to the HTTP status when the refusal has no usable detail", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => reply(500)));
    const { result } = renderHook(() => useReviewModel(), { wrapper });
    await act(async () => {
      await result.current.submit("approve");
    });
    expect(result.current.error).toBe("HTTP 500");

    vi.stubGlobal("fetch", vi.fn(async () => reply(422, { detail: [{ msg: "bad" }] })));
    await act(async () => {
      await result.current.submit("approve");
    });
    expect(result.current.error).toBe("HTTP 422");
  });

  it("reports a network failure as the error", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => Promise.reject(new Error("Failed to fetch"))));
    const { result } = renderHook(() => useReviewModel(), { wrapper });
    await act(async () => expect(await result.current.submit("approve")).toBe(false));
    expect(result.current.error).toBe("Failed to fetch");

    vi.stubGlobal("fetch", vi.fn(async () => Promise.reject("socket closed")));
    await act(async () => {
      await result.current.submit("approve");
    });
    expect(result.current.error).toBe("socket closed");
  });

  it("is submitting while the post is in flight", async () => {
    let finish: (r: Response) => void = () => {};
    vi.stubGlobal("fetch", vi.fn(() => new Promise<Response>((r) => (finish = r))));
    const { result } = renderHook(() => useReviewModel(), { wrapper });
    let pending: Promise<boolean> = Promise.resolve(false);
    act(() => {
      pending = result.current.submit("approve");
    });
    expect(result.current.submitting).toBe(true);
    await act(async () => {
      finish(reply(400, { detail: "no" }));
      await pending;
    });
    expect(result.current.submitting).toBe(false);
  });
});

describe("useReview", () => {
  it("defaults to a closed review whose submit does nothing", async () => {
    const { result } = renderHook(() => useReview());
    expect(result.current.review.open).toBe(false);
    expect(await result.current.submit("approve")).toBe(false);
  });

  it("reads the state a ReviewProvider shares", () => {
    const state: ReviewState = { review: OPEN as ReviewState["review"], submitting: true, error: "nope", submit: async () => true };
    function Probe() {
      const { review, error } = useReview();
      return <p>{`${review.title} ${error}`}</p>;
    }
    render(
      <ReviewProvider value={state}>
        <Probe />
      </ReviewProvider>,
    );
    expect(screen.getByText("Approve the draft? nope")).toBeTruthy();
  });
});
