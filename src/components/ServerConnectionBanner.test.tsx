import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen } from "@testing-library/react";
import { ServerConnectionBanner } from "./ServerConnectionBanner";

const originalFetch = window.fetch;
let network: ReturnType<typeof vi.fn>;

beforeEach(() => {
  network = vi.fn(async () => new Response("ok"));
  window.fetch = network as unknown as typeof fetch;
});

afterEach(() => {
  cleanup(); // unmount first: the component restores whatever fetch it wrapped
  window.fetch = originalFetch;
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const banner = () => screen.queryByRole("status");

describe("ServerConnectionBanner", () => {
  it("stays hidden while requests succeed", async () => {
    render(<ServerConnectionBanner />);
    const res = await window.fetch("/api/anything");
    expect(await res.text()).toBe("ok");
    expect(banner()).toBeNull();
  });

  it("shows the banner when a same-origin request fails at the network level, and still rejects", async () => {
    network.mockRejectedValue(new TypeError("Failed to fetch"));
    render(<ServerConnectionBanner />);
    await act(async () => {
      await expect(window.fetch("/api/sessions/list")).rejects.toThrow("Failed to fetch");
    });
    expect(banner()?.textContent).toContain("Can't reach the app server right now");
  });

  it("answers next-auth's session read with the held session instead of rejecting", async () => {
    network.mockRejectedValue(new TypeError("Failed to fetch"));
    render(<ServerConnectionBanner />);
    let body: unknown = "unset";
    await act(async () => {
      const res = await window.fetch("/api/auth/session");
      body = await res.json();
    });
    expect(body).toBeNull(); // the test setup's useSession is signed out
    expect(banner()).not.toBeNull();
  });

  it("rejects a failed session POST like any other request", async () => {
    network.mockRejectedValue(new TypeError("Failed to fetch"));
    render(<ServerConnectionBanner />);
    await act(async () => {
      await expect(window.fetch("/api/auth/session", { method: "POST" })).rejects.toThrow(TypeError);
    });
    expect(banner()).not.toBeNull();
  });

  it("ignores cross-origin failures and non-network errors", async () => {
    render(<ServerConnectionBanner />);
    network.mockRejectedValueOnce(new TypeError("Failed to fetch"));
    await expect(window.fetch("https://elsewhere.example/x")).rejects.toThrow(TypeError);
    network.mockRejectedValueOnce(new Error("aborted"));
    await expect(window.fetch("/api/x")).rejects.toThrow("aborted");
    expect(banner()).toBeNull();
  });

  it("restores the real fetch on unmount", () => {
    const { unmount } = render(<ServerConnectionBanner />);
    expect(window.fetch).not.toBe(network);
    unmount();
    expect(window.fetch).toBe(network);
  });

  it("probes the server on an interval and clears the banner once it answers again", async () => {
    vi.useFakeTimers();
    network.mockRejectedValue(new TypeError("Failed to fetch"));
    render(<ServerConnectionBanner />);

    // The quiet case: no app request fails, the up-interval probe finds the server gone.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_000);
    });
    expect(network).toHaveBeenCalledWith("/favicon.ico", { method: "HEAD", cache: "no-store" });
    expect(banner()).not.toBeNull();

    // While down it re-probes every few seconds and hides the banner on the first answer.
    network.mockResolvedValue(new Response(null, { status: 404 }));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(banner()).toBeNull();
  });

  it("probes when the page becomes visible", async () => {
    network.mockRejectedValue(new TypeError("Failed to fetch"));
    vi.spyOn(document, "visibilityState", "get").mockReturnValue("visible");
    render(<ServerConnectionBanner />);
    await act(async () => {
      document.dispatchEvent(new Event("visibilitychange"));
    });
    expect(network).toHaveBeenCalledWith("/favicon.ico", expect.objectContaining({ method: "HEAD" }));
    expect(banner()).not.toBeNull();
  });

  it("does not probe while the page is hidden", async () => {
    vi.spyOn(document, "visibilityState", "get").mockReturnValue("hidden");
    render(<ServerConnectionBanner />);
    await act(async () => {
      document.dispatchEvent(new Event("visibilitychange"));
    });
    expect(network).not.toHaveBeenCalled();
  });
});
