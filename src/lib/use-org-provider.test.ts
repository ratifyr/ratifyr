import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, renderHook, waitFor } from "@testing-library/react";
import { PROVIDER_LABELS, invalidateOrgProvider, providerLabel, useOrgProvider } from "./use-org-provider";

const ok = (body: unknown) => ({ ok: true, json: async () => body }) as Response;

describe("useOrgProvider", () => {
  beforeEach(() => invalidateOrgProvider());
  afterEach(() => vi.unstubAllGlobals());

  it("reads the org provider from the settings endpoint", async () => {
    const fetchMock = vi.fn(async () => ok({ provider: "claude" }));
    vi.stubGlobal("fetch", fetchMock);
    const { result } = renderHook(() => useOrgProvider());
    expect(result.current).toBeNull();
    await waitFor(() => expect(result.current).toBe("claude"));
    expect(fetchMock).toHaveBeenCalledWith("/api/settings/organization");
  });

  it("shares one request across mounts until invalidated", async () => {
    const fetchMock = vi.fn(async () => ok({ provider: "copilot" }));
    vi.stubGlobal("fetch", fetchMock);
    const first = renderHook(() => useOrgProvider());
    const second = renderHook(() => useOrgProvider());
    await waitFor(() => expect(second.result.current).toBe("copilot"));
    expect(first.result.current).toBe("copilot");
    expect(fetchMock).toHaveBeenCalledTimes(1);

    invalidateOrgProvider();
    renderHook(() => useOrgProvider());
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
  });

  it.each([
    ["a non-ok response", async () => ({ ok: false, json: async () => ({}) }) as Response],
    ["a body without a provider", async () => ok({})],
    ["a network error", async () => Promise.reject(new Error("offline"))],
  ])("stays null on %s and retries on the next mount", async (_why, failure) => {
    const fetchMock = vi.fn(failure);
    vi.stubGlobal("fetch", fetchMock);
    const { result } = renderHook(() => useOrgProvider());
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    await act(async () => {});
    expect(result.current).toBeNull();

    fetchMock.mockImplementation(async () => ok({ provider: "claude" }));
    const retry = renderHook(() => useOrgProvider());
    await waitFor(() => expect(retry.result.current).toBe("claude"));
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("does not set state after unmount", async () => {
    let resolve: (r: Response) => void = () => {};
    vi.stubGlobal("fetch", vi.fn(() => new Promise<Response>((r) => (resolve = r))));
    const { result, unmount } = renderHook(() => useOrgProvider());
    unmount();
    await act(async () => resolve(ok({ provider: "claude" })));
    expect(result.current).toBeNull();
  });
});

describe("providerLabel", () => {
  it("labels claude as Claude Code and anything else as Copilot", () => {
    expect(providerLabel("claude")).toBe(PROVIDER_LABELS.claude);
    expect(providerLabel("copilot")).toBe("GitHub Copilot");
    expect(providerLabel("something-new")).toBe("GitHub Copilot");
  });
});
