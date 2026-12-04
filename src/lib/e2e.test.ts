import { afterEach, describe, expect, it, vi } from "vitest";

// The E2E sign-in bypass must never be live in a production build: AIDW_E2E_MODE=1 AND not production.
async function load(mode: string | undefined, nodeEnv: string) {
  vi.resetModules();
  vi.stubEnv("AIDW_E2E_MODE", mode ?? "");
  vi.stubEnv("NODE_ENV", nodeEnv);
  vi.stubEnv("E2E_GITHUB_TOKEN", "pat-e2e");
  vi.spyOn(console, "warn").mockImplementation(() => {});
  return import("./e2e");
}

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("E2E bypass guard", () => {
  it("is on only in a non-production build with AIDW_E2E_MODE=1", async () => {
    expect((await load("1", "development")).E2E_MODE).toBe(true);
    expect((await load("1", "production")).E2E_MODE).toBe(false);
    expect((await load(undefined, "development")).E2E_MODE).toBe(false);
  });

  it("falls back to the E2E token only while the bypass is on", async () => {
    const on = await load("1", "development");
    expect(on.githubAccessToken(null)).toBe("pat-e2e");
    expect(on.githubAccessToken({ accessToken: "user-token" })).toBe("user-token");
    const off = await load("1", "production");
    expect(off.githubAccessToken(null)).toBeUndefined();
  });
});
