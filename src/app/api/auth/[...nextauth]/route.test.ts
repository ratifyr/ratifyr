import { describe, expect, it, vi } from "vitest";

const handlers = vi.hoisted(() => ({ GET: vi.fn(), POST: vi.fn() }));
vi.mock("@/auth", () => ({ handlers }));

import { GET, POST } from "./route";

describe("/api/auth/[...nextauth]", () => {
  it("serves Auth.js's own GET and POST handlers", () => {
    expect(GET).toBe(handlers.GET);
    expect(POST).toBe(handlers.POST);
  });
});
