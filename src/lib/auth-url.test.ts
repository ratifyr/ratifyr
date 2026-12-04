import { describe, expect, it } from "vitest";
import { authUrlProblem } from "./auth-url";

describe("authUrlProblem", () => {
  it("accepts https anywhere, http on loopback only, and unset", () => {
    for (const ok of [undefined, "", "  ", "https://ratifyr.example.com", "https://10.0.0.5:8443",
      "http://localhost:3000", "http://127.0.0.1:3000", "http://[::1]:3000", "HTTP://LOCALHOST"]) {
      expect(authUrlProblem(ok)).toBeNull();
    }
  });

  it("refuses plain http off loopback, other schemes and garbage", () => {
    for (const bad of ["http://ratifyr.example.com", "http://192.168.1.20:3000", "http://0.0.0.0:3000",
      "http://localhost.evil.example", "ftp://localhost", "localhost:3000x", "not a url"]) {
      expect(authUrlProblem(bad)).toMatch(/AUTH_URL/);
    }
  });
});
