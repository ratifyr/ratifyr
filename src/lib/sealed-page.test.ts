import { describe, expect, it } from "vitest";
import { sealedPage, sealedPageCsp } from "./sealed-page";

describe("sealedPage", () => {
  it("serves the HTML under its own sandboxed policy that only the app may frame", async () => {
    const res = sealedPage("<p style='color:red'>x</p>");
    expect(res.headers.get("content-type")).toBe("text/html; charset=utf-8");
    expect(res.headers.get("content-security-policy")).toBe(
      "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'",
    );
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("cache-control")).toBe("private, no-store");
    expect(await res.text()).toBe("<p style='color:red'>x</p>");
  });

  it("lets a report open its links in a new tab, and nothing else", () => {
    expect(sealedPageCsp(true).split("; ")[0]).toBe("sandbox allow-popups allow-popups-to-escape-sandbox");
    expect(sealedPageCsp(true)).not.toMatch(/allow-scripts|allow-same-origin|allow-forms|script-src/);
  });
});
