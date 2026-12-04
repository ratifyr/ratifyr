import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { COMPANY, PRODUCT_NAME } from "@/lib/brand";

// The root layout's brand surface (DESIGN.md §7, §21): request-time metadataBase, the social preview,
// and the self-hosted font. The layout's runtime pieces are stubbed; only generateMetadata runs.
const requestHeaders = new Map<string, string>();
vi.mock("next/headers", () => ({ headers: async () => ({ get: (k: string) => requestHeaders.get(k) ?? null }) }));
vi.mock("@/auth", () => ({ auth: async () => null }));
vi.mock("./providers", () => ({ Providers: ({ children }: { children: unknown }) => children }));
vi.mock("@/components/LicenseBanner", () => ({ LicenseBanner: () => null, LicenseFooterLine: () => null }));
vi.mock("@/components/WorkspaceHeader", () => ({ WorkspaceHeader: () => null }));
vi.mock("@/components/BrandFooter", () => ({ BrandFooter: () => null }));

const { generateMetadata } = await import("./layout");

afterEach(() => {
  vi.unstubAllEnvs();
  requestHeaders.clear();
});

function pngSize(path: string): [number, number] {
  const png = readFileSync(path);
  return [png.readUInt32BE(16), png.readUInt32BE(20)]; // IHDR width, height
}

function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return sourceFiles(path);
    return /\.(ts|tsx|mts|mjs|js)$/.test(name) ? [path] : [];
  });
}

describe("root layout metadata", () => {
  it("names the product and company and asks for a large social card", async () => {
    vi.stubEnv("AUTH_URL", "https://ratifyr.example.com");
    const meta = await generateMetadata();
    // §21: "<product> — <company>", and "<page> · <product> — <company>" on a route that sets a title.
    expect(meta.title).toEqual({ default: `${PRODUCT_NAME} — ${COMPANY}`, template: `%s · ${PRODUCT_NAME} — ${COMPANY}` });
    expect(meta.openGraph).toMatchObject({ siteName: PRODUCT_NAME, type: "website" });
    expect(meta.twitter).toMatchObject({ card: "summary_large_image" });
    expect(String(meta.metadataBase)).toBe("https://ratifyr.example.com/");
  });

  it("falls back to the request's host, trusting forwarded headers only with AUTH_TRUST_HOST", async () => {
    vi.stubEnv("AUTH_URL", "");
    requestHeaders.set("host", "localhost:3000");
    requestHeaders.set("x-forwarded-host", "evil.example");
    requestHeaders.set("x-forwarded-proto", "https");
    expect(String((await generateMetadata()).metadataBase)).toBe("http://localhost:3000/");
    vi.stubEnv("AUTH_TRUST_HOST", "true");
    expect(String((await generateMetadata()).metadataBase)).toBe("https://evil.example/");
  });
});

describe("social preview", () => {
  it("ships 1200x630 Open Graph and Twitter images with alt text naming the product", () => {
    for (const name of ["opengraph-image", "twitter-image"]) {
      expect(pngSize(`src/app/${name}.png`)).toEqual([1200, 630]);
      expect(readFileSync(`src/app/${name}.alt.txt`, "utf8")).toContain(PRODUCT_NAME);
    }
  });
});

describe("fonts", () => {
  it("never loads a font from Google (DESIGN.md §7: self-hosted, works offline)", () => {
    const offenders = sourceFiles("src").filter((f) => readFileSync(f, "utf8").includes("next/font/" + "google"));
    expect(offenders).toEqual([]);
  });
});
