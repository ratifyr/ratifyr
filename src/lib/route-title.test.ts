import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { repoTitle } from "./route-title";

const APP = resolve("src/app");
const declaresTitle = (file: string) => existsSync(file) && /export const (metadata|generateMetadata)\b/.test(readFileSync(file, "utf8"));

// §21 / §26: every route but the landing page names itself, so the root layout's title template is used.
describe("route titles", () => {
  const pages = (readdirSync(APP, { recursive: true }) as string[])
    .filter((p) => p.replace(/\\/g, "/").endsWith("page.tsx"))
    .map((p) => join(APP, p))
    .filter((p) => dirname(p) !== join(APP, "(boxed)")); // the landing page keeps the default title
  for (const page of pages) {
    it(`${page.slice(APP.length + 1)} has a title`, () => {
      let dir = dirname(page);
      let found = declaresTitle(page);
      while (!found && dir !== APP) {
        found = declaresTitle(join(dir, "layout.tsx"));
        dir = dirname(dir);
      }
      expect(found).toBe(true);
    });
  }

  it("repoTitle names the repository", async () => {
    const meta = await repoTitle("Tickets")({ params: Promise.resolve({ owner: "acme", repo: "web%20app" }) });
    expect(meta.title).toBe("Tickets · acme/web app");
  });
});
