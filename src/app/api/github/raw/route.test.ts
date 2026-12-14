import { beforeEach, describe, expect, it, vi } from "vitest";

const getServerAuthToken = vi.fn();
vi.mock("@/auth", () => ({ getServerAuthToken: () => getServerAuthToken() }));
const getContent = vi.fn();
vi.mock("@/lib/github", () => ({ getOctokit: async () => ({ rest: { repos: { getContent } } }) }));

import { GET } from "./route";

const req = (q: Record<string, string>) => new Request(`http://localhost/api/github/raw?${new URLSearchParams(q)}`);
const shot = (path = ".ai-dev-workflow/screens/home.png") => req({ owner: "o", repo: "r", ref: "work/s-1", path });
const hardened = (res: Response) => [res.headers.get("x-content-type-options"), res.headers.get("content-security-policy")];

describe("GET /api/github/raw", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    getServerAuthToken.mockResolvedValue({ accessToken: "gh-token-placeholder" });
    getContent.mockResolvedValue({ data: { type: "file", content: Buffer.from("PNGDATA").toString("base64") } });
  });

  it("401 without a GitHub token -- the middleware is not trusted to have run", async () => {
    getServerAuthToken.mockResolvedValue(null);
    const res = await GET(shot());
    expect(res.status).toBe(401);
    expect(hardened(res)).toEqual(["nosniff", "default-src 'none'; sandbox"]);
    expect(getContent).not.toHaveBeenCalled();
  });

  it("404 when owner, repo, path or ref is missing", async () => {
    for (const missing of ["owner", "repo", "path", "ref"]) {
      const q: Record<string, string> = { owner: "o", repo: "r", ref: "main", path: ".ai-dev-workflow/a.png" };
      delete q[missing];
      expect((await GET(req(q))).status).toBe(404);
    }
    expect(getContent).not.toHaveBeenCalled();
  });

  it("refuses anything outside .ai-dev-workflow/, traversal and backslashes, with hardened headers", async () => {
    for (const path of ["/etc/a.png", "src/a.png", ".ai-dev-workflow/../secrets.png", "../.ai-dev-workflow/a.png", ".ai-dev-workflow\\a.png"]) {
      const res = await GET(shot(path));
      expect(res.status).toBe(404);
      expect(hardened(res)).toEqual(["nosniff", "default-src 'none'; sandbox"]);
    }
    expect(getContent).not.toHaveBeenCalled();
  });

  it("never serves types a browser would run or parse (svg, html, json, no extension)", async () => {
    for (const path of [".ai-dev-workflow/x.svg", ".ai-dev-workflow/x.html", ".ai-dev-workflow/x.json", ".ai-dev-workflow/x"]) {
      expect((await GET(shot(path))).status).toBe(404);
    }
    expect(getContent).not.toHaveBeenCalled();
  });

  it("serves a png inline with its type, a sanitised name and the locked-down headers", async () => {
    const res = await GET(shot('.ai-dev-workflow/screens/home page".PNG'));
    expect(getContent).toHaveBeenCalledWith({ owner: "o", repo: "r", ref: "work/s-1", path: '.ai-dev-workflow/screens/home page".PNG' });
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("image/png");
    expect(res.headers.get("content-disposition")).toBe('inline; filename="home_page_.PNG"');
    expect(hardened(res)).toEqual(["nosniff", "default-src 'none'; sandbox"]);
    expect(Buffer.from(await res.arrayBuffer()).toString()).toBe("PNGDATA");
  });

  it("markdown is text/markdown; jpg is image/jpeg", async () => {
    expect((await GET(shot(".ai-dev-workflow/prd.md"))).headers.get("content-type")).toBe("text/markdown");
    expect((await GET(shot(".ai-dev-workflow/a.jpg"))).headers.get("content-type")).toBe("image/jpeg");
  });

  it("a file over 1MB is re-read as raw bytes on the authenticated call", async () => {
    getContent.mockResolvedValueOnce({ data: { type: "file", content: "" } }).mockResolvedValueOnce({ data: new TextEncoder().encode("BIG").buffer });
    const res = await GET(shot());
    expect(getContent.mock.calls[1][0]).toMatchObject({ mediaType: { format: "raw" } });
    expect(Buffer.from(await res.arrayBuffer()).toString()).toBe("BIG");
  });

  it("404 for a directory, a symlink and a path GitHub does not have; other errors propagate", async () => {
    getContent.mockResolvedValueOnce({ data: [] });
    expect((await GET(shot())).status).toBe(404);
    getContent.mockResolvedValueOnce({ data: { type: "symlink" } });
    expect((await GET(shot())).status).toBe(404);
    getContent.mockRejectedValueOnce(Object.assign(new Error("Not Found"), { status: 404 }));
    expect((await GET(shot())).status).toBe(404);
    getContent.mockRejectedValueOnce(Object.assign(new Error("boom"), { status: 500 }));
    await expect(GET(shot())).rejects.toThrow("boom");
  });
});
