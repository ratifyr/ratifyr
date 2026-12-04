import { afterEach, vi } from "vitest";
import { cleanup } from "@testing-library/react";
import { createElement, type ImgHTMLAttributes } from "react";

afterEach(cleanup);

// Next's build-time and server-only modules have no meaning in jsdom.
vi.mock("server-only", () => ({}));
vi.mock("next/font/local", () => ({ default: () => ({ className: "font-local", variable: "--font-local" }) }));
vi.mock("next/image", () => ({
  default: ({ priority: _priority, ...props }: ImgHTMLAttributes<HTMLImageElement> & { priority?: boolean }) =>
    createElement("img", props),
}));
vi.mock("next/navigation", () => ({ usePathname: () => "/", useRouter: () => ({ push: vi.fn(), refresh: vi.fn() }) }));
vi.mock("next-auth/react", () => ({
  useSession: () => ({ data: null, status: "unauthenticated" }),
  signOut: vi.fn(),
  signIn: vi.fn(),
  SessionProvider: ({ children }: { children: unknown }) => children,
}));
