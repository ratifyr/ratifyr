import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

// Unit tests for src/ (node_modules/next/dist/docs/01-app/02-guides/testing/vitest.md). Vitest's own
// transform compiles TSX from tsconfig's "jsx": "react-jsx", so no React plugin is needed; the alias
// mirrors tsconfig's "@/*" path. The node:test files (*.test.mjs) and the Playwright smoke (e2e/)
// run under their own runners.
export default defineConfig({
  resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
  test: {
    environment: "jsdom",
    include: ["src/**/*.test.{ts,tsx}"],
    setupFiles: ["./vitest.setup.ts"],
    coverage: {
      provider: "v8",
      include: ["src/**/*.{ts,tsx}"],
      exclude: ["src/**/*.test.{ts,tsx}"],
      reporter: ["text-summary", "lcov"],
    },
  },
});
