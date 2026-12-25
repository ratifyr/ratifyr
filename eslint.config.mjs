import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

const eslintConfig = defineConfig([
  ...nextVitals,
  ...nextTs,
  // Override default ignores of eslint-config-next.
  globalIgnores([
    // Default ignores of eslint-config-next:
    ".next/**",
    "out/**",
    "build/**",
    "next-env.d.ts",
    // The Python agent's tree (sandbox-image JS payloads, vendored plugins) is not frontend
    // code -- linting it turned the CI `lint` gate red on files this config was never meant for.
    "agent/**",
  ]),
  // next/image writes style="color:transparent" on every image, a style attribute the app's CSP blocks
  // (src/proxy.ts: style-src 'self'). The app's images are SVGs it would not optimize anyway: plain <img>.
  {
    rules: {
      "@next/next/no-img-element": "off",
      "no-restricted-imports": ["error", { paths: [{ name: "next/image", message: "It writes a style attribute the CSP blocks: use <img>." }] }],
    },
  },
]);

export default eslintConfig;
