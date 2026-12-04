/**
 * Public brand strings -- the ONE place the product/company name lives. Internal identifiers
 * (`AIDW_*` env vars, `.ai-dev-workflow/` target-repo dir, the `ai-dev-workflow` branch, DB names)
 * are deliberately NOT derived from these: renaming them is a separate breaking migration.
 * Visual tokens live in src/app/globals.css (from docs/brand/DESIGN.md).
 */
export const PRODUCT_NAME = "ratifyr";
export const COMPANY = "Bancroftway Systems";
export const COMPANY_URL = "https://bancroftway.com";
/** Placeholder until the public repo exists (public-release plan). */
export const GITHUB_URL = "https://github.com/bancroftway/ratifyr";
export const TAGLINE =
  "Human-ratified AI software delivery: specification, plan, tests-first code, audited and scored before it merges.";
