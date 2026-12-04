// PLATFORM-OWNED -- baked root-owned at /opt/aidw/playwright by agent/sandbox-image/Dockerfile.
// e2e_nodes.py runs `playwright test --config /opt/aidw/playwright/aidw.config.mts` from the
// directory holding the repo's own playwright.config.* whenever the local identity provider is up.
// The repo config is used unchanged except:
//   projects    -> one per test persona (runs tests tagged `@as:<slug>`) + `default` (untagged);
//   globalSetup -> the platform's own sign-in (aidw.global-setup.ts beside this file);
//   reporter    -> dropped (e2e passes --reporter=json; a custom path would resolve against HERE);
//   use.ignoreHTTPSErrors -> the identity provider serves a run-local certificate.
// Playwright resolves testDir/outputDir/snapshotDir/tsconfig/globalTeardown/webServer.cwd against
// the directory of the config file it was GIVEN -- this one -- so each is re-resolved against the repo.
// Rules: node: builtins only (a bare '@playwright/test' would resolve from /opt/aidw, not the repo);
// no package.json beside this file (Playwright would take this directory as the project root).
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';

type Persona = { name: string; email: string; roles: string[]; slug: string };

const repoDir = process.cwd(); // e2e cds into the repo config's directory first
const repoFile = ['ts', 'js', 'mts', 'mjs', 'cts', 'cjs'] // Playwright's own lookup order
  .map((ext) => path.join(repoDir, `playwright.config.${ext}`))
  .find((file) => fs.existsSync(file));
if (!repoFile) throw new Error(`no playwright.config.* in ${repoDir}`);

// Load it as Playwright would (requireOrImport): import() when ESM by extension or nearest
// package.json "type", else require() -- which also keeps NODE_PATH (the image's global
// @playwright/test) working; ESM resolution ignores NODE_PATH.
function isEsm(file: string): boolean {
  if (/\.m[jt]s$/.test(file)) return true;
  if (/\.c[jt]s$/.test(file)) return false;
  for (let dir = path.dirname(file); ; dir = path.dirname(dir)) {
    const pkg = path.join(dir, 'package.json');
    if (fs.existsSync(pkg)) {
      try {
        return JSON.parse(fs.readFileSync(pkg, 'utf8')).type === 'module';
      } catch {
        return false;
      }
    }
    if (path.dirname(dir) === dir) return false;
  }
}
const loaded = isEsm(repoFile) ? await import(pathToFileURL(repoFile).href) : createRequire(repoFile)(repoFile);
const repo = loaded && typeof loaded === 'object' && 'default' in loaded ? loaded.default : loaded;

const abs = (p?: string) => (p ? path.resolve(repoDir, p) : undefined);
const personas: Persona[] = JSON.parse(process.env.E2E_PERSONAS || '[]');
const authFile = (slug: string) => path.join(repoDir, 'test-results', '.auth', `${slug}.json`);
// Untagged tests run as the no-role persona (repo_test_users.effective_personas always supplies one).
const fallback = personas.find((p) => !p.roles?.length) ?? personas[0];
const { projects, globalSetup: repoSetup, reporter: _repoReporter, ...base } = repo;
// The repo's own global setup (seed a DB, start a mock) still runs, FIRST; only a legacy
// seam-era platform setup (aidw.global-setup.*) is dropped. Arrays need Playwright >= 1.49.
const setups: string[] = [
  ...[repoSetup ?? []].flat()
    .filter((s: string) => !/(^|[\\/])aidw\.global-setup\.[cm]?[jt]s$/.test(s))
    .map((s: string) => path.resolve(repoDir, s)),
  ...(personas.length ? ['./aidw.global-setup.ts'] : []), // resolved against THIS directory
];
// A repo that declares testDir only per project must not have the whole repo scanned for specs.
const repoTestDir: string | undefined = repo.testDir ?? projects?.find((p: { testDir?: string }) => p.testDir)?.testDir;

export default {
  ...base,
  testDir: abs(repoTestDir) ?? repoDir,
  outputDir: abs(repo.outputDir) ?? path.join(repoDir, 'test-results'),
  snapshotDir: abs(repo.snapshotDir),
  tsconfig: abs(repo.tsconfig),
  globalTeardown: repo.globalTeardown && [repo.globalTeardown].flat().map((s: string) => path.resolve(repoDir, s)),
  webServer: repo.webServer && [repo.webServer].flat().map((w: { cwd?: string }) => ({ ...w, cwd: path.resolve(repoDir, w.cwd ?? '.') })),
  respectGitIgnore: repo.respectGitIgnore ?? !repoTestDir,
  globalSetup: setups.length > 1 ? setups : setups[0],
  use: { ...repo.use, ignoreHTTPSErrors: true },
  projects: [
    ...personas.map((p) => ({
      name: p.slug,
      grep: new RegExp(`@as:${p.slug}(?![a-z0-9-])`, 'i'), // @as:ada must not match @as:ada-admin
      use: { storageState: authFile(p.slug) },
      metadata: { persona: { name: p.name, email: p.email } },
    })),
    // Excludes only the KNOWN slugs (not every `@as:` tag): a test tagged with a slug that matches
    // no current persona would otherwise match grepInvert /@as:/i in NO project and vanish from the
    // report entirely (e2e goes green while silently measuring nothing). An unknown tag now runs,
    // visibly, in this default project as the no-role persona.
    personas.length
      ? {
          name: 'default',
          grepInvert: new RegExp(`@as:(${personas.map((p) => p.slug).join('|')})(?![a-z0-9-])`, 'i'),
          use: { storageState: authFile(fallback.slug) },
        }
      : { name: 'default' },
  ],
};
