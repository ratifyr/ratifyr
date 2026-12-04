import { defineConfig } from '@playwright/test';

// Describes the suite only. Signing in is not this file's job: at run time each test persona is
// signed in through the identity provider, and a test tagged `@as:<persona>` runs as that persona
// (untagged tests run as the no-role test user). Do not add projects, a sign-in globalSetup, or
// storageState here.
export default defineConfig({
  testDir: './tests/e2e',
  use: {
    baseURL: process.env.BASE_URL ?? 'http://localhost:3000',
    screenshot: 'on',
  },
});
