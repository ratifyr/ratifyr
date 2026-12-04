// Fixture for `semgrep --test` -- never shipped in the image.
// ruleid: aidw-test-auth-seam, aidw-platform-name
if (process.env.AIDW_TEST_AUTH === "1") enableTestLogin();
// ruleid: aidw-platform-name
const users = process.env.AIDW_TEST_USERS;
// ok: aidw-platform-name
const word = "aidwish";
