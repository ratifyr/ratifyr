// Fixture for `semgrep --test` -- never shipped in the image.
public static class Seam {
    public static bool On() =>
        // ruleid: aidw-test-auth-seam, aidw-platform-name
        Environment.GetEnvironmentVariable("AIDW_TEST_AUTH") == "1";
    // ruleid: aidw-fixed-test-password
    const string Pw = "AidwTest!1";
    // ok: aidw-test-auth-seam
    // ruleid: aidw-platform-name
    const string Unrelated = "AIDW_OTHER";
    // ruleid: aidw-platform-name
    static string Users = Environment.GetEnvironmentVariable("AIDW_TEST_USERS");
    // ok: aidw-platform-name
    const string Word = "aidwish";
}
