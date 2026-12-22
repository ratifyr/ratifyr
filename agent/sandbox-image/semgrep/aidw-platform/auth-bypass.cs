// Fixture for `semgrep --test` -- never shipped in the image.
public static class TokenOptions {
    public static void Configure(TokenValidationParameters p, JwtBearerOptions o, WebApplicationBuilder builder) {
        // ruleid: auth-bypass-token-validation-off-dotnet
        p.ValidateAudience = false;
        // ruleid: auth-bypass-token-validation-off-dotnet
        p.ValidateLifetime = false;
        // ruleid: auth-bypass-token-validation-off-dotnet
        o.RequireHttpsMetadata = false;
        // ruleid: auth-bypass-token-validation-off-dotnet
        p.SignatureValidator = (token, parameters) => new JsonWebToken(token);
        // ruleid: auth-bypass-token-validation-off-dotnet
        p.LifetimeValidator = (notBefore, expires, token, parameters) => true;
        // ruleid: auth-bypass-token-validation-off-dotnet
        p.ValidateLifetime = /* dev */ false;
        // ruleid: auth-bypass-token-validation-off-dotnet
        p.ValidateIssuer = (false);
        // ruleid: auth-bypass-token-validation-off-dotnet
        p.ValidateIssuerSigningKey = !true;
        // ruleid: auth-bypass-token-validation-off-dotnet
        p.RequireSignedTokens = default;
        // ok: auth-bypass-token-validation-off-dotnet
        p.ValidateIssuer = true;
        // ok: auth-bypass-token-validation-off-dotnet
        o.RequireHttpsMetadata = !builder.Environment.IsDevelopment();
        // ok: auth-bypass-token-validation-off-dotnet
        if (p.SignatureValidator == null) { }
        // ok: auth-bypass-token-validation-off-dotnet
        if (p.ValidateLifetime == false) { }
        // ok: auth-bypass-token-validation-off-dotnet
        p.ValidateAudience = defaultAudienceCheck;
        // ok: auth-bypass-token-validation-off-dotnet
        p.LifetimeValidator = (notBefore, expires, token, parameters) => expires > DateTime.UtcNow;
    }
}
public static class Tenant {
    // ruleid: auth-bypass-any-tenant-authority
    const string TenantId = "common";
    // ruleid: auth-bypass-any-tenant-authority
    const string Authority = "https://login.microsoftonline.com/organizations/v2.0";
    // ruleid: auth-bypass-any-tenant-authority
    const string Personal = "https://login.microsoftonline.com/consumers/";
    // ok: auth-bypass-any-tenant-authority
    const string Keys = "https://login.microsoftonline.com/common/discovery/v2.0/keys";
    // ok: auth-bypass-any-tenant-authority
    const string GraphToken = "https://login.microsoftonline.com/common/oauth2/v2.0/token";
    // ok: auth-bypass-any-tenant-authority
    const string NativeRedirect = "https://login.microsoftonline.com/common/oauth2/nativeclient";
    // ok: auth-bypass-any-tenant-authority
    const string SignOut = "https://login.microsoftonline.com/common/oauth2/v2.0/logout";
    // ruleid: auth-bypass-any-tenant-authority
    const string Authorize = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize";
    // ruleid: auth-bypass-any-tenant-authority
    const string AuthorizeV1 = "https://login.microsoftonline.com/organizations/oauth2/authorize";
    // ruleid: auth-bypass-any-tenant-authority
    const string DeviceCode = "https://login.microsoftonline.com/consumers/oauth2/v2.0/devicecode";
    // ok: auth-bypass-any-tenant-authority
    const string Pinned = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0";
}
public static class Login {
    public static bool Check(string user, string password) =>
        // ruleid: auth-bypass-hardcoded-password-check
        user == "admin" && password == "letmein";
    // ruleid: auth-bypass-hardcoded-password-check
    public static bool Check2(string password) => password.Equals("letmein");
    // ruleid: auth-bypass-hardcoded-password-check
    public static bool Check3(string password) => password.Trim().ToLowerInvariant() == "letmein";
    // ok: auth-bypass-hardcoded-password-check
    public static bool Empty(string password) => password == "";
    // ok: auth-bypass-hardcoded-password-check
    public static bool Field(string type) => type == "password";
    // ok: auth-bypass-hardcoded-password-check
    public static bool Hash(User u, string h) => u.PasswordHash == h;
}
// ruleid: auth-bypass-test-auth-handler-dotnet
public class TestAuthHandler : AuthenticationHandler<AuthenticationSchemeOptions> { }
// ruleid: auth-bypass-test-auth-handler-dotnet
public class DevAuthHandler : AuthenticationHandler<AuthenticationSchemeOptions> { }
// ruleid: auth-bypass-test-auth-handler-dotnet
public class DevelopmentAuthHandler : AuthenticationHandler<AuthenticationSchemeOptions> { }
// ruleid: auth-bypass-test-auth-handler-dotnet
public class BypassAuthHandler : AuthenticationHandler<AuthenticationSchemeOptions> { }
// ruleid: auth-bypass-test-auth-handler-dotnet
public class StubAuthHandler : AuthenticationHandler<AuthenticationSchemeOptions> { }
// ruleid: auth-bypass-test-auth-handler-dotnet
public class LocalSignInHandler : AuthenticationHandler<AuthenticationSchemeOptions> { }
// ok: auth-bypass-test-auth-handler-dotnet
public class AttestationAuthHandler : AuthenticationHandler<AuthenticationSchemeOptions> { }
// ok: auth-bypass-test-auth-handler-dotnet
public class DeviceAuthHandler : AuthenticationHandler<AuthenticationSchemeOptions> { }
// ok: auth-bypass-test-auth-handler-dotnet
public class LocaleAuthHandler : AuthenticationHandler<AuthenticationSchemeOptions> { }
public static class Wiring {
    public static void Add(IServiceCollection s) {
        // ruleid: auth-bypass-test-auth-handler-dotnet
        s.AddAuthentication("Test").AddScheme<AuthenticationSchemeOptions, FakeAuthHandler>("Test", _ => { });
        // ruleid: auth-bypass-test-auth-handler-dotnet
        s.AddAuthentication("Dev").AddScheme<AuthenticationSchemeOptions, DevAuthHandler>("Dev", _ => { });
        // ok: auth-bypass-test-auth-handler-dotnet
        s.AddAuthentication().AddScheme<ApiKeyOptions, ApiKeyAuthHandler>("ApiKey", _ => { });
    }
}
