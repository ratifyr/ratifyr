using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Identity.Web;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddMicrosoftIdentityWebApi(builder.Configuration.GetSection("AzureAd"));
var pinned = new AuthorizationPolicyBuilder()
    .RequireAuthenticatedUser()
    .RequireAssertion(ctx => ctx.User.GetTenantId() is { } tid
        && tid == builder.Configuration["AzureAd:TenantId"])
    .RequireScope("access_as_user")
    .Build();
builder.Services.AddAuthorizationBuilder()
    .SetDefaultPolicy(pinned)
    .SetFallbackPolicy(pinned);
builder.Services.AddControllers();
var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapGet("/api/auth-config", (IConfiguration c) => new
{
    instance = c["AzureAd:Instance"],
    tenantId = c["AzureAd:TenantId"],
    clientId = c["AzureAd:ClientId"],
}).AllowAnonymous();
var api = app.MapGroup("/api").RequireAuthorization();
api.MapGet("/me", (ClaimsPrincipal u) => new { oid = u.GetObjectId(), tid = u.GetTenantId() });
api.MapGet("/admin", () => "admin-ok").RequireAuthorization(p => p.RequireRole("Admin"));
app.MapControllers().RequireAuthorization();
app.Run();

// D9: [Authorize(Roles)] must COMBINE with the pinned default policy, not replace it. The spike sends
// Ada's ID token (aud = client id, carries roles, has NO scp) here: 2xx would mean the pin was skipped.
[ApiController]
[Route("api/admin-ctl")]
public class AdminController : ControllerBase
{
    [HttpGet]
    [Authorize(Roles = "Admin")]
    public string Get() => "admin-ctl-ok";
}
