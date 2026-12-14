using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Unbreakable.Api.Authz;
using Unbreakable.Api.Data;
using Unbreakable.Api.Endpoints;

// Container healthcheck without shipping curl/wget in the image.
if (args.Contains("--healthcheck"))
{
    using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(2) };
    try { return (await http.GetAsync(new Uri("http://127.0.0.1:8080/healthz"))).IsSuccessStatusCode ? 0 : 1; }
    catch (HttpRequestException) { return 1; }
    catch (TaskCanceledException) { return 1; }
}

var builder = WebApplication.CreateBuilder(args);
var cfg = builder.Configuration;

// One-shot mode used by the `fga-init` container: create store + model, then exit.
if (args.Contains("--bootstrap-fga"))
    return await FgaBootstrap.RunAsync(cfg);

builder.WebHost.ConfigureKestrel(k =>
{
    k.AddServerHeader = false;                    // do not advertise the server technology
    k.Limits.MaxRequestBodySize = 16 * 1024;      // messages are tiny; refuse large bodies
});

builder.Services.AddDbContext<AppDb>(o => o.UseNpgsql(cfg.GetConnectionString("Default")));
builder.Services.AddSingleton<IPdp>(_ => new OpenFgaPdp(OpenFgaPdp.LoadSettings(cfg)));
builder.Services.AddProblemDetails();

// --- Authentication: validate the OIDC access token issued by Keycloak (ASVS V9/V10) ---
var issuer = cfg["Oidc:Issuer"] ?? throw new InvalidOperationException("Oidc:Issuer missing");
var audience = cfg["Oidc:Audience"] ?? "unbreakable-api";
var authorizedParty = cfg["Oidc:AuthorizedParty"] ?? "unbreakable-spa";

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(o =>
    {
        // Keys are fetched over the internal network; the issuer must still be the public one.
        o.MetadataAddress = cfg["Oidc:MetadataAddress"] ?? issuer + "/.well-known/openid-configuration";
        o.RequireHttpsMetadata = cfg.GetValue("Oidc:RequireHttpsMetadata", true);
        o.MapInboundClaims = false;               // keep the original claim names (sub, azp, ...)
        o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = issuer,
            ValidateAudience = true,
            ValidAudience = audience,
            ValidateLifetime = true,
            RequireExpirationTime = true,
            RequireSignedTokens = true,
            ValidateIssuerSigningKey = true,
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256], // no 'none', no HS256 key confusion
            ClockSkew = TimeSpan.FromSeconds(30),
            NameClaimType = "preferred_username",
        };
        o.Events = new JwtBearerEvents
        {
            OnTokenValidated = ctx =>
            {
                var p = ctx.Principal!;
                // Must be an access token (not an ID token) issued to our SPA, with a subject.
                if (p.FindFirst("typ")?.Value != "Bearer") ctx.Fail("Not an access token");
                else if (p.FindFirst("azp")?.Value != authorizedParty) ctx.Fail("Unexpected authorized party");
                else if (string.IsNullOrEmpty(p.FindFirst("sub")?.Value)) ctx.Fail("Missing sub");
                return Task.CompletedTask;
            },
        };
    });
builder.Services.AddAuthorization();

// --- Rate limiting per authenticated user (DoS / brute force) ---
builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    o.AddPolicy("per-user", ctx => RateLimitPartition.GetFixedWindowLimiter(
        ctx.User.FindFirst("sub")?.Value ?? ctx.Connection.RemoteIpAddress?.ToString() ?? "anon",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 120, Window = TimeSpan.FromMinutes(1) }));
    o.AddPolicy("send", ctx => RateLimitPartition.GetFixedWindowLimiter(
        ctx.User.FindFirst("sub")?.Value ?? "anon",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 20, Window = TimeSpan.FromMinutes(1) }));
});

var app = builder.Build();

// Generic errors only: never leak stack traces or internals (ASVS V16).
app.UseExceptionHandler(e => e.Run(async ctx =>
{
    var ex = ctx.Features.Get<IExceptionHandlerFeature>()?.Error;
    app.Logger.LogError(ex, "Unhandled exception for {Path}", ctx.Request.Path);
    ctx.Response.StatusCode = StatusCodes.Status500InternalServerError;
    await Results.Problem("An unexpected error occurred.", statusCode: 500).ExecuteAsync(ctx);
}));
app.UseStatusCodePages();

app.Use(async (ctx, next) =>
{
    var h = ctx.Response.Headers;
    h["X-Content-Type-Options"] = "nosniff";
    h["Cache-Control"] = "no-store";
    h["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'";
    h["Referrer-Policy"] = "no-referrer";
    await next();
});

app.UseAuthentication();
app.UseRateLimiter();
app.UseAuthorization();

app.MapGet("/healthz", () => Results.Ok(new { status = "ok" })).AllowAnonymous();
Messages.Map(app);

app.Run();
return 0;
