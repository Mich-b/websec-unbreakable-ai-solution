using System.Security.Claims;
using Microsoft.IdentityModel.Tokens;

namespace Unbreakable.Api.Auth;

/// <summary>
/// All rules an access token must meet (ASVS V9). Kept in one place so that the unit tests
/// (tests/api) check exactly the rules the API uses, one wrong claim at a time.
/// </summary>
public static class TokenRules
{
    public static readonly TimeSpan ClockSkew = TimeSpan.FromSeconds(30);

    /// <summary>Signature, algorithm, issuer, audience and lifetime.</summary>
    public static TokenValidationParameters Parameters(string issuer, string audience) => new()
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
        ClockSkew = ClockSkew,
        NameClaimType = "preferred_username",
    };

    /// <summary>
    /// Claims the standard handler does not check: it must be an access token (not an ID token),
    /// issued to our SPA, with a subject. Returns the reason for refusal, or null when accepted.
    /// </summary>
    public static string? RejectReason(ClaimsPrincipal p, string authorizedParty)
    {
        if (p.FindFirst("typ")?.Value != "Bearer") return "Not an access token";
        if (p.FindFirst("azp")?.Value != authorizedParty) return "Unexpected authorized party";
        if (string.IsNullOrEmpty(p.FindFirst("sub")?.Value)) return "Missing sub";
        return null;
    }
}
