using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Unbreakable.Api.Auth;

namespace Unbreakable.Api.Tests;

/// <summary>
/// Each test starts from a token that the API accepts and changes exactly ONE thing. So when a check
/// is removed from TokenRules, exactly the matching test fails. This isolates what the e2e tests
/// against Keycloak cannot (a real token of another client is wrong in both aud and azp).
/// </summary>
public sealed class TokenRulesTests : IDisposable
{
    private const string Issuer = "https://auth.localhost/realms/unbreakable";
    private const string Audience = "unbreakable-api";
    private const string Spa = "unbreakable-spa";

    private readonly RSA _rsa = RSA.Create(2048);
    private readonly RSA _otherRsa = RSA.Create(2048);
    private readonly RsaSecurityKey _key;

    public TokenRulesTests() => _key = new RsaSecurityKey(_rsa) { KeyId = "k1" };

    public void Dispose() { _rsa.Dispose(); _otherRsa.Dispose(); }

    private static Dictionary<string, object> GoodClaims() => new()
    {
        ["sub"] = "af2523f5-d155-433c-bdb0-afab75101713",
        ["typ"] = "Bearer",
        ["azp"] = Spa,
        ["preferred_username"] = "alice",
    };

    private string Token(Action<Dictionary<string, object>>? change = null, string? iss = Issuer, string? aud = Audience,
        DateTime? expires = null, SigningCredentials? creds = null, string? rawOverride = null)
    {
        if (rawOverride is not null) return rawOverride;
        var claims = GoodClaims();
        change?.Invoke(claims);
        var now = DateTime.UtcNow;
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = iss,
            Audience = aud,
            Claims = claims,
            IssuedAt = now.AddMinutes(-1),
            NotBefore = now.AddMinutes(-1),
            Expires = expires ?? now.AddMinutes(5),
            SigningCredentials = creds ?? new SigningCredentials(_key, SecurityAlgorithms.RsaSha256),
        });
    }

    /// <summary>The same two steps as the API: standard validation, then the extra claim rules.</summary>
    private async Task<(bool ok, string why)> Validate(string token)
    {
        var p = TokenRules.Parameters(Issuer, Audience);
        p.IssuerSigningKey = _key; // in the API this comes from the JWKS of Keycloak
        var result = await new JsonWebTokenHandler { MapInboundClaims = false }.ValidateTokenAsync(token, p);
        if (!result.IsValid) return (false, result.Exception?.GetType().Name ?? "invalid");
        var reason = TokenRules.RejectReason(new ClaimsPrincipal(result.ClaimsIdentity), Spa);
        return (reason is null, reason ?? "accepted");
    }

    [Fact]
    public async Task A_correct_access_token_is_accepted()
    {
        var (ok, why) = await Validate(Token());
        Assert.True(ok, why);
    }

    [Fact]
    public async Task Wrong_audience_is_refused()
    {
        var (ok, why) = await Validate(Token(aud: "account"));
        Assert.False(ok);
        Assert.Contains("Audience", why);
    }

    [Fact]
    public async Task Wrong_authorized_party_is_refused()
    {
        var (ok, why) = await Validate(Token(c => c["azp"] = "account-console"));
        Assert.False(ok);
        Assert.Equal("Unexpected authorized party", why);
    }

    [Fact]
    public async Task An_id_token_type_is_refused()
    {
        var (ok, why) = await Validate(Token(c => c["typ"] = "ID"));
        Assert.False(ok);
        Assert.Equal("Not an access token", why);
    }

    [Fact]
    public async Task Wrong_issuer_is_refused()
    {
        var (ok, why) = await Validate(Token(iss: "https://evil.localhost/realms/unbreakable"));
        Assert.False(ok);
        Assert.Contains("Issuer", why);
    }

    [Fact]
    public async Task An_expired_token_is_refused_beyond_the_clock_skew()
    {
        var (ok, why) = await Validate(Token(expires: DateTime.UtcNow - TokenRules.ClockSkew - TimeSpan.FromSeconds(5)));
        Assert.False(ok);
        Assert.Contains("Expired", why);
    }

    [Fact]
    public async Task A_token_without_subject_is_refused()
    {
        var (ok, why) = await Validate(Token(c => c.Remove("sub")));
        Assert.False(ok);
        Assert.Equal("Missing sub", why);
    }

    [Fact]
    public async Task A_token_signed_with_another_key_is_refused()
    {
        var other = new SigningCredentials(new RsaSecurityKey(_otherRsa) { KeyId = "k1" }, SecurityAlgorithms.RsaSha256);
        var (ok, why) = await Validate(Token(creds: other));
        Assert.False(ok);
        Assert.Contains("Signature", why);
    }

    [Fact]
    public async Task An_unsigned_token_alg_none_is_refused()
    {
        var good = Token();
        var parts = good.Split('.');
        var header = Base64UrlEncoder.Encode("{\"alg\":\"none\",\"typ\":\"JWT\"}");
        var (ok, _) = await Validate($"{header}.{parts[1]}.");
        Assert.False(ok);
    }

    [Fact]
    public async Task An_hmac_token_is_refused_even_with_a_valid_hmac_key()
    {
        // Key confusion: HS256 is not in ValidAlgorithms, so even a correct HMAC signature does not count.
        var hmac = new SymmetricSecurityKey(RandomNumberGenerator.GetBytes(32));
        var token = Token(creds: new SigningCredentials(hmac, SecurityAlgorithms.HmacSha256));
        var p = TokenRules.Parameters(Issuer, Audience);
        p.IssuerSigningKeys = [_key, hmac];
        var result = await new JsonWebTokenHandler { MapInboundClaims = false }.ValidateTokenAsync(token, p);
        Assert.False(result.IsValid);
    }
}
