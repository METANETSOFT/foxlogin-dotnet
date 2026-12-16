using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using FoxLogin;
using FoxLogin.Models;
using NSec.Cryptography;
using Xunit;

namespace FoxLogin.Tests;

// The JWKS cache is static: tests that clear or age it must not run in parallel.
[Collection("JWKS cache")]
public class FoxLoginTokenVerifierTests
{
    private const string Kid = "eu-v1";
    private readonly Key _key;

    public FoxLoginTokenVerifierTests()
    {
        _key = Key.Create(SignatureAlgorithm.Ed25519, new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });
        FoxLoginTokenVerifier.ClearCache();
    }

    private IReadOnlyDictionary<string, PublicKey> Keys() => FoxLoginTokenVerifier.ParseJwks(new JwksDocument
    {
        Keys = new List<Jwk>
        {
            new()
            {
                Kty = "OKP",
                Crv = "Ed25519",
                Kid = Kid,
                Alg = "EdDSA",
                Use = "sig",
                X = Base64UrlEncode(_key.PublicKey.Export(KeyBlobFormat.RawPublicKey)),
            },
        },
    });

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).Replace('+', '-').Replace('/', '_').TrimEnd('=');

    private string Sign(object claims, string alg = "EdDSA", string? kid = Kid)
    {
        var header = new Dictionary<string, object?> { ["alg"] = alg, ["typ"] = "JWT" };
        if (kid is not null) header["kid"] = kid;

        var headerB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(header)));
        var payloadB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(claims)));
        var signingInput = Encoding.ASCII.GetBytes($"{headerB64}.{payloadB64}");

        if (alg != "EdDSA")
        {
            // Produce a syntactically valid but unsigned/garbage signature for the non-EdDSA
            // rejection test; it must never reach signature verification.
            return $"{headerB64}.{payloadB64}.{Base64UrlEncode(new byte[64])}";
        }

        var signature = SignatureAlgorithm.Ed25519.Sign(_key, signingInput);
        return $"{headerB64}.{payloadB64}.{Base64UrlEncode(signature)}";
    }

    [Fact]
    public async Task AcceptsAGoodEdDsaToken()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var token = Sign(new
        {
            iss = FoxLoginTokenVerifier.Issuer,
            sub = "usr_eu_1",
            rgn = "EU",
            app = "app_1",
            sid = "ses_1",
            labels = new Dictionary<string, string>(),
            iat = now,
            exp = now + 600,
        });

        var claims = await FoxLoginTokenVerifier.VerifyTokenAsync(token, new VerifyOptions { MultiApp = true, Keys = Keys() });
        Assert.Equal("usr_eu_1", claims.Sub);
        Assert.Equal("EU", claims.Rgn);
    }

    [Fact]
    public async Task RejectsAWrongApplicationId()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var token = Sign(new
        {
            iss = FoxLoginTokenVerifier.Issuer,
            sub = "usr_eu_1",
            rgn = "EU",
            app = "app_1",
            sid = "ses_1",
            labels = new Dictionary<string, string>(),
            iat = now,
            exp = now + 600,
        });

        var error = await Assert.ThrowsAsync<FoxLoginError>(() =>
            FoxLoginTokenVerifier.VerifyTokenAsync(token, new VerifyOptions { Keys = Keys(), ApplicationId = "app_other" }));
        Assert.Equal("wrong_application", error.Code);
    }

    // fox-operations#3960: every application of a region signs with the same key, so the
    // application must be checked by default.
    private string AppToken(string app, string? aud)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var claims = new Dictionary<string, object?>
        {
            ["iss"] = FoxLoginTokenVerifier.Issuer,
            ["sub"] = "usr_eu1_1",
            ["rgn"] = "EU",
            ["app"] = app,
            ["sid"] = "ses_1",
            ["labels"] = new Dictionary<string, string> { ["role"] = "admin" },
            ["iat"] = now,
            ["exp"] = now + 600,
        };
        if (aud is not null) claims["aud"] = aud;
        return Sign(claims);
    }

    [Fact]
    public async Task RequiresAnApplicationIdByDefault()
    {
        var error = await Assert.ThrowsAsync<FoxLoginError>(() =>
            FoxLoginTokenVerifier.VerifyTokenAsync(AppToken("app_attacker", "app_attacker"), new VerifyOptions { Keys = Keys() }));
        Assert.Equal(401, error.Status);
        Assert.Equal(FoxLoginErrorCodes.MissingApplicationId, error.Code);
    }

    [Fact]
    public async Task RejectsAnotherTenantsTokenByAudience()
    {
        var error = await Assert.ThrowsAsync<FoxLoginError>(() =>
            FoxLoginTokenVerifier.VerifyTokenAsync(AppToken("app_attacker", "app_attacker"),
                new VerifyOptions { Keys = Keys(), ApplicationId = "app_victim" }));
        Assert.Equal("wrong_application", error.Code);
    }

    [Fact]
    public async Task ComparesAudBeforeApp()
    {
        var error = await Assert.ThrowsAsync<FoxLoginError>(() =>
            FoxLoginTokenVerifier.VerifyTokenAsync(AppToken("app_victim", "app_attacker"),
                new VerifyOptions { Keys = Keys(), ApplicationId = "app_victim" }));
        Assert.Equal("wrong_application", error.Code);

        var claims = await FoxLoginTokenVerifier.VerifyTokenAsync(AppToken("app_victim", "app_victim"),
            new VerifyOptions { Keys = Keys(), ApplicationId = "app_victim" });
        Assert.Equal("app_victim", claims.Aud);
        Assert.Equal("app_victim", claims.AudienceOrApp);
    }

    [Fact]
    public async Task FallsBackToAppForTokensWithoutAud()
    {
        var claims = await FoxLoginTokenVerifier.VerifyTokenAsync(AppToken("app_1", null),
            new VerifyOptions { Keys = Keys(), ApplicationId = "app_1" });
        Assert.Null(claims.Aud);
        Assert.Equal("app_1", claims.AudienceOrApp);
    }

    [Fact]
    public async Task MultiAppOptsOutExplicitly()
    {
        var claims = await FoxLoginTokenVerifier.VerifyTokenAsync(AppToken("app_2", "app_2"),
            new VerifyOptions { Keys = Keys(), MultiApp = true });
        Assert.Equal("app_2", claims.AudienceOrApp);
    }

    [Fact]
    public async Task RejectsAWrongIssuer()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var token = Sign(new
        {
            iss = "https://evil.example",
            sub = "x",
            rgn = "EU",
            app = "app_1",
            sid = "ses_1",
            labels = new Dictionary<string, string>(),
            iat = now,
            exp = now + 600,
        });

        var error = await Assert.ThrowsAsync<FoxLoginError>(() =>
            FoxLoginTokenVerifier.VerifyTokenAsync(token, new VerifyOptions { MultiApp = true, Keys = Keys() }));
        Assert.Equal("invalid_token", error.Code);
    }

    [Fact]
    public async Task RejectsAlgNone()
    {
        var header = Base64UrlEncode(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { alg = "none", kid = Kid })));
        var payload = Base64UrlEncode(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
        {
            sub = "x",
            iss = FoxLoginTokenVerifier.Issuer,
            exp = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 600,
        })));
        var token = $"{header}.{payload}.";

        var error = await Assert.ThrowsAsync<FoxLoginError>(() =>
            FoxLoginTokenVerifier.VerifyTokenAsync(token, new VerifyOptions { MultiApp = true, Keys = Keys() }));
        Assert.Equal("invalid_token", error.Code);
    }

    [Fact]
    public async Task RejectsHs256()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var token = Sign(new { iss = FoxLoginTokenVerifier.Issuer, sub = "x", exp = now + 600 }, alg: "HS256");

        var error = await Assert.ThrowsAsync<FoxLoginError>(() =>
            FoxLoginTokenVerifier.VerifyTokenAsync(token, new VerifyOptions { MultiApp = true, Keys = Keys() }));
        Assert.Equal("invalid_token", error.Code);
    }

    [Fact]
    public async Task RejectsARequirementsToken()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var token = Sign(new
        {
            iss = FoxLoginTokenVerifier.Issuer,
            sub = "usr_eu_1",
            rgn = "EU",
            app = "app_1",
            sid = "ses_1",
            labels = new Dictionary<string, string>(),
            iat = now,
            exp = now + 600,
            req = new[] { "data_required", "verification_required" },
        });

        var error = await Assert.ThrowsAsync<FoxLoginError>(() => FoxLoginTokenVerifier.VerifyTokenAsync(token, new VerifyOptions { MultiApp = true, Keys = Keys() }));
        Assert.Equal((403, FoxLoginErrorCodes.RequirementsPending), (error.Status, error.Code));
        Assert.Equal(new[] { "data_required", "verification_required" }, (string[])error.Details["requirements"]!);
    }

    [Fact]
    public async Task ReadsIdentifierClaimsAndAnEmptyReq()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var token = Sign(new
        {
            iss = FoxLoginTokenVerifier.Issuer,
            sub = "usr_eu_1",
            rgn = "EU",
            app = "app_1",
            sid = "ses_1",
            labels = new Dictionary<string, string>(),
            iat = now,
            exp = now + 600,
            phone_number = "+905321234567",
            phone_number_verified = true,
            preferred_username = "ayse_k",
            req = Array.Empty<string>(),
        });

        var claims = await FoxLoginTokenVerifier.VerifyTokenAsync(token, new VerifyOptions { MultiApp = true, Keys = Keys() });
        Assert.Null(claims.Email);
        Assert.Null(claims.EmailVerified);
        Assert.Equal("+905321234567", claims.PhoneNumber);
        Assert.True(claims.PhoneNumberVerified);
        Assert.Equal("ayse_k", claims.PreferredUsername);
        Assert.Empty(claims.Req);
    }
}
