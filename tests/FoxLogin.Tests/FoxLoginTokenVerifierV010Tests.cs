using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using FoxLogin;
using FoxLogin.Internal;
using FoxLogin.Models;
using NSec.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Xunit;

namespace FoxLogin.Tests;

/// <summary>Contract 0.10 verification: kid-based keys, EdDSA and ML-DSA-44, auth facts, step-up checks.</summary>
// The JWKS cache is static: tests that clear or age it must not run in parallel.
[Collection("JWKS cache")]
public class FoxLoginTokenVerifierV010Tests
{
    private const string EdKid = "eu-ed-1";
    private const string MlKid = "eu-ml-1";

    private readonly Key _ed;
    private readonly MLDsaPrivateKeyParameters _ml;

    public FoxLoginTokenVerifierV010Tests()
    {
        _ed = Key.Create(SignatureAlgorithm.Ed25519, new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });
        var seed = new byte[32];
        for (var i = 0; i < seed.Length; i++) seed[i] = (byte)(i + 7);
        _ml = MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_44, seed);
    }

    private static string B64(byte[] bytes) => Base64Url.Encode(bytes);

    private string JwksJson() => JsonSerializer.Serialize(new
    {
        keys = new object[]
        {
            new { kty = "OKP", crv = "Ed25519", kid = EdKid, alg = "EdDSA", use = "sig", x = B64(_ed.PublicKey.Export(KeyBlobFormat.RawPublicKey)) },
            new { kty = "AKP", kid = MlKid, alg = "ML-DSA-44", use = "sig", pub = B64(_ml.GetPublicKeyEncoded()) },
            new { kty = "RSA", kid = "rsa-1", alg = "RS256", n = "AQAB", e = "AQAB" },
        },
    });

    private VerifyOptions Options(string? algorithm = null, string? applicationId = null) => new()
    {
        VerificationKeys = FoxLoginTokenVerifier.ParseJwksKeys(JwksJson()),
        Algorithm = algorithm,
        ApplicationId = applicationId,
        MultiApp = applicationId is null,
    };

    private static Dictionary<string, object?> Claims(Dictionary<string, object?>? extra = null)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var claims = new Dictionary<string, object?>
        {
            ["iss"] = FoxLoginTokenVerifier.Issuer,
            ["sub"] = "usr_eu_1",
            ["rgn"] = "EU",
            ["app"] = "app_1",
            ["sid"] = "ses_1",
            ["labels"] = new Dictionary<string, string>(),
            ["iat"] = now,
            ["exp"] = now + 600,
        };
        if (extra is not null)
        {
            foreach (var (k, v) in extra) claims[k] = v;
        }
        return claims;
    }

    private string Token(string alg, string? kid, object claims, Dictionary<string, object?>? headerExtra = null, bool signWithMl = false, bool signWithEd = false)
    {
        var header = new Dictionary<string, object?> { ["alg"] = alg, ["typ"] = "JWT" };
        if (kid is not null) header["kid"] = kid;
        if (headerExtra is not null)
        {
            foreach (var (k, v) in headerExtra) header[k] = v;
        }
        var h = B64(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(header)));
        var p = B64(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(claims)));
        var input = Encoding.ASCII.GetBytes($"{h}.{p}");
        var useMl = signWithMl || (!signWithEd && alg == "ML-DSA-44");
        byte[] signature;
        if (useMl)
        {
            var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_44, deterministic: true);
            signer.Init(true, _ml);
            signer.BlockUpdate(input, 0, input.Length);
            signature = signer.GenerateSignature();
        }
        else
        {
            signature = SignatureAlgorithm.Ed25519.Sign(_ed, input);
        }
        return $"{h}.{p}.{B64(signature)}";
    }

    private static async Task<FoxLoginError> Refused(string token, VerifyOptions options) =>
        await Assert.ThrowsAsync<FoxLoginError>(() => FoxLoginTokenVerifier.VerifyTokenAsync(token, options));

    [Fact]
    public async Task PicksTheKeyByKidAndAcceptsBothAlgorithms()
    {
        var ed = await FoxLoginTokenVerifier.VerifyTokenAsync(Token("EdDSA", EdKid, Claims()), Options());
        Assert.Equal("usr_eu_1", ed.Sub);

        var authTime = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 30;
        var ml = await FoxLoginTokenVerifier.VerifyTokenAsync(
            Token("ML-DSA-44", MlKid, Claims(new()
            {
                ["amr"] = new[] { "pwd", "totp", "mfa" },
                ["auth_time"] = authTime,
                ["mfa"] = true,
                ["mfa_time"] = authTime,
                ["email"] = "a@b.com",
                ["email_verified"] = true,
            })),
            Options(applicationId: "app_1"));
        Assert.Equal("usr_eu_1", ml.Sub);
        Assert.Equal(new[] { "pwd", "totp", "mfa" }, ml.Amr);
        Assert.Equal(authTime, ml.AuthTime);
        Assert.True(ml.Mfa);
        Assert.Equal(authTime, ml.MfaTime);
        Assert.Equal("a@b.com", ml.Email);
        Assert.True(ml.EmailVerified);

        // Older tokens without the auth facts still verify.
        Assert.Empty(ed.Amr);
        Assert.Null(ed.AuthTime);
        Assert.False(ed.Mfa);
        Assert.Null(ed.Email);

        // The RSA key is left out; the other two are read.
        Assert.Equal(new[] { EdKid, MlKid }, FoxLoginTokenVerifier.ParseJwksKeys(JwksJson()).Keys.OrderBy(k => k));
    }

    [Fact]
    public async Task ATokenCannotChooseItsAlgorithm()
    {
        // ML-DSA-44 header naming the Ed25519 key (and the other way round).
        Assert.Contains("algorithm of its key", (await Refused(Token("ML-DSA-44", EdKid, Claims()), Options())).Message);
        Assert.Contains("algorithm of its key", (await Refused(Token("EdDSA", MlKid, Claims()), Options())).Message);

        foreach (var alg in new[] { "none", "HS256", "RS256", "Ed448" })
        {
            var e = await Refused(Token(alg, EdKid, Claims(), signWithEd: true), Options());
            Assert.Equal("invalid_token", e.Code);
            Assert.Equal(401, e.Status);
        }

        Assert.Contains("key id", (await Refused(Token("EdDSA", null, Claims()), Options())).Message);
        Assert.Contains("extension", (await Refused(Token("EdDSA", EdKid, Claims(), new() { ["crit"] = new[] { "exp" } }), Options())).Message);
        Assert.Contains("extension", (await Refused(Token("EdDSA", EdKid, Claims(), new() { ["b64"] = false }), Options())).Message);
        Assert.Contains("Unknown key id", (await Refused(Token("EdDSA", "nope", Claims()), Options())).Message);
    }

    [Fact]
    public async Task TheApplicationsAlgorithmCanBePinned()
    {
        var mlToken = Token("ML-DSA-44", MlKid, Claims());
        var edToken = Token("EdDSA", EdKid, Claims());

        await FoxLoginTokenVerifier.VerifyTokenAsync(mlToken, Options(TokenAlgorithms.MlDsa44));
        await FoxLoginTokenVerifier.VerifyTokenAsync(edToken, Options(TokenAlgorithms.EdDsa));

        var downgrade = await Refused(edToken, Options(TokenAlgorithms.MlDsa44));
        Assert.Equal("invalid_token", downgrade.Code);
        Assert.Contains("signed with ML-DSA-44", downgrade.Message);
        await Refused(mlToken, Options(TokenAlgorithms.EdDsa));

        var bad = await Refused(mlToken, Options("RS256"));
        Assert.Equal("invalid_option", bad.Code);
        Assert.Equal(0, bad.Status);
    }

    [Fact]
    public async Task MlDsaSignaturesAndClaimsAreChecked()
    {
        var token = Token("ML-DSA-44", MlKid, Claims());
        var parts = token.Split('.');
        var sig = Base64Url.Decode(parts[2]);
        sig[100] ^= 1;
        Assert.Contains("Signature", (await Refused($"{parts[0]}.{parts[1]}.{B64(sig)}", Options())).Message);
        Assert.Contains("length", (await Refused($"{parts[0]}.{parts[1]}.{B64(sig[..2419])}", Options())).Message);

        // Another payload under the same signature.
        var other = B64(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(Claims(new() { ["sub"] = "usr_eu_2" }))));
        await Refused($"{parts[0]}.{other}.{parts[2]}", Options());

        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        Assert.Contains("expired", (await Refused(Token("ML-DSA-44", MlKid, Claims(new() { ["exp"] = now - 61 })), Options())).Message);
        await FoxLoginTokenVerifier.VerifyTokenAsync(Token("ML-DSA-44", MlKid, Claims(new() { ["exp"] = now - 30 })), Options()); // leeway
        Assert.Contains("not valid yet", (await Refused(Token("ML-DSA-44", MlKid, Claims(new() { ["nbf"] = now + 120 })), Options())).Message);
        Assert.Contains("issuer", (await Refused(Token("ML-DSA-44", MlKid, Claims(new() { ["iss"] = "https://evil.example" })), Options())).Message);
        Assert.Contains("subject", (await Refused(Token("ML-DSA-44", MlKid, Claims(new() { ["sub"] = "" })), Options())).Message);
        Assert.Contains("subject", (await Refused(Token("EdDSA", EdKid, Claims(new() { ["sub"] = "" })), Options())).Message);
        Assert.Equal("wrong_application", (await Refused(Token("ML-DSA-44", MlKid, Claims()), Options(applicationId: "app_2"))).Code);
    }

    [Fact]
    public void TheRfc9964ExampleVerifies()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", "rfc9964-ml-dsa-44.json")));
        var root = doc.RootElement;
        var keys = FoxLoginTokenVerifier.ParseJwksKeys(JsonSerializer.Serialize(new { keys = new[] { root.GetProperty("jwk") } }));
        var key = Assert.Single(keys).Value;
        Assert.Equal(TokenAlgorithms.MlDsa44, key.Algorithm);
        Assert.Equal(Convert.FromHexString(root.GetProperty("raw_public_key").GetString()!), key.PublicKey.ToArray());

        var jws = root.GetProperty("jws").GetString()!.Split('.');
        var input = Encoding.ASCII.GetBytes(jws[0] + "." + jws[1]);
        Assert.Equal(Convert.FromHexString(root.GetProperty("raw_to_be_signed").GetString()!), input);
        var signature = Base64Url.Decode(jws[2]);
        Assert.Equal(Convert.FromHexString(root.GetProperty("raw_signature").GetString()!), signature);

        Assert.True(FoxLoginTokenVerifier.VerifyMlDsa44(key.PublicKey.ToArray(), input, signature));
        input[^1] ^= 1;
        Assert.False(FoxLoginTokenVerifier.VerifyMlDsa44(key.PublicKey.ToArray(), input, signature));

        // The example key is the one of the all-zero seed: our test signer derives keys the same way.
        var fromSeed = MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_44, Convert.FromHexString(root.GetProperty("priv").GetString()!));
        Assert.Equal(key.PublicKey.ToArray(), fromSeed.GetPublicKeyEncoded());
    }

    [Fact]
    public async Task TheJwksIsFetchedWithBothKeyTypesAndAnUnknownKidRefetchesAtMostEvery30Seconds()
    {
        var jwksUrl = "https://jwks.test/" + Guid.NewGuid().ToString("N") + "/jwks.json";
        var handler = new FakeHttpMessageHandler().On(new Uri(jwksUrl).AbsolutePath, _ => new FakeResponse(HttpStatusCode.OK, JsonDocument.Parse(JwksJson()).RootElement));
        var options = new VerifyOptions { MultiApp = true, JwksUrl = jwksUrl, HttpClient = handler.ToHttpClient() };

        await FoxLoginTokenVerifier.VerifyTokenAsync(Token("ML-DSA-44", MlKid, Claims()), options);
        await FoxLoginTokenVerifier.VerifyTokenAsync(Token("EdDSA", EdKid, Claims()), options);
        Assert.Single(handler.Requests);

        // A made-up kid right after a fetch does not fetch again.
        await Assert.ThrowsAsync<FoxLoginError>(() => FoxLoginTokenVerifier.VerifyTokenAsync(Token("EdDSA", "rotated", Claims()), options));
        Assert.Single(handler.Requests);

        // 31 s later it does, once.
        FoxLoginTokenVerifier.AgeCache(jwksUrl, TimeSpan.FromSeconds(31));
        await Assert.ThrowsAsync<FoxLoginError>(() => FoxLoginTokenVerifier.VerifyTokenAsync(Token("EdDSA", "rotated", Claims()), options));
        Assert.Equal(2, handler.Requests.Count);
        await Assert.ThrowsAsync<FoxLoginError>(() => FoxLoginTokenVerifier.VerifyTokenAsync(Token("EdDSA", "rotated", Claims()), options));
        Assert.Equal(2, handler.Requests.Count);

        // A failing endpoint is reported, not a crash.
        var down = new FakeHttpMessageHandler();
        var e = await Assert.ThrowsAsync<FoxLoginError>(() => FoxLoginTokenVerifier.VerifyTokenAsync(
            Token("EdDSA", EdKid, Claims()), new VerifyOptions { MultiApp = true, JwksUrl = "https://jwks.test/down/" + Guid.NewGuid().ToString("N"), HttpClient = down.ToHttpClient() }));
        Assert.Equal("jwks_fetch_failed", e.Code);
    }

    [Fact]
    public void RequireFreshAuthChecksAuthTimeAndTheSecondFactor()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var fresh = new SessionClaims { Sub = "u", AuthTime = now - 60, Mfa = true, MfaTime = now - 60 };
        FoxLoginTokenVerifier.RequireFreshAuth(fresh, new FreshAuthOptions { MaxAge = TimeSpan.FromMinutes(5), Mfa = true, MfaMaxAge = TimeSpan.FromMinutes(5) });

        FoxLoginError Need(SessionClaims c, FreshAuthOptions o) => Assert.Throws<FoxLoginError>(() => FoxLoginTokenVerifier.RequireFreshAuth(c, o));

        var stale = Need(fresh with { AuthTime = now - 600 }, new FreshAuthOptions { MaxAge = TimeSpan.FromMinutes(5) });
        Assert.Equal((403, "step_up_required", "password"), (stale.Status, stale.Code, (string?)stale.Details["factor"]));
        Assert.Equal("password", Need(fresh with { AuthTime = null }, new FreshAuthOptions { MaxAge = TimeSpan.FromMinutes(5) }).Details["factor"]);
        Assert.Equal("mfa", Need(fresh with { Mfa = false }, new FreshAuthOptions { Mfa = true }).Details["factor"]);
        Assert.Equal("mfa", Need(fresh with { MfaTime = now - 900 }, new FreshAuthOptions { MfaMaxAge = TimeSpan.FromMinutes(5) }).Details["factor"]);
        FoxLoginTokenVerifier.RequireFreshAuth(fresh with { AuthTime = null }, new FreshAuthOptions());
    }
}
