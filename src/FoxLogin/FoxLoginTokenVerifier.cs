using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using FoxLogin.Internal;
using FoxLogin.Models;
using NSec.Cryptography;

namespace FoxLogin;

/// <summary>
/// Verifies a session token on your backend without calling Fox Login for every request.
/// EdDSA (Ed25519) only; checks issuer, expiry (60 s leeway) and optionally the application.
/// </summary>
public static class FoxLoginTokenVerifier
{
    public const string Issuer = "https://api.foxlogin.app";
    private const string DefaultJwksUrl = Issuer + "/.well-known/jwks.json";
    private static readonly TimeSpan CacheTtl = TimeSpan.FromHours(1);
    private const int LeewaySeconds = 60;

    private sealed record CacheEntry(IReadOnlyDictionary<string, PublicKey> Keys, DateTimeOffset FetchedAt);

    private static readonly ConcurrentDictionary<string, CacheEntry> Cache = new();

    public static async Task<SessionClaims> VerifyTokenAsync(string token, VerifyOptions? options = null, CancellationToken cancellationToken = default)
    {
        options ??= new VerifyOptions();
        var jwksUrl = options.JwksUrl ?? DefaultJwksUrl;

        var parts = (token ?? "").Split('.');
        if (parts.Length != 3)
        {
            throw new FoxLoginError(401, "invalid_token", "Malformed token.");
        }

        JsonDocument headerDoc;
        try
        {
            headerDoc = JsonDocument.Parse(Base64Url.Decode(parts[0]));
        }
        catch (Exception)
        {
            throw new FoxLoginError(401, "invalid_token", "Malformed token header.");
        }

        using (headerDoc)
        {
            var header = headerDoc.RootElement;
            var alg = header.TryGetProperty("alg", out var algEl) && algEl.ValueKind == JsonValueKind.String ? algEl.GetString() : null;
            var kid = header.TryGetProperty("kid", out var kidEl) && kidEl.ValueKind == JsonValueKind.String ? kidEl.GetString() : null;

            // EdDSA (Ed25519) only: reject alg:none, HS256, RS256 and everything else before
            // doing any further work.
            if (alg != "EdDSA")
            {
                throw new FoxLoginError(401, "invalid_token", "Only EdDSA (Ed25519) tokens are accepted.");
            }

            if (kid is null)
            {
                throw new FoxLoginError(401, "invalid_token", "The token has no key id.");
            }

            var keys = options.Keys ?? await ResolveRemoteKeysAsync(jwksUrl, kid, options.HttpClient, cancellationToken).ConfigureAwait(false);
            if (!keys.TryGetValue(kid, out var publicKey))
            {
                throw new FoxLoginError(401, "invalid_token", "Unknown key id.");
            }

            byte[] signingInput = System.Text.Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
            byte[] signature;
            try
            {
                signature = Base64Url.Decode(parts[2]);
            }
            catch (Exception)
            {
                throw new FoxLoginError(401, "invalid_token", "Malformed signature.");
            }

            if (!SignatureAlgorithm.Ed25519.Verify(publicKey, signingInput, signature))
            {
                throw new FoxLoginError(401, "invalid_token", "Signature verification failed.");
            }

            byte[] payloadBytes;
            try
            {
                payloadBytes = Base64Url.Decode(parts[1]);
            }
            catch (Exception)
            {
                throw new FoxLoginError(401, "invalid_token", "Malformed payload.");
            }

            SessionClaims claims;
            try
            {
                claims = JsonSerializer.Deserialize<SessionClaims>(payloadBytes) ?? throw new JsonException("empty payload");
            }
            catch (JsonException)
            {
                throw new FoxLoginError(401, "invalid_token", "Malformed claims.");
            }

            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            if (now - LeewaySeconds >= claims.Exp)
            {
                throw new FoxLoginError(401, "invalid_token", "Token has expired.");
            }

            if (claims.Iss != Issuer)
            {
                throw new FoxLoginError(401, "invalid_token", "Unexpected issuer.");
            }

            if (options.ApplicationId is not null && claims.App != options.ApplicationId)
            {
                throw new FoxLoginError(401, "wrong_application", "The token belongs to another application.");
            }

            return claims;
        }
    }

    private static async Task<IReadOnlyDictionary<string, PublicKey>> ResolveRemoteKeysAsync(
        string jwksUrl, string kid, HttpClient? httpClient, CancellationToken cancellationToken)
    {
        if (Cache.TryGetValue(jwksUrl, out var cached) && (DateTimeOffset.UtcNow - cached.FetchedAt) < CacheTtl && cached.Keys.ContainsKey(kid))
        {
            return cached.Keys;
        }

        // No cache, expired cache, or an unknown kid: fetch (or refetch once) and replace the cache.
        var keys = await FetchKeysAsync(jwksUrl, httpClient, cancellationToken).ConfigureAwait(false);
        Cache[jwksUrl] = new CacheEntry(keys, DateTimeOffset.UtcNow);
        return keys;
    }

    private static async Task<IReadOnlyDictionary<string, PublicKey>> FetchKeysAsync(string jwksUrl, HttpClient? httpClient, CancellationToken cancellationToken)
    {
        var client = httpClient ?? new HttpClient();
        using var response = await client.GetAsync(jwksUrl, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        var jwks = JsonSerializer.Deserialize<JwksDocument>(body) ?? throw new FoxLoginError(401, "invalid_token", "Could not load the JSON Web Key Set.");

        return ParseJwks(jwks);
    }

    /// <summary>Parses a JSON Web Key Set into Ed25519 public keys, keyed by <c>kid</c>. Exposed for tests
    /// that build their own key set instead of fetching one over HTTP.</summary>
    public static IReadOnlyDictionary<string, PublicKey> ParseJwks(JwksDocument jwks)
    {
        var result = new Dictionary<string, PublicKey>();
        foreach (var jwk in jwks.Keys)
        {
            if (jwk.Kty != "OKP" || jwk.Crv != "Ed25519" || string.IsNullOrEmpty(jwk.Kid))
            {
                continue;
            }
            var rawKey = Base64Url.Decode(jwk.X);
            var publicKey = PublicKey.Import(SignatureAlgorithm.Ed25519, rawKey, KeyBlobFormat.RawPublicKey);
            result[jwk.Kid] = publicKey;
        }
        return result;
    }

    /// <summary>Clears the in-memory JWKS cache. For tests.</summary>
    public static void ClearCache() => Cache.Clear();
}
