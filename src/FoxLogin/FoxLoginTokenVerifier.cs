using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using FoxLogin.Internal;
using FoxLogin.Models;
using NSec.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace FoxLogin;

/// <summary>
/// Verifies a session token on your backend without calling Fox Login for every request.
/// </summary>
/// <remarks>
/// The key is chosen by the token's <c>kid</c> from the Fox Login key set (cached for an hour;
/// an unknown <c>kid</c> fetches it again, at most every 30 seconds), and the token is refused
/// unless its <c>alg</c> is the algorithm that key was published with: EdDSA (Ed25519), or
/// ML-DSA-44 (FIPS 204, RFC 9964, checked with BouncyCastle) for applications whose
/// <c>token_alg</c> says so. A token cannot choose its own algorithm; <c>none</c>, HS256, RS256
/// and everything else is refused. Then issuer, expiry and not-before (60 s leeway), subject and
/// optionally the application are checked.
/// </remarks>
public static class FoxLoginTokenVerifier
{
    public const string Issuer = "https://api.foxlogin.app";
    private const string DefaultJwksUrl = Issuer + "/.well-known/jwks.json";
    private static readonly TimeSpan CacheTtl = TimeSpan.FromHours(1);
    private static readonly TimeSpan UnknownKidCooldown = TimeSpan.FromSeconds(30);
    private const int LeewaySeconds = 60;
    private const int MlDsa44SignatureLength = 2420;

    private sealed record CacheEntry(IReadOnlyDictionary<string, VerificationKey> Keys, DateTimeOffset FetchedAt);

    private static readonly ConcurrentDictionary<string, CacheEntry> Cache = new();

    private static FoxLoginError Invalid(string message) => new(401, "invalid_token", message);

    public static async Task<SessionClaims> VerifyTokenAsync(string token, VerifyOptions? options = null, CancellationToken cancellationToken = default)
    {
        options ??= new VerifyOptions();
        if (options.Algorithm is not null && options.Algorithm is not (TokenAlgorithms.EdDsa or TokenAlgorithms.MlDsa44))
        {
            throw new FoxLoginError(0, "invalid_option", "VerifyOptions.Algorithm must be EdDSA or ML-DSA-44.",
                details: new Dictionary<string, object?> { ["field"] = "algorithm" });
        }

        var parts = (token ?? "").Split('.');
        if (parts.Length != 3)
        {
            throw Invalid("Malformed token.");
        }

        using var headerDoc = ParseObject(parts[0], "header");
        var header = headerDoc.RootElement;
        var alg = header.TryGetProperty("alg", out var algEl) && algEl.ValueKind == JsonValueKind.String ? algEl.GetString() : null;
        if (alg is not (TokenAlgorithms.EdDsa or TokenAlgorithms.MlDsa44))
        {
            throw Invalid("The token's algorithm is not accepted (EdDSA or ML-DSA-44 only).");
        }
        if (header.TryGetProperty("crit", out _) || header.TryGetProperty("b64", out _))
        {
            throw Invalid("The token uses an extension that is not supported.");
        }
        var kid = header.TryGetProperty("kid", out var kidEl) && kidEl.ValueKind == JsonValueKind.String ? kidEl.GetString() : null;
        if (string.IsNullOrEmpty(kid))
        {
            throw Invalid("The token has no key id.");
        }
        if (options.Algorithm is not null && options.Algorithm != alg)
        {
            throw Invalid($"The application's tokens are signed with {options.Algorithm}; this token uses {alg}.");
        }

        var (key, issuer) = await FindKeyAsync(kid, options, cancellationToken).ConfigureAwait(false);
        if (key.Algorithm != alg)
        {
            throw Invalid("The token's algorithm is not the algorithm of its key.");
        }

        var signature = DecodePart(parts[2], "signature");
        var signingInput = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
        bool verified = key.Algorithm == TokenAlgorithms.EdDsa
            ? VerifyEd25519(key.PublicKey.Span, signingInput, signature)
            : VerifyMlDsa44(key.PublicKey.ToArray(), signingInput, signature);
        if (!verified)
        {
            throw Invalid("Signature verification failed.");
        }

        using var payloadDoc = ParseObject(parts[1], "payload");
        var payload = payloadDoc.RootElement;
        CheckRegisteredClaims(payload, issuer);

        SessionClaims claims;
        try
        {
            claims = payload.Deserialize<SessionClaims>() ?? throw new JsonException("empty payload");
        }
        catch (JsonException)
        {
            throw Invalid("Malformed claims.");
        }

        // A restricted token of a sign-in that still owes something (data, verification,
        // two-factor setup) never counts as signed in.
        if (claims.Req is { Count: > 0 })
        {
            throw new FoxLoginError(403, FoxLoginErrorCodes.RequirementsPending,
                "This sign-in still has requirements to meet; the token only works for meeting them.",
                details: new Dictionary<string, object?> { ["requirements"] = claims.Req.ToArray() });
        }

        if (options.ApplicationId is not null)
        {
            if (claims.AudienceOrApp != options.ApplicationId)
            {
                throw new FoxLoginError(401, "wrong_application", "The token belongs to another application.");
            }
        }
        else if (!options.MultiApp)
        {
            throw new FoxLoginError(401, FoxLoginErrorCodes.MissingApplicationId,
                "Set VerifyOptions.ApplicationId (or MultiApp = true if this backend deliberately serves " +
                "more than one of your applications and checks the audience itself).");
        }

        return claims;
    }

    /// <summary>
    /// Before a sensitive action: throws <see cref="FoxLoginError"/> with code
    /// <c>step_up_required</c> (status 403) and <c>Details["factor"]</c> <c>password</c> or
    /// <c>mfa</c> unless the verified claims show a recent and strong enough authentication. Send
    /// it to the client, which calls <see cref="FoxLogin.Frontend.Mfa.FoxLoginMfa.StepUpAsync"/> and sends the
    /// request again with the fresh token. A token without <c>auth_time</c> is not fresh.
    /// </summary>
    public static void RequireFreshAuth(SessionClaims claims, FreshAuthOptions options)
    {
        ArgumentNullException.ThrowIfNull(claims);
        ArgumentNullException.ThrowIfNull(options);
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        static FoxLoginError Need(string factor, string message) =>
            new(403, "step_up_required", message, details: new Dictionary<string, object?> { ["factor"] = factor });
        static bool Recent(long? at, TimeSpan limit, long now) => at is > 0 && now - at.Value <= (long)limit.TotalSeconds;

        if (options.MaxAge is { } maxAge && !Recent(claims.AuthTime, maxAge, now))
        {
            throw Need("password", "Confirm it is you to continue.");
        }
        if (options.Mfa || options.MfaMaxAge is not null)
        {
            if (!claims.Mfa)
            {
                throw Need("mfa", "This action needs two-factor authentication.");
            }
            if (options.MfaMaxAge is { } mfaMaxAge && !Recent(claims.MfaTime, mfaMaxAge, now))
            {
                throw Need("mfa", "Confirm your two-factor code to continue.");
            }
        }
    }

    private static bool IsBase64Url(string s)
    {
        foreach (var c in s)
        {
            if (!(c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_')) return false;
        }
        return true;
    }

    private static byte[] DecodePart(string part, string what)
    {
        if (!IsBase64Url(part)) throw Invalid($"Malformed token {what}.");
        try
        {
            return Base64Url.Decode(part);
        }
        catch (FormatException)
        {
            throw Invalid($"Malformed token {what}.");
        }
    }

    private static JsonDocument ParseObject(string part, string what)
    {
        var bytes = DecodePart(part, what);
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(bytes);
        }
        catch (JsonException)
        {
            throw Invalid($"Malformed token {what}.");
        }
        if (doc.RootElement.ValueKind != JsonValueKind.Object)
        {
            doc.Dispose();
            throw Invalid($"Malformed token {what}.");
        }
        return doc;
    }

    /// <summary><c>iss</c>, <c>exp</c> (60 s leeway), <c>nbf</c> and <c>sub</c>.</summary>
    private static void CheckRegisteredClaims(JsonElement payload, string issuer)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (!payload.TryGetProperty("iss", out var iss) || iss.ValueKind != JsonValueKind.String || iss.GetString() != issuer)
        {
            throw Invalid("Unexpected issuer.");
        }
        if (!payload.TryGetProperty("exp", out var exp) || exp.ValueKind != JsonValueKind.Number || !exp.TryGetInt64(out var expAt))
        {
            throw Invalid("The token has no expiry.");
        }
        if (now - LeewaySeconds >= expAt)
        {
            throw Invalid("Token has expired.");
        }
        if (payload.TryGetProperty("nbf", out var nbf))
        {
            if (nbf.ValueKind != JsonValueKind.Number || !nbf.TryGetInt64(out var nbfAt) || nbfAt - LeewaySeconds > now)
            {
                throw Invalid("The token is not valid yet.");
            }
        }
        if (!payload.TryGetProperty("sub", out var sub) || sub.ValueKind != JsonValueKind.String || string.IsNullOrEmpty(sub.GetString()))
        {
            throw Invalid("The token has no subject.");
        }
    }

    private static bool VerifyEd25519(ReadOnlySpan<byte> rawPublicKey, byte[] signingInput, byte[] signature)
    {
        if (!PublicKey.TryImport(SignatureAlgorithm.Ed25519, rawPublicKey, KeyBlobFormat.RawPublicKey, out var publicKey) || publicKey is null)
        {
            throw Invalid("The Ed25519 key is malformed.");
        }
        return SignatureAlgorithm.Ed25519.Verify(publicKey, signingInput, signature);
    }

    /// <summary>RFC 9964: pure ML-DSA-44 with an empty context over <c>base64url(header).base64url(payload)</c>.</summary>
    internal static bool VerifyMlDsa44(byte[] rawPublicKey, byte[] signingInput, byte[] signature)
    {
        if (rawPublicKey.Length != VerificationKey.MlDsa44PublicKeyLength)
        {
            throw Invalid("The ML-DSA-44 key has the wrong length.");
        }
        if (signature.Length != MlDsa44SignatureLength)
        {
            throw Invalid("The signature has the wrong length.");
        }
        MLDsaPublicKeyParameters publicKey;
        try
        {
            publicKey = MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_44, rawPublicKey);
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException)
        {
            throw Invalid("The ML-DSA-44 key is malformed.");
        }
        var verifier = new MLDsaSigner(MLDsaParameters.ml_dsa_44, deterministic: true);
        verifier.Init(false, publicKey);
        verifier.BlockUpdate(signingInput, 0, signingInput.Length);
        return verifier.VerifySignature(signature);
    }

    /// <summary>The key with this id and the issuer to expect.</summary>
    private static async Task<(VerificationKey Key, string Issuer)> FindKeyAsync(string kid, VerifyOptions options, CancellationToken cancellationToken)
    {
        if (options.Keys is not null || options.VerificationKeys is not null)
        {
            var issuer = options.Issuer ?? Issuer;
            if (options.VerificationKeys is not null && options.VerificationKeys.TryGetValue(kid, out var injected))
            {
                return (injected, issuer);
            }
            if (options.Keys is not null && options.Keys.TryGetValue(kid, out var ed25519))
            {
                return (VerificationKey.Ed25519(ed25519.Export(KeyBlobFormat.RawPublicKey)), issuer);
            }
            throw Invalid("Unknown key id.");
        }

        if (options.JwksUrl is not null)
        {
            // An explicit key set: the discovery document is not read.
            return (await FindInKeySetsAsync(kid, new[] { options.JwksUrl }, null, options.HttpClient, cancellationToken).ConfigureAwait(false),
                options.Issuer ?? Issuer);
        }

        var discovery = DiscoveryFor(options);
        var doc = await discovery.CurrentAsync(cancellationToken).ConfigureAwait(false);
        var builtInJwks = new[] { BaseOf(discovery.DocumentUrl) + "/.well-known/jwks.json" };
        var key = await FindInKeySetsAsync(kid, doc?.JwksUris is { Count: > 0 } uris ? uris : builtInJwks,
            // An unknown kid may belong to a region added since: read the document again first.
            async () =>
            {
                var fresh = await discovery.RefreshAsync(respectCooldown: true, cancellationToken).ConfigureAwait(false);
                doc = fresh ?? doc;
                return fresh?.JwksUris is { Count: > 0 } u ? u : null;
            },
            options.HttpClient, cancellationToken).ConfigureAwait(false);
        return (key, options.Issuer ?? doc?.Issuer ?? Issuer);
    }

    private static string BaseOf(string documentUrl) => documentUrl[..^DiscoveryDefaults.Path.Length];

    private static readonly ConcurrentDictionary<string, Discovery> Discoveries = new();
    private static readonly HttpClient SharedHttpClient = new();

    /// <summary>One discovery cache per document URL, allowed hosts and HTTP client.</summary>
    internal static Discovery DiscoveryFor(VerifyOptions options)
    {
        // Explicit DiscoveryUrl wins; then FOXLOGIN_BASE_URL; then the built-in host.
        var env = FoxLoginEnvironment.BaseUrlUnless(options.GetEnvironmentVariable, options.DiscoveryUrl);
        var url = DiscoveryDefaults.DocumentUrl(options.DiscoveryUrl ?? env ?? DiscoveryDefaults.ManagementApi);
        var http = options.HttpClient ?? SharedHttpClient;
        var allowed = options.AllowedHosts ?? Array.Empty<string>();
        var cacheKey = url + "|" + string.Join(",", allowed) + "|" + System.Runtime.CompilerServices.RuntimeHelpers.GetHashCode(http);
        return Discoveries.GetOrAdd(cacheKey, _ => new Discovery(url, http, new HostPolicy(allowed, new[] { options.DiscoveryUrl, env }), store: null, options.Clock));
    }

    /// <summary>
    /// The key with this id from the key sets <paramref name="urls"/> (each cached for an hour).
    /// An unknown id reads <paramref name="moreUrls"/> (the discovery document again) and fetches
    /// the key sets once more, at most every 30 seconds. One key set that cannot be fetched does
    /// not fail the verification while another answers; <c>jwks_fetch_failed</c> when none did.
    /// </summary>
    private static async Task<VerificationKey> FindInKeySetsAsync(string kid, IReadOnlyList<string> urls,
        Func<Task<IReadOnlyList<string>?>>? moreUrls, HttpClient? httpClient, CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow;
        var needFetch = new List<string>();
        var unknownKid = false;
        foreach (var url in urls)
        {
            if (Cache.TryGetValue(url, out var cached) && now - cached.FetchedAt < CacheTtl)
            {
                if (cached.Keys.TryGetValue(kid, out var known)) return known;
                // An unknown kid fetches the key set again, but not more often than every 30 seconds:
                // tokens with made-up key ids must not make us hammer the JWKS endpoint.
                if (now - cached.FetchedAt < UnknownKidCooldown) continue;
                unknownKid = true;
            }
            needFetch.Add(url);
        }

        if (unknownKid && moreUrls is not null && await moreUrls().ConfigureAwait(false) is { } fresh)
        {
            foreach (var url in fresh.Where(u => !urls.Contains(u)))
            {
                if (Cache.TryGetValue(url, out var cached) && now - cached.FetchedAt < CacheTtl)
                {
                    if (cached.Keys.TryGetValue(kid, out var known)) return known;
                    if (now - cached.FetchedAt < UnknownKidCooldown) continue;
                }
                needFetch.Add(url);
            }
        }

        FoxLoginError? failure = null;
        var answered = urls.Count(u => Cache.TryGetValue(u, out var c) && now - c.FetchedAt < CacheTtl);
        foreach (var url in needFetch)
        {
            try
            {
                var keys = await FetchKeysAsync(url, httpClient, cancellationToken).ConfigureAwait(false);
                Cache[url] = new CacheEntry(keys, DateTimeOffset.UtcNow);
                answered++;
                if (keys.TryGetValue(kid, out var key)) return key;
            }
            catch (FoxLoginError e) when (e.Code == "jwks_fetch_failed")
            {
                failure = e;
            }
        }
        if (answered == 0 && failure is not null) throw failure;
        throw Invalid("Unknown key id.");
    }

    private static async Task<IReadOnlyDictionary<string, VerificationKey>> FetchKeysAsync(string jwksUrl, HttpClient? httpClient, CancellationToken cancellationToken)
    {
        var client = httpClient ?? new HttpClient();
        string body;
        try
        {
            using var response = await client.GetAsync(jwksUrl, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                throw new FoxLoginError((int)response.StatusCode, "jwks_fetch_failed", $"The JWKS endpoint returned HTTP {(int)response.StatusCode}.",
                    retryable: (int)response.StatusCode >= 500);
            }
            body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (HttpRequestException e)
        {
            throw new FoxLoginError(0, "jwks_fetch_failed", $"Could not fetch the JSON Web Key Set: {e.Message}", retryable: true);
        }
        return ParseJwksKeys(body);
    }

    /// <summary>
    /// Parses a JSON Web Key Set (as JSON text) into verification keys of both types, keyed by
    /// <c>kid</c>: Ed25519 (<c>kty</c> <c>OKP</c>, <c>crv</c> <c>Ed25519</c>, <c>x</c>) and
    /// ML-DSA-44 (<c>kty</c> <c>AKP</c>, <c>alg</c> <c>ML-DSA-44</c>, <c>pub</c>). Keys of other
    /// types, keys not for signing and malformed keys are left out.
    /// </summary>
    public static IReadOnlyDictionary<string, VerificationKey> ParseJwksKeys(string jwksJson)
    {
        JwksDocument? jwks;
        try
        {
            jwks = JsonSerializer.Deserialize<JwksDocument>(jwksJson);
        }
        catch (JsonException)
        {
            throw new FoxLoginError(0, "jwks_fetch_failed", "The JSON Web Key Set is not valid JSON.");
        }
        return ParseJwksKeys(jwks ?? new JwksDocument());
    }

    /// <summary>The same as <see cref="ParseJwksKeys(string)"/>, for a parsed key set.</summary>
    public static IReadOnlyDictionary<string, VerificationKey> ParseJwksKeys(JwksDocument jwks)
    {
        var result = new Dictionary<string, VerificationKey>();
        foreach (var jwk in jwks.Keys)
        {
            if (string.IsNullOrEmpty(jwk.Kid) || (jwk.Use is not null && jwk.Use != "sig")) continue;
            try
            {
                if (jwk.Kty == "OKP" && jwk.Crv == "Ed25519" && jwk.Alg is null or TokenAlgorithms.EdDsa or "Ed25519" && IsBase64Url(jwk.X))
                {
                    result[jwk.Kid] = VerificationKey.Ed25519(Base64Url.Decode(jwk.X));
                }
                else if (jwk.Kty == "AKP" && jwk.Alg == TokenAlgorithms.MlDsa44 && jwk.Pub is { } pub && IsBase64Url(pub))
                {
                    result[jwk.Kid] = VerificationKey.MlDsa44(Base64Url.Decode(pub));
                }
            }
            catch (Exception e) when (e is FormatException or ArgumentException)
            {
                // A malformed key is left out; a token naming it is refused as an unknown key.
            }
        }
        return result;
    }

    /// <summary>Parses a JSON Web Key Set into Ed25519 public keys, keyed by <c>kid</c>. Exposed for tests
    /// that build their own key set instead of fetching one over HTTP. ML-DSA-44 keys are left
    /// out: use <see cref="ParseJwksKeys(JwksDocument)"/> for both types.</summary>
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

    /// <summary>Clears the in-memory JWKS and discovery caches. For tests.</summary>
    public static void ClearCache()
    {
        Cache.Clear();
        Discoveries.Clear();
    }

    /// <summary>Makes the cached key set of <paramref name="jwksUrl"/> older. For tests of the refetch cooldown.</summary>
    internal static void AgeCache(string jwksUrl, TimeSpan by)
    {
        if (Cache.TryGetValue(jwksUrl, out var entry))
        {
            Cache[jwksUrl] = entry with { FetchedAt = entry.FetchedAt - by };
        }
    }
}
