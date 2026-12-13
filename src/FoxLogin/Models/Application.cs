using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace FoxLogin.Models;

public sealed record CountryRestriction
{
    [JsonPropertyName("mode")]
    public string Mode { get; init; } = "all";

    [JsonPropertyName("countries")]
    public List<string> Countries { get; init; } = new();
}

public sealed record Application
{
    [JsonPropertyName("id")]
    public string Id { get; init; } = "";

    [JsonPropertyName("name")]
    public string Name { get; init; } = "";

    [JsonPropertyName("region")]
    public string Region { get; init; } = "";

    [JsonPropertyName("multi_region")]
    public bool MultiRegion { get; init; }

    [JsonPropertyName("block")]
    public string Block { get; init; } = "";

    [JsonPropertyName("sector")]
    public string? Sector { get; init; }

    [JsonPropertyName("user_countries")]
    public List<string> UserCountries { get; init; } = new();

    [JsonPropertyName("country_restriction")]
    public CountryRestriction CountryRestriction { get; init; } = new();

    [JsonPropertyName("publishable_key")]
    public string PublishableKey { get; init; } = "";

    [JsonPropertyName("created_at")]
    public string CreatedAt { get; init; } = "";

    /// <summary>
    /// The signature algorithm of the application's session tokens: <c>EdDSA</c> or
    /// <c>ML-DSA-44</c>. Pin it with <see cref="VerifyOptions.Algorithm"/>. Null on older servers.
    /// </summary>
    [JsonPropertyName("token_alg")]
    public string? TokenAlg { get; init; }

    /// <summary>Sign-in settings (<c>sign_in.username</c>). Null on older servers.</summary>
    [JsonPropertyName("sign_in")]
    public ApplicationSignInSettings? SignIn { get; init; }
}

public sealed record ApplicationList
{
    [JsonPropertyName("data")]
    public List<Application> Data { get; init; } = new();
}

/// <summary>The settings of the application's sign-in that <c>sign_in</c> carries. Null on older servers.</summary>
public sealed record ApplicationSignInSettings
{
    /// <summary>People may sign in with their username instead of their email.</summary>
    [JsonPropertyName("username")]
    public bool Username { get; init; }
}

/// <summary>The answer of <see cref="FoxLogin.Server.FoxLoginServer.VerifyTokenAsync"/>.</summary>
public sealed record TokenVerification
{
    /// <summary>Always true: an invalid token is an error (status 401).</summary>
    [JsonPropertyName("valid")]
    public bool Valid { get; init; }

    /// <summary>The token's algorithm: <c>EdDSA</c> or <c>ML-DSA-44</c>.</summary>
    [JsonPropertyName("alg")]
    public string Alg { get; init; } = "";

    [JsonPropertyName("claims")]
    public SessionClaims Claims { get; init; } = new();
}

/// <summary>The answer of <see cref="FoxLogin.Server.FoxLoginServer.CreateClaimLinkAsync"/>.</summary>
public sealed record ClaimLink
{
    /// <summary>The page a person opens to claim the organization.</summary>
    [JsonPropertyName("claim_url")]
    public string ClaimUrl { get; init; } = "";
}
