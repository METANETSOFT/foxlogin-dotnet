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
}

public sealed record ApplicationList
{
    [JsonPropertyName("data")]
    public List<Application> Data { get; init; } = new();
}
